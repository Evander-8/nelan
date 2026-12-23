package vpn

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDetectGatewayNormalizesRejectsAndDeduplicates(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for _, bad := range []string{"", "http://vpn.example.org", "https://[::1]:443", "https://vpn.example.org/path", "https://vpn.example.org?a=1", "https://vpn.example.org:99999"} {
		if _, err := DetectGateway(ctx, bad); err == nil {
			t.Fatalf("expected error for invalid gateway %q", bad)
		}
	}

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/passport/v1/public/authConfig" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, `{
			"code": 0,
			"data": {
				"authServerInfoList": [
					{"authType": "auth/psw", "authName": "统一身份认证", "loginDomain": "local"},
					{"authType": "auth/psw", "authName": "重复项", "loginDomain": "local"},
					{"authType": "auth/smsCheckCode", "authName": "短信验证码", "loginDomain": "sms"},
					{"authType": "auth/cas", "authName": "CAS 登录", "loginDomain": "cas"},
					{"authType": "auth/httpsOauth2", "authName": "OAuth2 登录", "loginDomain": "oauth"},
					{"authType": "auth/qrcode", "authName": "扫码登录", "loginDomain": "qr"}
				]
			}
		}`)
	}))
	defer server.Close()

	bareHost := strings.TrimPrefix(server.URL, "https://")
	options, err := DetectGateway(ctx, bareHost)
	if err != nil {
		t.Fatalf("DetectGateway(%q) error = %v", bareHost, err)
	}
	if len(options) != 5 {
		t.Fatalf("got %d options, want 5: %+v", len(options), options)
	}
	if options[0].AuthType != "auth/psw" || options[0].AuthName != "统一身份认证" || !options[0].Supported {
		t.Fatalf("unexpected first option: %+v", options[0])
	}
	for _, opt := range options[:4] {
		if !opt.Supported {
			t.Fatalf("expected %q to be supported", opt.AuthType)
		}
	}
	if options[4].AuthType != "auth/qrcode" || options[4].Supported {
		t.Fatalf("expected auth/qrcode to be unsupported: %+v", options[4])
	}
}
