package vpn

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mythologyli/zju-connect/client/atrust/auth"
)

func TestCheckSessionReturnsFreshStateAndReportsExpiry(t *testing.T) {
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/passport/v1/public/authConfig" {
			http.NotFound(w, r)
			return
		}
		cookie, err := r.Cookie("sid")
		if err != nil || cookie.Value != "original" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "refreshed", Path: "/"})
		_, _ = io.WriteString(w, `{"code":0,"data":{"isLogin":1}}`)
	}))
	defer gateway.Close()
	var saved auth.ClientAuthData
	health := sessionHealth{
		gateway: strings.TrimPrefix(gateway.URL, "https://"), sid: "original",
		data: auth.ClientAuthData{DeviceID: "device"}, dial: (&net.Dialer{}).DialContext,
		save: func(data []byte) error { return json.Unmarshal(data, &saved) },
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := health.check(ctx); !errors.Is(err, ErrSessionRotated) {
		t.Fatalf("SID 轮换时返回 %v", err)
	}
	if len(saved.Cookies) != 1 || saved.Cookies[0].Value != "refreshed" || saved.DeviceID != "device" {
		t.Fatal("轮换后的会话没有保存")
	}
	if err := health.check(ctx); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("失效会话返回 %v", err)
	}
}
