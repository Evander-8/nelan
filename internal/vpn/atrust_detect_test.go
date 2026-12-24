package vpn

import (
	"context"
	"encoding/binary"
	"io"
	"net"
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

func TestDetectGatewayWithSPA(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	addr := listener.Addr().String()
	udp, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Skipf("cannot bind UDP on test port: %v", err)
	}
	defer udp.Close()

	clientHelloCh := make(chan []byte, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			clientHelloCh <- nil
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		header := make([]byte, 5)
		if _, err := io.ReadFull(conn, header); err != nil {
			clientHelloCh <- nil
			return
		}
		body := make([]byte, int(binary.BigEndian.Uint16(header[3:5])))
		if _, err := io.ReadFull(conn, body); err != nil {
			clientHelloCh <- nil
			return
		}
		clientHelloCh <- append(header, body...)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := DetectGatewayWithSPA(ctx, addr, "fc14116030915409"); err == nil {
		t.Fatal("expected probe to fail against the raw test listener")
	}
	select {
	case record := <-clientHelloCh:
		if record == nil {
			t.Fatal("test server did not receive a TLS ClientHello")
		}
		exts := parseClientHelloExtensionsForTest(t, record)
		if _, ok := exts[[2]byte{0xff, 0x03}]; !ok {
			t.Fatalf("SPA TLS extension missing from ClientHello")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ClientHello")
	}
	_ = udp.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 2048)
	n, _, err := udp.ReadFrom(buf)
	if err != nil {
		t.Fatalf("expected UDP SPA knock: %v", err)
	}
	version, tags, _ := spaParseMessageTags(t, spaExtractMsgForTest(t, buf[:n]))
	if version != spaVersionSharedCode || len(tags) == 0 {
		t.Fatalf("unexpected UDP SPA packet version=%d", version)
	}

	if _, err := DetectGatewayWithSPA(context.Background(), addr, "bad"); err == nil || !strings.Contains(err.Error(), "安全码格式错误") {
		t.Fatalf("DetectGatewayWithSPA invalid code error = %v", err)
	}
}

func TestConnectRejectsInvalidSPACode(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := Connect(ctx, Settings{
		Gateway:  "https://vpn.example.org",
		Method:   "auth/psw",
		Username: "alice",
		Password: "secret",
		SPA:      "bad",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "安全码格式错误") {
		t.Fatalf("Connect invalid SPA error = %v", err)
	}
}
