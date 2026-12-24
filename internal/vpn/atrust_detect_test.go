package vpn

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDetectGatewayPrimarySourcesAndDefaultDomain(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/passport/v1/public/authConfig" ||
			r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected discovery request %s %s", r.Method, r.URL.Path)
		}
		_, _ = io.WriteString(w, `{"code":0,"data":{
			"firstAuth":[" auth/psw ","auth/cas","auth/qrcode"],
			"defaultDomain":" local ",
			"domains":["corp","local","sso","sms"],
			"authServerInfoList":[
				{"authType":"auth/smsCheckCode","loginDomain":"sms","authName":"短信验证"},
				{"authType":"auth/psw","loginDomain":"corp","authName":"企业统一身份认证"},
				{"authType":"auth/psw","loginDomain":"local"},
				{"authType":" auth/psw ","loginDomain":" local ","authName":" 本地密码认证 "},
				{"authType":"auth/cas","loginDomain":"sso","loginUrl":"https://sso.example.test/login"},
				{"authType":"auth/qrcode","loginDomain":"local","authName":"扫码登录"}
			]
		}}`)
	}))
	defer server.Close()
	config, err := DetectGateway(t.Context(), server.URL)
	if err != nil || requests.Load() != 1 {
		t.Fatalf("discovery failed: %v, requests = %d", err, requests.Load())
	}
	if config.DefaultDomain != "local" || len(config.Options) != 4 ||
		config.Options[1].AuthName != "本地密码认证" || config.Options[3].Supported {
		t.Fatalf("primary sources = %+v", config)
	}
	for _, tc := range []struct{ method, domain, want string }{
		{"", "", "local"}, {"auth/psw", "  ", "local"}, {"auth/psw", " corp ", "corp"},
		{"auth/cas", "", "sso"}, {"auth/psw", "missing", ""}, {"auth/psw", "sso", ""},
		{"auth/smsCheckCode", "sms", ""}, {"auth/qrcode", "local", ""},
	} {
		opt, ok := config.Choose(tc.method, tc.domain)
		if ok != (tc.want != "") || opt.LoginDomain != tc.want {
			t.Errorf("Choose(%q, %q) = %+v, %v, want %q", tc.method, tc.domain, opt, ok, tc.want)
		}
		if tc.method == "auth/cas" && opt.loginURL != "https://sso.example.test/login" {
			t.Errorf("CAS login URL lost: %+v", opt)
		}
	}
	// An old profile must not initiate a secondary-only SMS as a primary login.
	gateway, _ := url.Parse(server.URL)
	_, err = authenticateATrust(t.Context(), gateway, gateway.Host, Settings{Method: "auth/smsCheckCode", Domain: "sms"}, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "combination not found") || requests.Load() != 2 {
		t.Fatalf("secondary-only SMS login = %v, requests = %d", err, requests.Load())
	}
}

func TestATrustDomainFallbackStaysWithinMethod(t *testing.T) {
	for _, tc := range []struct{ description, raw, want string }{
		{"legacy", `{"authServerInfoList":[{"authType":"auth/psw"},{"authType":"auth/psw","loginDomain":"corp"},{"authType":"auth/psw","loginDomain":"local"}]}`, "corp"},
		{"default belongs to another method", `{"defaultDomain":"sso","authServerInfoList":[{"authType":"auth/cas","loginDomain":"sso"},{"authType":"auth/psw","loginDomain":"staff"}]}`, "staff"},
		{"only empty domain", `{"firstAuth":"auth/psw","authServerInfoList":[{"authType":"auth/psw","authName":"本地登录"}]}`, ""},
	} {
		t.Run(tc.description, func(t *testing.T) {
			var cfg atrustAuthConfig
			if err := json.Unmarshal([]byte(tc.raw), &cfg); err != nil {
				t.Fatal(err)
			}
			opt, ok := cfg.gatewayAuth().Choose("auth/psw", "")
			if !ok || opt.LoginDomain != tc.want || cfg.passwordDomain("") != tc.want {
				t.Fatalf("login = %+v, %v, password change = %q, want %q", opt, ok, cfg.passwordDomain(""), tc.want)
			}
		})
	}
}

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
	config, err := DetectGateway(ctx, bareHost)
	if err != nil {
		t.Fatalf("DetectGateway(%q) error = %v", bareHost, err)
	}
	options := config.Options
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

func TestSPAAuthConfigHandshake(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(tls.VersionName(version), func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/passport/v1/public/authConfig" || r.URL.Query().Get("needTicket") != "1" {
					t.Errorf("unexpected request %s", r.URL)
				}
				_, _ = io.WriteString(w, `{"code":0,"data":{"defaultDomain":"corp"}}`)
			}))
			server.TLS = &tls.Config{MinVersion: version, MaxVersion: version, GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
				if !slices.Contains(info.Extensions, uint16(spaTLSExtensionType)) {
					t.Error("missing SPA extension")
				}
				return nil, nil
			}}
			server.StartTLS()
			defer server.Close()
			addr := server.Listener.Addr().String()
			spa, err := newSPADialer("fc14116030915409", spaRandomDeviceID(), (&net.Dialer{}).DialContext)
			if err != nil {
				t.Fatal(err)
			}
			spa.controllerAddr = addr
			sess := newATrustPwdSession(addr, spa.DialContext, nil)
			defer sess.httpClient.CloseIdleConnections()
			cfg, err := sess.fetchAuthConfig(t.Context(), false, true)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.DefaultDomain != "corp" {
				t.Fatal("missing authConfig response")
			}
		})
	}
}
