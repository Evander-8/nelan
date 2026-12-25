package vpn

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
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

	"github.com/mythologyli/zju-connect/client/atrust/auth"
)

func TestDetectGatewayPrimarySourcesAndDefaultDomain(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/passport/v1/public/authConfig" ||
			r.URL.Query().Get("needTicket") != "1" ||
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

func TestDetectGatewayConfigVariantsAndSafeErrors(t *testing.T) {
	for _, tc := range []struct {
		name          string
		status        int
		body, problem string
	}{
		{"numeric and string fields", 200, `{"code":"0","data":{"isLogin":"0","pubKeyExp":65537,"antiMITMAttackData":{"enable":"0","antiMITMRequest":0},"authServerInfoList":[{"authType":"auth/psw","loginDomain":"staff","authId":3}]}}`, ""},
		{"denied", 403, "hidden-body", "HTTP 403"},
		{"wrong service", 404, "hidden-body", "HTTP 404"},
		{"redirect", 302, "", "重定向"},
		{"portal", 200, "<html>hidden-body</html>", "有效的 aTrust"},
		{"rejected", 200, `{"code":"75500000","message":"cookie: hidden-body","data":"hidden-body"}`, "75500000"},
		{"no list", 200, `{"code":0,"data":{"other":"hidden-body"}}`, "未返回认证源列表"},
		{"too large", 200, strings.Repeat("x", atrustMaxResponseBytes+1), "响应过大"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.status == 302 {
					w.Header().Set("Location", "https://other.example.test/login?ticket=hidden-body")
				}
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			}))
			defer gateway.Close()
			config, err := DetectGateway(t.Context(), gateway.URL)
			if tc.problem == "" {
				if err != nil || len(config.Options) != 1 || config.Options[0].LoginDomain != "staff" {
					t.Fatalf("config = %+v, err = %v", config, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.problem) || strings.Contains(err.Error(), "hidden-body") || strings.Contains(err.Error(), "ticket=") {
				t.Fatalf("diagnostic = %v", err)
			}
		})
	}
	dns := discoveryError(&url.Error{Op: "Get", URL: "https://example.test/?ticket=private", Err: &net.DNSError{Err: "not found", Name: "private"}})
	if !strings.Contains(dns.Error(), "DNS") || strings.Contains(dns.Error(), "private") {
		t.Fatalf("DNS error = %v", dns)
	}
}

func TestGatewayRedirectRequiresSameHTTPSAuthority(t *testing.T) {
	first, _ := http.NewRequest(http.MethodGet, "https://vpn.example.org/original", nil)
	for _, tc := range []struct {
		target string
		allow  bool
	}{
		{"https://VPN.example.org:443/authConfig", true},
		{"https://vpn.example.org/login", true},
		{"https://vpn.example.org:8443/login", false},
		{"http://vpn.example.org:443/login", false},
		{"https://other.example.org/login", false},
		{"https://another@vpn.example.org/login", false},
	} {
		req, _ := http.NewRequest(http.MethodGet, tc.target, nil)
		if err := sameGatewayRedirect(req, []*http.Request{first}); (err == nil) != tc.allow {
			t.Errorf("redirect to %s: %v", tc.target, err)
		}
	}
}

func TestExpiredSavedSessionDoesNotReplayCredentials(t *testing.T) {
	for _, tc := range []struct {
		name    string
		code    int
		renew   bool
		gets    int32
		problem string
	}{
		{"expired", 75500002, false, 2, "请输入密码"},
		{"expired other code", 10000004, false, 2, "请输入密码"},
		{"unauthorized", 401, false, 2, "请输入密码"},
		{"forbidden", 403, false, 2, "请输入密码"},
		{"unauthorized resume", 401, true, 1, "会话已过期"},
		{"forbidden resume", 403, true, 1, "会话已过期"},
		{"transient failure", 503, false, 1, "HTTP 503"},
		{"denied", 75500000, false, 1, "75500000"},
		{"resume only", 75500002, true, 1, "会话已过期"},
		{"unlogged", 0, false, 1, "请输入密码"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if r.Method != "GET" || r.URL.Path != "/passport/v1/public/authConfig" {
					t.Errorf("unexpected request: %s", r.URL.Path)
				}
				if _, err := r.Cookie("tid"); err != nil {
					t.Error("trust cookie lost")
				}
				if _, err := r.Cookie("sid"); (err == nil) != (n == 1) {
					t.Error("wrong SID state")
				}
				if n == 1 && tc.code != 0 {
					if tc.code < 600 {
						w.WriteHeader(tc.code)
						return
					}
					fmt.Fprintf(w, `{"code":%d}`, tc.code)
					return
				}
				io.WriteString(w, `{"code":0,"data":{"isLogin":0,"authServerInfoList":[{"authType":"auth/psw","loginDomain":"local"}]}}`)
			}))
			defer srv.Close()
			host := strings.TrimPrefix(srv.URL, "https://")
			s := newATrustLoginSession(host, auth.ClientAuthData{DeviceID: "office", Cookies: []auth.Cookie{
				{Host: host, Name: "sid", Value: "expired"}, {Host: host, Name: "tid", Value: "trust"},
			}}, nil, nil, nil)
			defer s.httpClient.CloseIdleConnections()
			_, err := s.loginSteps(t.Context(), Settings{Method: "auth/psw", Username: "alice", ResumeOnly: tc.renew})
			if err == nil || !strings.Contains(err.Error(), tc.problem) || calls.Load() != tc.gets || (tc.renew && !errors.Is(err, ErrSessionExpired)) {
				t.Fatalf("requests = %d, err = %v", calls.Load(), err)
			}
			if tc.problem == "请输入密码" {
				data, sid := s.clientAuthData(true)
				if sid != "" || len(data.Cookies) != 1 || data.Cookies[0].Name != "tid" {
					t.Error("stale session survived or device trust was lost")
				}
			}
		})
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
			cfg, err := sess.fetchAuthConfig(t.Context(), configLogin)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.DefaultDomain != "corp" {
				t.Fatal("missing authConfig response")
			}
		})
	}
}

func TestDetectGatewayFirstAuthMatchesLoginURL(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"code":0,"data":{
			"firstAuth":[" /passport/v1/public/casLogin?sfDomain=cas1 "],
			"defaultDomain":"local",
			"domains":["cas1","cas2","local"],
			"authServerInfoList":[
				{"authType":"auth/cas","loginDomain":"cas1","authName":"统一认证登录","loginUrl":" /passport/v1/public/casLogin?sfDomain=cas1 "},
				{"authType":"auth/cas","loginDomain":"cas2","authName":"备用认证","loginUrl":"/passport/v1/public/casLogin?sfDomain=cas2"},
				{"authType":"auth/psw","loginDomain":"local","authName":"运维账号登录","loginUrl":""}
			]
		}}`)
	}))
	defer server.Close()
	trustTestServerCert(t, server)

	config, err := DetectGateway(t.Context(), server.URL)
	if err != nil {
		t.Fatalf("DetectGateway failed: %v", err)
	}
	if len(config.Options) != 1 {
		t.Fatalf("options = %+v, want 1 matched CAS option", config.Options)
	}
	opt, ok := config.Choose("auth/cas", "")
	if !ok || opt.LoginDomain != "cas1" || opt.loginURL != "/passport/v1/public/casLogin?sfDomain=cas1" || !opt.Supported {
		t.Fatalf("Choose(auth/cas) = %+v, %v", opt, ok)
	}
	if _, ok := config.Choose("auth/psw", "local"); ok {
		t.Fatalf("unexpected non-primary local password source matched")
	}
	if _, ok := config.Choose("auth/cas", "cas2"); ok {
		t.Fatalf("unexpected non-primary CAS source matched")
	}
}
