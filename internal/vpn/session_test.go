package vpn

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mythologyli/zju-connect/client/atrust/auth"
	"github.com/mythologyli/zju-connect/client/authchallenge"

	"nelan/internal/network/routing"
)

func TestGatewayIdentityUsesValidatedHostAndEffectivePort(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		same bool
	}{
		{"https://VPN.example.test:443/", "vpn.example.test", true},
		{"192.0.2.1:8443", "https://192.0.2.1:8443", true},
		{"vpn", "https://VPN:443", true},
		{"例子.测试", "xn--fsqu00a.xn--0zwm56d", true},
		{"vpn.example.test:8443", "vpn.example.test", false},
		{"vpn.example.test", "other.example.test", false},
		{"https://user@vpn.example.test", "vpn.example.test", false},
		{"bad..example.test", "bad..example.test", false},
	} {
		if got := SameGatewayAddress(tc.a, tc.b); got != tc.same {
			t.Errorf("SameGatewayAddress(%q, %q) = %t, want %t", tc.a, tc.b, got, tc.same)
		}
	}
}

func TestParseAndApplyAppNames(t *testing.T) {
	raw := []byte(`{
		"code": 0,
		"data": {
			"appList": {
				"data": {
					"appInfo": [
						{
							"apps": [
								{"id": "app-1", "name": "教务管理系统"},
								{"id": "app-2", "appName": "内网 GitLab"},
								{"id": "app-3", "title": "财务报销平台"},
								{"id": "app-4", "displayName": "图书馆数据库"}
							]
						}
					]
				}
			}
		}
	}`)
	names := parseAppNames(raw)
	resources := []resource{
		{Resource: routing.Resource{AppID: "app-1", Domain: "jw.example.edu"}},
		{Resource: routing.Resource{AppID: "app-2"}},
		{Resource: routing.Resource{AppID: "app-3"}},
		{Resource: routing.Resource{AppID: "app-4"}},
		{Resource: routing.Resource{AppID: "app-unknown"}},
	}
	applyAppNames(resources, names)
	want := []string{"教务管理系统", "内网 GitLab", "财务报销平台", "图书馆数据库", ""}
	for i, w := range want {
		if resources[i].AppName != w {
			t.Fatalf("resources[%d].AppName = %q, want %q", i, resources[i].AppName, w)
		}
	}
}

func TestResumeKeepsNamesAndRotatedSIDFromSameResourceResponse(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			if c, err := r.Cookie("sid"); err != nil || c.Value != "sid-1" {
				t.Error("missing restored session")
			}
			_, _ = io.WriteString(w, `{"code":0,"data":{"isLogin":1,"csrfToken":"tok-1"}}`)
		case "/passport/v1/user/onlineInfo":
			_, _ = io.WriteString(w, `{"code":0,"data":{"username":"alice"}}`)
		case "/controller/v1/user/clientResource":
			if r.Header.Get("x-csrf-token") != "tok-1" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "sid-2", Path: "/"})
			_, _ = io.WriteString(w, `{"code":0,"data":{"appList":{"data":{"appInfo":[{"apps":[{"id":"app-1","name":"科研平台"}]}]}}}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	gateway, _, err := ParseGateway(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	data, err := json.Marshal(auth.ClientAuthData{DeviceID: "dev-1", Cookies: []auth.Cookie{
		{Scheme: "https", Host: gateway.Host, Name: "sid", Value: "sid-1"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := authenticateATrust(ctx, gateway, gateway.Host, Settings{Resume: data, ResumeOnly: true}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.SID != "sid-2" || result.ClientData.DeviceID != "dev-1" || parseAppNames(result.ResourceData)["app-1"] != "科研平台" {
		t.Fatal("session and names should reflect the same final response")
	}
}

func TestResumeOnlyNeverStartsPrimaryLogin(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/passport/v1/public/authConfig" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		_, _ = io.WriteString(w, `{"code":0,"data":{"isLogin":0,"authServerInfoList":[{"authType":"auth/psw"}]}}`)
	}))
	defer server.Close()
	_, err := Connect(t.Context(), Settings{Gateway: server.URL, Method: "auth/psw", ResumeOnly: true, Resume: []byte(`{"device_id":"device"}`)}, nil)
	if !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("resume with expired session returned %v", err)
	}
}

func TestATrustRequiresCredentialsOnlyWhenStartingPrimaryLogin(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/passport/v1/public/authConfig" {
			t.Errorf("unexpected login attempt with missing credentials: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, `{"code":0,"data":{"isLogin":0,"authServerInfoList":[{"authType":"auth/psw"},{"authType":"auth/smsCheckCode"}]}}`)
	}))
	defer server.Close()
	for _, tc := range []struct {
		settings Settings
		want     string
	}{
		{Settings{Method: "auth/psw", Username: " ", Password: "pass"}, "请输入账号"},
		{Settings{Method: "auth/psw", Username: "alice"}, "请输入密码"},
		{Settings{Method: "auth/smsCheckCode", Phone: " "}, "请输入手机号"},
	} {
		tc.settings.Gateway = server.URL
		if _, err := Connect(t.Context(), tc.settings, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("expected %q, got %v", tc.want, err)
		}
	}
}

func TestChallengeHandlerPreservesCodeKindAndDeviceMessage(t *testing.T) {
	gateway, _ := url.Parse("https://vpn.example.org")
	var captured []Challenge
	handler := challengeHandler(context.Background(), gateway, func(_ context.Context, c Challenge) (Answer, error) {
		captured = append(captured, c)
		return Answer{Text: "1"}, nil
	})

	for _, tc := range []struct {
		kind                 authchallenge.CodeKind
		msg                  string
		canSkipSecondaryAuth bool
		skipSecondaryAuth    bool
		wantKind             string
		wantSub              string
	}{
		{authchallenge.CodeSMS, "Please enter SMS", true, true, "sms", "短信"},
		{authchallenge.CodeTOTP, "", true, false, "totp", "TOTP"},
		{authchallenge.CodeRadius, "", true, true, "radius", "RADIUS"},
		{authchallenge.CodeDevice, "1) Laptop os=Windows\nTrusted devices: 2/2, enter 1 number(s) to unbind", false, false, "device", "1) Laptop os=Windows"},
	} {
		handler = challengeHandler(context.Background(), gateway, func(_ context.Context, c Challenge) (Answer, error) {
			captured = append(captured, c)
			return Answer{Text: "1", SkipSecondaryAuth: tc.skipSecondaryAuth}, nil
		})
		resp, err := handler.HandleCodeChallenge(authchallenge.CodeChallenge{
			Kind:                 tc.kind,
			Message:              tc.msg,
			CanSkipSecondaryAuth: tc.canSkipSecondaryAuth,
		})
		if err != nil {
			t.Fatal(err)
		}
		last := captured[len(captured)-1]
		if last.Kind != "code" || last.CodeKind != tc.wantKind || !strings.Contains(last.Message, tc.wantSub) || last.CanSkipSecondaryAuth != tc.canSkipSecondaryAuth {
			t.Fatalf("challenge = %+v, want kind=%q sub=%q canSkip=%v", last, tc.wantKind, tc.wantSub, tc.canSkipSecondaryAuth)
		}
		if resp.SkipSecondaryAuth != tc.skipSecondaryAuth {
			t.Fatalf("response.SkipSecondaryAuth = %v, want %v", resp.SkipSecondaryAuth, tc.skipSecondaryAuth)
		}
	}
}

func TestStripSessionSIDAndSessionClientData(t *testing.T) {
	if got := StripSessionSID(""); got != "" {
		t.Fatalf("StripSessionSID empty = %q, want empty", got)
	}
	if got := StripSessionSID("not-json"); got != "" {
		t.Fatalf("StripSessionSID invalid = %q, want empty", got)
	}

	raw := `{
		"device_id": "dev-123",
		"mac_addresses": ["02:11:22:33:44:55"],
		"server_version_info": {"code":0,"data":{"options":{"tun0rtt":{"enable":true}}}},
		"cookies": [
			{"host":"vpn.example.org","scheme":"https","name":"sid","value":"expired-sid"},
			{"host":"vpn.example.org","scheme":"https","name":"trust_token","value":"keep-me"},
			{"host":"vpn.example.org","scheme":"https","name":"sid","value":"dup-sid"}
		]
	}`
	stripped := StripSessionSID(raw)
	if stripped == "" {
		t.Fatal("expected non-empty stripped JSON")
	}
	if strings.Contains(stripped, "expired-sid") || strings.Contains(stripped, "dup-sid") {
		t.Fatalf("sid cookie was not removed: %s", stripped)
	}
	if !strings.Contains(stripped, "dev-123") || !strings.Contains(stripped, "02:11:22:33:44:55") ||
		!strings.Contains(stripped, "trust_token") || !strings.Contains(stripped, "keep-me") ||
		!strings.Contains(stripped, "tun0rtt") {
		t.Fatalf("expected device identity, version info, and trust cookies preserved: %s", stripped)
	}

	// Verify Session.ClientData returns latest health snapshot.
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/passport/v1/public/authConfig" {
			http.NotFound(w, r)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "new-sid", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "trust_device", Value: "trusted", Path: "/"})
		_, _ = io.WriteString(w, `{"code":0,"data":{"isLogin":1}}`)
	}))
	defer gateway.Close()

	sess := &Session{
		health: sessionHealth{
			gateway: strings.TrimPrefix(gateway.URL, "https://"),
			sid:     "old-sid",
			data: auth.ClientAuthData{
				DeviceID:     "dev-123",
				MACAddresses: []string{"02:11:22:33:44:55"},
			},
			dial: (&net.Dialer{}).DialContext,
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := sess.CheckSession(ctx); err != ErrSessionRotated {
		t.Fatalf("CheckSession = %v, want ErrSessionRotated", err)
	}
	snap, err := sess.ClientData()
	if err != nil {
		t.Fatalf("ClientData failed: %v", err)
	}
	if !strings.Contains(string(snap), "new-sid") || !strings.Contains(string(snap), "trust_device") || !strings.Contains(string(snap), "dev-123") {
		t.Fatalf("ClientData missing latest cookies/device: %s", snap)
	}
}

func TestConnectCanceledAndNilSessionClose(t *testing.T) {
	var nilSession *Session
	if err := nilSession.Close(); err != nil {
		t.Fatalf("(*Session)(nil).Close() = %v, want nil", err)
	}

	t.Run("CancelWhileWaitingManifest", func(t *testing.T) {
		arrived := make(chan struct{}, 1)
		release := make(chan struct{})
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case arrived <- struct{}{}:
			default:
			}
			<-release
		}))
		defer server.Close()
		defer close(release)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		type result struct {
			sess *Session
			err  error
		}
		done := make(chan result, 1)
		go func() {
			sess, err := Connect(ctx, Settings{
				Gateway: server.URL,
				Method:  "auth/smsCheckCode",
				Phone:   "13800138000",
				Domain:  "example.com",
			}, nil)
			done <- result{sess, err}
		}()

		select {
		case <-arrived:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for manifest request")
		}
		cancel()

		select {
		case res := <-done:
			if res.sess != nil {
				_ = res.sess.Close()
				t.Fatalf("expected nil session on cancel, got %+v", res.sess)
			}
			if res.err == nil {
				t.Fatal("expected cancellation error")
			}
			if !errors.Is(res.err, context.Canceled) {
				t.Fatalf("err = %v, want errors.Is(_, context.Canceled)", res.err)
			}
			if res.err.Error() != "登录已取消" {
				t.Fatalf("err.Error() = %q, want 中文提示", res.err.Error())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for Connect to abort")
		}
	})

	t.Run("CancelWhileWaitingChallenge", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/public/manifest":
				_, _ = io.WriteString(w, `{"code":0,"data":{}}`)
			case "/passport/v1/public/authConfig":
				_, _ = io.WriteString(w, `{"code":0,"data":{"isLogin":0,"csrfToken":"csrf1","antiReplayRand":"rand1","authServerInfoList":[{"authType":"auth/smsCheckCode","loginDomain":"example.com","authName":"SMS","authId":"1"}]}}`)
			case "/passport/v1/public/sendSms":
				_, _ = io.WriteString(w, `{"code":0,"data":{"tips":"sent","graphCheckCodeEnable":0}}`)
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		asked := make(chan struct{}, 1)
		type result struct {
			sess *Session
			err  error
		}
		done := make(chan result, 1)
		go func() {
			sess, err := Connect(ctx, Settings{
				Gateway: server.URL,
				Method:  "auth/smsCheckCode",
				Phone:   "13800138000",
				Domain:  "example.com",
			}, func(askCtx context.Context, ch Challenge) (Answer, error) {
				select {
				case asked <- struct{}{}:
				default:
				}
				<-askCtx.Done()
				return Answer{}, askCtx.Err()
			})
			done <- result{sess, err}
		}()

		select {
		case <-asked:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for challenge prompt")
		}
		cancel()

		select {
		case res := <-done:
			if res.sess != nil {
				_ = res.sess.Close()
				t.Fatalf("expected nil session on cancel, got %+v", res.sess)
			}
			if res.err == nil {
				t.Fatal("expected cancellation error")
			}
			if !errors.Is(res.err, context.Canceled) {
				t.Fatalf("err = %v, want errors.Is(_, context.Canceled)", res.err)
			}
			if res.err.Error() != "登录已取消" {
				t.Fatalf("err.Error() = %q, want 中文提示", res.err.Error())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for Connect to abort")
		}
	})
}

func TestChallengeHandlerExternalLoginResolvesRelativeURL(t *testing.T) {
	gateway, _ := url.Parse("https://vpn.example.org")
	var shownURL string
	handler := challengeHandler(context.Background(), gateway, func(_ context.Context, c Challenge) (Answer, error) {
		shownURL = c.URL
		return Answer{Text: "https://vpn.example.org:443/passport/v1/auth/cas?sfDomain=cas1&ticket=ST-1"}, nil
	})
	resp, err := handler.HandleExternalLogin(authchallenge.ExternalLoginChallenge{
		Kind:     authchallenge.ExternalLoginCAS,
		LoginURL: "/passport/v1/public/casLogin?sfDomain=cas1",
	})
	if err != nil {
		t.Fatalf("HandleExternalLogin relative URL failed: %v", err)
	}
	if shownURL != "https://vpn.example.org/passport/v1/public/casLogin?sfDomain=cas1" {
		t.Fatalf("shown URL = %q", shownURL)
	}
	if resp.CallbackURL != "https://vpn.example.org:443/passport/v1/auth/cas?sfDomain=cas1&ticket=ST-1" {
		t.Fatalf("callback URL = %q", resp.CallbackURL)
	}

	customPortGateway, _ := url.Parse("https://vpn.example.org:8443")
	resolved, err := resolveExternalLoginURL("/passport/v1/public/casLogin?sfDomain=cas1", customPortGateway)
	if err != nil || resolved.String() != "https://vpn.example.org:8443/passport/v1/public/casLogin?sfDomain=cas1" {
		t.Fatalf("custom port resolve = %v, %v", resolved, err)
	}

	trimmedRel, err := resolveExternalLoginURL("  /passport/v1/public/casLogin?sfDomain=cas1  ", gateway)
	if err != nil || trimmedRel.String() != "https://vpn.example.org/passport/v1/public/casLogin?sfDomain=cas1" {
		t.Fatalf("trimmed relative resolve = %v, %v", trimmedRel, err)
	}

	abs, err := resolveExternalLoginURL("  https://sso.example.org/login  ", gateway)
	if err != nil || abs.String() != "https://sso.example.org/login" {
		t.Fatalf("absolute https resolve = %v, %v", abs, err)
	}

	for _, bad := range []string{
		"",
		"http://vpn.example.org/passport/v1/public/casLogin",
		"https://:443/passport/v1/public/casLogin",
		"https://:/passport/v1/public/casLogin",
		"//evil.example/passport/v1/public/casLogin",
		`/\evil.example/passport/v1/public/casLogin`,
		"passport/v1/public/casLogin",
		"javascript:alert(1)",
		"https://user@vpn.example.org/login",
	} {
		if got, err := resolveExternalLoginURL(bad, gateway); err == nil {
			t.Errorf("resolveExternalLoginURL(%q) = %q, want error", bad, got)
		}
	}
	for _, badGateway := range []*url.URL{
		nil,
		{Scheme: "http", Host: "vpn.example.org"},
		{Scheme: "https", Host: ":443"},
		{Scheme: "https", Host: ":"},
	} {
		if got, err := resolveExternalLoginURL("/passport/v1/public/casLogin", badGateway); err == nil {
			t.Errorf("resolveExternalLoginURL with bad gateway %v = %q, want error", badGateway, got)
		}
	}
	if sameGateway(nil, gateway) || sameGateway(gateway, nil) ||
		sameGateway(&url.URL{Scheme: "https", Host: ":443"}, &url.URL{Scheme: "https", Host: ""}) {
		t.Fatalf("sameGateway accepted nil or empty hostname")
	}
}
