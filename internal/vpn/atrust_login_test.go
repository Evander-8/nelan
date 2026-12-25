package vpn

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestAuthenticateATrustReportsRequestedEnv(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var sequence []string
	record := func(path string) {
		mu.Lock()
		sequence = append(sequence, path)
		mu.Unlock()
	}
	var reportSeen bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r.URL.Path)
		switch r.URL.Path {
		case "/controller/v1/public/endpointStrategy", "/controller/v1/public/reportEnv", "/passport/v1/auth/authCheck":
			cookie, err := r.Cookie("prelogin")
			if err != nil || cookie.Value != "session-1" || r.Header.Get("x-csrf-token") != "csrf-1" {
				t.Errorf("%s lost the login session", r.URL.Path)
			}
		}
		if !strings.Contains(r.UserAgent(), atrustOSFamily()) {
			t.Errorf("%s user agent does not identify local OS", r.URL.Path)
		}
		if want := map[string]string{"windows": "Windows", "darwin": "Mac", "linux": "Linux"}[runtime.GOOS]; want != "" && r.URL.Query().Get("platform") != want {
			t.Errorf("%s platform = %q, want %q", r.URL.Path, r.URL.Query().Get("platform"), want)
		}
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprintf(w, `{"code":0,"data":{"csrfToken":"csrf-1","pubKey":%q,"pubKeyExp":"%d","antiReplayRand":"rand-1","isLogin":0,"firstAuth":["auth/psw"],"defaultDomain":"local","authServerInfoList":[{"authType":"auth/psw","loginDomain":"corp"},{"authType":"auth/psw","loginDomain":"local"}]}}`, key.N.Text(16), key.E)
		case "/passport/v1/auth/psw":
			rawEnv, _ := base64.StdEncoding.DecodeString(r.Header.Get("x-sdp-env"))
			if !strings.Contains(string(rawEnv), `"deviceId":"dev-keep"`) {
				t.Errorf("x-sdp-env = %s, want persisted device id", rawEnv)
			}
			var body struct {
				Username string `json:"username"`
				Password string `json:"password"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode psw: %v", err)
			}
			if body.Username != "alice@local" {
				t.Errorf("login username = %q, want gateway default alice@local", body.Username)
			}
			if got := decryptATrustPwd(t, key, body.Password); got != "oldpass_rand-1" {
				t.Errorf("password plaintext = %q", got)
			}
			http.SetCookie(w, &http.Cookie{Name: "prelogin", Value: "session-1", Path: "/", Secure: true})
			fmt.Fprint(w, `{"code":0,"data":{"ticket":"tk-1","antiReplayRand":"rand-2","nextService":"auth/authCheck"}}`)
		case "/controller/v1/public/endpointStrategy":
			if r.URL.Query().Get("ticket") != "tk-1" || r.URL.Query().Get("timing") != "pre-login" {
				t.Errorf("endpointStrategy query = %s", r.URL.RawQuery)
			}
			if r.Header.Get("x-sdp-signature") == "" || r.Header.Get("X-Request-Sig") == "" {
				t.Errorf("endpointStrategy signature headers missing")
			}
			fmt.Fprint(w, `{"code":0,"data":{"env":[
				{"type":"var","name":"endpoint.os.family"},
				{"type":"var","name":"endpoint.device.type"},
				{"type":"var","name":"endpoint.uem_client.secure_events"}
			],"reportItems":[
				{"type":"var","name":"endpoint.os.version"},
				{"type":"fn","name":"customCheck","bindId":"check1"}
			]}}`)
		case "/controller/v1/public/reportEnv":
			reportSeen = true
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read reportEnv: %v", err)
				return
			}
			var payload struct {
				Ticket   string         `json:"ticket"`
				DeviceID string         `json:"deviceId"`
				AccessIP *string        `json:"accessIp"`
				Timing   string         `json:"timing"`
				Failure  []string       `json:"failure"`
				Env      map[string]any `json:"env"`
			}
			if err := json.Unmarshal(raw, &payload); err != nil {
				t.Errorf("decode reportEnv: %v", err)
				return
			}
			if payload.Ticket != "tk-1" || payload.DeviceID != "dev-keep" || payload.Timing != "pre-login" {
				t.Errorf("reportEnv envelope = %+v", payload)
			}
			if payload.AccessIP == nil || *payload.AccessIP != "" {
				t.Error("expected the pre-login accessIp placeholder")
			}
			if len(payload.Env) != 5 || payload.Env["endpoint.device_id"] != payload.DeviceID || payload.Env["endpoint.mac_addresses"] == nil {
				t.Error("unexpected report fields or device identity")
			}
			if payload.Env["endpoint.device.type"] != "client" || payload.Env["endpoint"] != nil {
				t.Error("expected flat endpoint variables")
			}
			if payload.Env["endpoint.os.family"] != atrustOSFamily() || payload.Env["endpoint.os.version"] == nil {
				t.Error("missing requested OS information")
			}
			if !slices.Equal(payload.Failure, []string{"endpoint.uem_client.secure_events", "customCheck.check1"}) {
				t.Errorf("uncollected environment checks = %v", payload.Failure)
			}
			wantSig := atrustHMAC(deriveTestSignKey("", "", ""), append([]byte(r.URL.RequestURI()), raw...))
			if r.Header.Get("X-Request-Sig") != wantSig || r.Header.Get("x-sdp-signature") != wantSig {
				t.Errorf("reportEnv signatures = (%q, %q), want %q", r.Header.Get("X-Request-Sig"), r.Header.Get("x-sdp-signature"), wantSig)
			}
			fmt.Fprint(w, `{"code":0}`)
		case "/passport/v1/auth/authCheck":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "sess-1", Path: "/"})
			fmt.Fprint(w, `{"code":0,"data":{"nextService":""}}`)
		case "/passport/v1/user/onlineInfo":
			fmt.Fprint(w, `{"code":0,"data":{"username":"alice"}}`)
		case "/controller/v1/user/clientResource":
			var request struct {
				Resources map[string]struct {
					Params map[string]string `json:"params"`
				} `json:"resourceType"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.Resources["uemVirtualNet"].Params["action"] != "login" || request.Resources["uemSpace"].Params["action"] != "login" {
				t.Error("expected independent virtual network and workspace resource requests")
			}
			fmt.Fprint(w, `{"code":0,"data":{"appList":{"data":{"appInfo":[]}}}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "https://")
	resume, err := json.Marshal(testClientAuthData(host, "dev-keep", "02:11:22:33:44:55"))
	if err != nil {
		t.Fatal(err)
	}
	gateway, _ := url.Parse(server.URL)
	settings := Settings{
		Gateway:  server.URL,
		Method:   "auth/psw",
		Username: "alice",
		Password: "oldpass",
		Domain:   "local",
		Resume:   resume,
	}
	result, err := authenticateATrust(context.Background(), gateway, host, settings, nil, nil)
	if err != nil {
		t.Fatalf("authenticateATrust failed: %v", err)
	}
	if !reportSeen {
		t.Fatal("reportEnv was not requested")
	}
	if result.Username != "alice" || result.SID != "sess-1" {
		t.Fatalf("unexpected result: username=%q sid=%q", result.Username, result.SID)
	}
	if result.ClientData.DeviceID != "dev-keep" || len(result.ClientData.MACAddresses) != 1 {
		t.Fatalf("device identity not preserved: %+v", result.ClientData)
	}
	if len(result.ClientData.Cookies) == 0 || len(result.ResourceData) == 0 {
		t.Fatalf("missing session cookies or resource data: %+v", result.ClientData)
	}
	wantOrder := []string{
		"/passport/v1/public/authConfig",
		"/passport/v1/auth/psw",
		"/controller/v1/public/endpointStrategy",
		"/controller/v1/public/reportEnv",
		"/passport/v1/auth/authCheck",
		"/passport/v1/user/onlineInfo",
		"/controller/v1/user/clientResource",
	}
	if strings.Join(sequence, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("request order = %v, want %v", sequence, wantOrder)
	}
}

func TestATrustIncompleteEndpointVars(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/controller/v1/public/endpointStrategy":
			fmt.Fprint(w, `{"code":0,"data":{"env":[
				{"type":"var","name":"endpoint.os.arch"},
				{"type":"var","name":"endpoint.edr_agentid"},
				{"type":"fn","name":"private-check","bindId":"private-binding"},
				{"type":"var","name":"endpoint.private_field"}
			]}}`)
		case "/controller/v1/public/reportEnv":
			fmt.Fprint(w, `{"code":0,"data":{"reason":"EndpointVarsNotFound","detail":"private-data"}}`)
		case "/passport/v1/auth/authCheck":
			fmt.Fprint(w, `{"code":73700002,"message":"acl check not passed(‘L000001’): EndpointVarsIncompleted ticket=private-ticket","data":{"policyId":"private-policy"}}`)
		default:
			t.Errorf("unexpected call after ACL rejection: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	s := newATrustPwdSession(strings.TrimPrefix(server.URL, "https://"), nil, nil)
	defer s.httpClient.CloseIdleConnections()
	s.ticket = "private-ticket"
	if err := s.reportEnv(t.Context()); err != nil {
		t.Fatal(err)
	}
	_, err := s.continueAuth(t.Context(), atrustAuthStep{Service: "auth/authCheck"})
	err = localizeATrustError(err)
	if err == nil {
		t.Fatal("gateway rejection was ignored")
	}
	for _, text := range []string{"认证检查", "73700002", "L000001", "终端环境信息不完整", "endpoint.edr_agentid", "上报响应提示 EndpointVarsNotFound", "管理员"} {
		if !strings.Contains(err.Error(), text) {
			t.Errorf("expected %q in %q", text, err)
		}
	}
	for _, text := range []string{"private", s.deviceID, "endpoint.os.arch"} {
		if strings.Contains(err.Error(), text) {
			t.Errorf("unexpected data in diagnostic: %s", err)
		}
	}
}

func TestAuthenticateATrustSecondaryTokenChain(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	const viaCheck = `{"ticket":"tk-1","antiReplayRand":"rand-2","nextService":"auth/authCheck"}`
	for _, tc := range []struct {
		name, passwordData, checkData, codeKind string
	}{
		{
			name:         "TOTP after authCheck",
			passwordData: viaCheck,
			checkData:    `{"nextService":"auth/token","nextServiceList":[{"authType":"auth/totp","authId":"a1"}]}`,
			codeKind:     "totp",
		},
		{
			name:         "TOTP directly after password",
			passwordData: `{"ticket":"tk-1","nextService":"auth/token","nextServiceList":[{"authType":"auth/token","subType":"totp","authId":"a1"}]}`,
			codeKind:     "totp",
		},
		{
			name:         "token without type after password",
			passwordData: `{"ticket":"tk-1","nextService":"auth/token"}`,
			codeKind:     "totp",
		},
		{
			name:         "token without subtype after authCheck",
			passwordData: viaCheck,
			checkData:    `{"nextService":"auth/token","nextServiceList":[{"authType":"auth/token","authId":"a1"}]}`,
			codeKind:     "totp",
		},
		{
			name:         "default token subtype after authCheck",
			passwordData: viaCheck,
			checkData:    `{"nextService":"auth/token","nextServiceList":[{"authType":"auth/token","subType":"default"}]}`,
			codeKind:     "totp",
		},
		{
			name:         "RADIUS directly after password",
			passwordData: `{"ticket":"tk-1","nextService":"auth/token","nextServiceList":[{"authType":"auth/radius","authId":"a2"}]}`,
			codeKind:     "radius",
		},
		{
			name:         "RADIUS subtype in service list only",
			passwordData: `{"ticket":"tk-1","nextServiceList":[{"authType":"auth/token","subType":" RADIUS "}]}`,
			codeKind:     "radius",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testATrustSecondaryToken(t, key, tc.passwordData, tc.checkData, tc.codeKind)
		})
	}
}

func TestATrustTokenStepPrefersExplicitMethod(t *testing.T) {
	step := atrustStepFromData(atrustModifyPwdData{
		NextService: "auth/token",
		NextServiceList: []atrustAuthServiceInfo{
			{AuthType: "auth/sms", AuthID: "sms"},
			{AuthType: "auth/token", AuthID: "generic"},
			{AuthType: "auth/challenge", AuthID: "challenge"},
		},
	})
	if step.Service != "auth/challenge" || step.AuthID != "challenge" {
		t.Fatalf("unexpected challenge step: %+v", step)
	}
}

func TestATrustAuthChainAcceptsLastAllowedStep(t *testing.T) {
	for _, steps := range []int{atrustMaxAuthSteps, atrustMaxAuthSteps + 1} {
		var count atomic.Int32
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if int(count.Add(1)) < steps {
				fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/authCheck"}}`)
				return
			}
			fmt.Fprint(w, `{"code":0,"data":{}}`)
		}))
		sess := newATrustPwdSession(strings.TrimPrefix(server.URL, "https://"), nil, nil)
		_, err := sess.continueAuth(t.Context(), atrustAuthStep{Service: "auth/authCheck"})
		sess.httpClient.CloseIdleConnections()
		server.Close()
		if (err == nil) != (steps == atrustMaxAuthSteps) || count.Load() != atrustMaxAuthSteps {
			t.Fatalf("chain length %d: requests=%d error=%v", steps, count.Load(), err)
		}
	}
}

func TestATrustUnknownTokenMethodDoesNotPromptForTOTP(t *testing.T) {
	ctx := context.Background()
	sess := &atrustPwdSession{challenges: challengeHandler(ctx, nil, func(context.Context, Challenge) (Answer, error) {
		t.Error("unexpected prompt for unsupported token method")
		return Answer{}, context.Canceled
	})}
	for _, service := range []atrustAuthServiceInfo{
		{AuthType: "auth/token", SubType: "unknown"},
		{AuthType: "auth/unknown"},
	} {
		step := atrustStepFromData(atrustModifyPwdData{
			NextService:     "auth/token",
			NextServiceList: []atrustAuthServiceInfo{service},
		})
		if _, err := sess.continueAuth(ctx, step); err == nil {
			t.Errorf("accepted unsupported token method %+v", service)
		}
	}
}

func TestATrustTokenChallengeFailure(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/passport/v1/auth/token" {
			t.Errorf("unexpected request: %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"code":75500001,"message":"动态口令不正确"}`)
	}))
	defer server.Close()
	gateway, _ := url.Parse(server.URL)
	sess := newATrustPwdSession(gateway.Host, nil, nil)
	defer sess.httpClient.CloseIdleConnections()
	ctx := context.Background()
	step := atrustStepFromData(atrustModifyPwdData{NextService: "auth/token"})
	sess.challenges = challengeHandler(ctx, gateway, func(context.Context, Challenge) (Answer, error) {
		return Answer{}, context.Canceled
	})
	if _, err := sess.continueAuth(ctx, step); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled challenge returned %v", err)
	}
	sess.challenges = challengeHandler(ctx, gateway, func(context.Context, Challenge) (Answer, error) {
		return Answer{Text: "000000"}, nil
	})
	_, err := sess.continueAuth(ctx, step)
	if err == nil || !strings.Contains(err.Error(), "动态口令不正确") || !strings.Contains(err.Error(), "75500001") {
		t.Fatalf("gateway rejection returned %v", err)
	}
}

func testATrustSecondaryToken(t *testing.T, key *rsa.PrivateKey, passwordData, checkData, codeKind string) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprintf(w, `{"code":0,"data":{"csrfToken":"csrf-1","pubKey":%q,"pubKeyExp":"%d","antiReplayRand":"rand-1","authServerInfoList":[{"authType":"auth/psw","loginDomain":"local"}]}}`, key.N.Text(16), key.E)
		case "/passport/v1/auth/psw":
			fmt.Fprintf(w, `{"code":0,"data":%s}`, passwordData)
		case "/controller/v1/public/endpointStrategy", "/controller/v1/public/reportEnv":
			fmt.Fprint(w, `{"code":0}`)
		case "/passport/v1/auth/authCheck":
			if checkData == "" {
				t.Error("unexpected authCheck before token verification")
				http.NotFound(w, r)
				return
			}
			fmt.Fprintf(w, `{"code":0,"data":%s}`, checkData)
		case "/passport/v1/auth/token":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode token: %v", err)
			}
			if r.Method != http.MethodPost || body[codeKind+"Token"] != "012345" || body["username"] != "alice@local" {
				t.Errorf("unexpected token body: %+v", body)
			}
			if codeKind == "totp" && (body["action"] != "auth" || body["isPrevEffect"] != false || body["skipSecondaryAuth"] != float64(0)) {
				t.Errorf("unexpected TOTP parameters: %+v", body)
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "sess-1", Path: "/"})
			fmt.Fprint(w, `{"code":0,"data":{"nextService":""}}`)
		case "/passport/v1/user/onlineInfo":
			fmt.Fprint(w, `{"code":0,"data":{"username":"alice"}}`)
		case "/controller/v1/user/clientResource":
			fmt.Fprint(w, `{"code":0,"data":{}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "https://")
	gateway, _ := url.Parse(server.URL)
	var prompts int
	result, err := authenticateATrust(context.Background(), gateway, host, Settings{
		Gateway: server.URL, Method: "auth/psw", Username: "alice", Password: "oldpass", Domain: "local",
	}, nil, func(_ context.Context, ch Challenge) (Answer, error) {
		prompts++
		if ch.Kind != "code" || ch.CodeKind != codeKind || !ch.CanSkipSecondaryAuth {
			t.Fatalf("unexpected %s challenge: %+v", codeKind, ch)
		}
		return Answer{Text: "012345"}, nil
	})
	if err != nil {
		t.Fatalf("authenticateATrust failed: %v", err)
	}
	if prompts != 1 || result.Username != "alice" || result.SID != "sess-1" {
		t.Fatalf("unexpected login result: prompts=%d username=%q sid=%q", prompts, result.Username, result.SID)
	}
}

func TestNormalizeATrustPhone(t *testing.T) {
	local := "13800138000"
	international := "+" + "1-202-555-0147"
	for _, tc := range []struct {
		name, input, want string
	}{
		{"mainland mobile", local, "86-" + local},
		{"mainland mobile with spaces", "  " + local + "  ", "86-" + local},
		{"already prefixed", "86-" + local, "86-" + local},
		{"international number", international, international},
		{"non-mobile digits", "12800138000", "12800138000"},
		{"non-phone identity", "alice", "alice"},
		{"email identity", "alice@example.test", "alice@example.test"},
		{"empty", "   ", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizeATrustPhone(tc.input); got != tc.want {
				t.Fatalf("normalizeATrustPhone(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestATrustPrimarySMSNormalizesMainlandMobileOnce(t *testing.T) {
	phone := "13800138000"
	wantPhone := "86-" + phone
	var sends atomic.Int32
	var prompts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprint(w, `{"code":0,"data":{"csrfToken":"csrf-1","isLogin":0,"authServerInfoList":[{"authType":"auth/smsCheckCode","loginDomain":"sms"}]}}`)
		case "/passport/v1/public/sendSms":
			sends.Add(1)
			var payload struct {
				Phone string `json:"phone"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode sendSms: %v", err)
			}
			if payload.Phone != wantPhone+"@sms" {
				t.Errorf("sendSms phone = %q, want %q", payload.Phone, wantPhone+"@sms")
				fmt.Fprint(w, `{"code":10000001,"message":"mobile number invalid"}`)
				return
			}
			fmt.Fprint(w, `{"code":0,"data":{"graphCheckCodeEnable":0}}`)
		case "/passport/v1/auth/smsCheckCode":
			var payload struct {
				Code  string `json:"code"`
				Phone string `json:"phone"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode smsCheckCode: %v", err)
			}
			if payload.Phone != wantPhone+"@sms" || payload.Code != "123456" {
				t.Errorf("smsCheckCode payload = %+v, want phone %q", payload, wantPhone+"@sms")
			}
			fmt.Fprint(w, `{"code":0,"data":{"ticket":"tk-1","graphCheckCodeEnable":0}}`)
		case "/controller/v1/public/endpointStrategy", "/controller/v1/public/reportEnv":
			fmt.Fprint(w, `{"code":0}`)
		case "/passport/v1/auth/authCheck":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "sess-1", Path: "/"})
			fmt.Fprint(w, `{"code":0,"data":{}}`)
		case "/passport/v1/user/onlineInfo":
			fmt.Fprint(w, `{"code":0,"data":{"username":"alice"}}`)
		case "/controller/v1/user/clientResource":
			fmt.Fprint(w, `{"code":0,"data":{}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "https://")
	gateway, _ := url.Parse(server.URL)
	result, err := authenticateATrust(t.Context(), gateway, host, Settings{
		Gateway: server.URL, Method: "auth/smsCheckCode", Phone: phone, Domain: "sms",
	}, nil, func(_ context.Context, ch Challenge) (Answer, error) {
		prompts.Add(1)
		if ch.Kind != "code" || ch.CodeKind != "sms" {
			t.Fatalf("unexpected challenge: %+v", ch)
		}
		return Answer{Text: "123456"}, nil
	})
	if err != nil {
		t.Fatalf("authenticateATrust failed: %v", err)
	}
	if sends.Load() != 1 || prompts.Load() != 1 || result.SID != "sess-1" {
		t.Fatalf("sends=%d prompts=%d sid=%q", sends.Load(), prompts.Load(), result.SID)
	}
}

func TestATrustResourceAdmissionBeforeSessionExport(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"legacy", `{"data":{"appList":{"data":{}}}}`, ""},
		{"optional module unavailable", `{"code":0,"data":{"uemSpace":{"code":404}}}`, ""},
		{"virtual net unavailable", `{"code":0,"data":{"uemVirtualNet":{"code":404}}}`, ""},
		{"virtual net rejected", `{"code":0,"data":{"uemVirtualNet":{"code":73700002,"data":{"reason":"EndpointVarsNotFound"}}}}`, "虚拟网络域策略"},
		{"virtual net empty", `{"code":0,"data":{"uemVirtualNet":{"code":0,"data":{"domain":[],"policy":{}}}}}`, ""},
		{"virtual net malformed", `{"code":0,"data":{"uemVirtualNet":{"data":{"domain":{},"policy":{}}}}}`, "虚拟网络域策略格式无效"},
		{"virtual net missing default", `{"data":{"uemVirtualNet":{"data":{"domain":[{"domainId":"private"}],"policy":{"settings":{"defaultDomain":"unknown"}}}}}}`, "默认域"},
		{"virtual net duplicate", `{"data":{"uemVirtualNet":{"data":{"domain":[{"domainId":"private"},{"domainId":"private"}],"policy":{"settings":{"defaultDomain":"private"}}}}}}`, "重复"},
		{"virtual net assigned", `{"data":{"uemVirtualNet":{"data":{"domain":[{"domainId":"first"},{"domainId":"private","netController":{"settings":{"inboundRules":[],"outboundRules":[]}}}],"policy":{"settings":{"defaultDomain":"private"}}}}}}`, "2 个虚拟网络域"},
		{"virtual net error", `{"data":{"uemVirtualNet":{"code":"51000","message":"private-policy"}}}`, "51000"},
		{"policy accepted", `{"code":0,"data":{"uemSpace":{"code":"0"},"sdpPolicy":{"code":0}}}`, ""},
		{"resource denied", `{"code":73700002,"data":{"reason":"EndpointVarsNotFound","policyCode":"L000001"}}`, "L000001"},
		{"component required", `{"code":0,"data":{"uemSpace":{"code":"75500000","message":"Virtual network domain component required"}}}`, "虚拟网络域组件"},
		{"policy denied", `{"code":0,"data":{"sdpPolicy":{"code":73700002,"data":{"reason":"EndpointVarsIncompleted","policyId":"private"}}}}`, "EndpointVarsIncompleted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "private", Path: "/"})
				fmt.Fprint(w, tc.body)
			}))
			defer server.Close()
			s := newATrustPwdSession(strings.TrimPrefix(server.URL, "https://"), nil, nil)
			defer s.httpClient.CloseIdleConnections()
			result, err := s.finishLogin(t.Context(), "alice")
			if requests.Load() != 1 {
				t.Fatal("resource request replayed")
			}
			if tc.want == "" {
				if err != nil || result == nil || string(result.ResourceData) != tc.body {
					t.Fatalf("resource response not preserved: %v", err)
				}
				return
			}
			err = localizeATrustError(err)
			if result != nil || err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "private") {
				t.Fatalf("admission error = %v", err)
			}
		})
	}
}

func TestATrustClientResourceUsesBoundedEndpointLimit(t *testing.T) {
	var bodySize atomic.Int64
	const prefix = `{"code":0,"data":"`
	const suffix = `"}`
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, prefix)
		_, _ = io.WriteString(w, strings.Repeat("x", int(bodySize.Load())))
		_, _ = io.WriteString(w, suffix)
	}))
	defer server.Close()

	sess := newATrustPwdSession(strings.TrimPrefix(server.URL, "https://"), nil, nil)
	defer sess.httpClient.CloseIdleConnections()
	ctx := t.Context()

	// A resource response larger than the default endpoint limit is accepted.
	bodySize.Store(atrustMaxResponseBytes + 1<<20)
	body, err := sess.clientResource(ctx)
	if err != nil || len(body) <= atrustMaxResponseBytes {
		t.Fatalf("clientResource within endpoint limit: len=%d err=%v", len(body), err)
	}

	// The resource endpoint has its own finite upper bound.
	bodySize.Store(atrustMaxClientResourceBytes)
	if _, err := sess.clientResource(ctx); err == nil || !strings.Contains(err.Error(), "响应过大") {
		t.Fatalf("clientResource above endpoint limit error = %v", err)
	}

	// Other authentication endpoints keep the smaller default limit.
	bodySize.Store(atrustMaxResponseBytes)
	if _, err := sess.getJSON(ctx, "/passport/v1/public/authConfig", nil, "authConfig"); err == nil || !strings.Contains(err.Error(), "响应过大") {
		t.Fatalf("authConfig above default limit error = %v", err)
	}
}

func deriveTestSignKey(mod, exp, challenge string) []byte {
	first := sha256.Sum256([]byte(mod + exp + atrustSignatureSalt))
	second := sha256.Sum256([]byte(strings.ToUpper(fmt.Sprintf("%x", first)) + challenge))
	key := make([]byte, len(first))
	for i := range key {
		key[i] = first[i] ^ second[i]
	}
	return key
}

func testClientAuthData(host, deviceID, mac string) map[string]any {
	return map[string]any{
		"cookies": []map[string]string{
			{"host": host, "scheme": "https", "name": "tid", "value": "trust"},
		},
		"device_id":     deviceID,
		"mac_addresses": []string{mac},
	}
}
