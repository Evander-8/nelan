package vpn

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func TestAuthenticateATrustReportsVirtualNetworkDomainEnv(t *testing.T) {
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
		case "/passport/v1/public/authConfig":
			fmt.Fprintf(w, `{"code":0,"data":{"csrfToken":"csrf-1","pubKey":%q,"pubKeyExp":"%d","antiReplayRand":"rand-1","isLogin":0,"authServerInfoList":[{"authType":"auth/psw","loginDomain":"local"}]}}`, key.N.Text(16), key.E)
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
			if got := decryptATrustPwd(t, key, body.Password); got != "oldpass_rand-1" {
				t.Errorf("password plaintext = %q", got)
			}
			fmt.Fprint(w, `{"code":0,"data":{"ticket":"tk-1","antiReplayRand":"rand-2","nextService":"auth/authCheck"}}`)
		case "/controller/v1/public/endpointStrategy":
			if r.URL.Query().Get("ticket") != "tk-1" || r.URL.Query().Get("timing") != "pre-login" {
				t.Errorf("endpointStrategy query = %s", r.URL.RawQuery)
			}
			if r.Header.Get("x-sdp-signature") == "" || r.Header.Get("X-Request-Sig") == "" {
				t.Errorf("endpointStrategy signature headers missing")
			}
			fmt.Fprint(w, `{"code":0,"data":{"env":[]}}`)
		case "/controller/v1/public/reportEnv":
			reportSeen = true
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("read reportEnv: %v", err)
			}
			var payload struct {
				Ticket   string         `json:"ticket"`
				DeviceID string         `json:"deviceId"`
				Timing   string         `json:"timing"`
				Failure  []string       `json:"failure"`
				Env      map[string]any `json:"env"`
			}
			if err := json.Unmarshal(raw, &payload); err != nil {
				t.Fatalf("decode reportEnv: %v", err)
			}
			if payload.Ticket != "tk-1" || payload.DeviceID != "dev-keep" || payload.Timing != "pre-login" {
				t.Errorf("reportEnv envelope = %+v", payload)
			}
			if payload.Env["endpoint.uem_client.version"] != atrustUEMClientVersion {
				t.Errorf("endpoint.uem_client.version = %v", payload.Env["endpoint.uem_client.version"])
			}
			if payload.Env["endpoint.sandboxType"] != "WithUem" {
				t.Errorf("endpoint.sandboxType = %v", payload.Env["endpoint.sandboxType"])
			}
			if payload.Env["endpoint.device.type"] != "client" {
				t.Errorf("endpoint.device.type = %v", payload.Env["endpoint.device.type"])
			}
			endpoint, _ := payload.Env["endpoint"].(map[string]any)
			if device, _ := endpoint["device"].(map[string]any); device["type"] != "client" {
				t.Errorf("nested endpoint.device = %#v", endpoint["device"])
			}
			for _, field := range payload.Failure {
				if field == "endpoint.uem_client.version" {
					t.Errorf("endpoint.uem_client.version reported as failed: %v", payload.Failure)
				}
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

func TestAuthenticateATrustSecondaryTOTPChain(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	var tokenSeen bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprintf(w, `{"code":0,"data":{"csrfToken":"csrf-1","pubKey":%q,"pubKeyExp":"%d","antiReplayRand":"rand-1","authServerInfoList":[{"authType":"auth/psw","loginDomain":"local"}]}}`, key.N.Text(16), key.E)
		case "/passport/v1/auth/psw":
			fmt.Fprint(w, `{"code":0,"data":{"ticket":"tk-1","antiReplayRand":"rand-2","nextService":"auth/authCheck"}}`)
		case "/controller/v1/public/endpointStrategy", "/controller/v1/public/reportEnv":
			fmt.Fprint(w, `{"code":0}`)
		case "/passport/v1/auth/authCheck":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "sess-1", Path: "/"})
			fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/token","nextServiceList":[{"authType":"auth/totp","authId":"a1"}]}}`)
		case "/passport/v1/auth/token":
			tokenSeen = true
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode token: %v", err)
			}
			if body["totpToken"] != "123456" || body["username"] != "alice@local" {
				t.Errorf("unexpected token body: %+v", body)
			}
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
	var asked Challenge
	result, err := authenticateATrust(context.Background(), gateway, host, Settings{
		Gateway: server.URL, Method: "auth/psw", Username: "alice", Password: "oldpass", Domain: "local",
	}, nil, func(_ context.Context, ch Challenge) (Answer, error) {
		asked = ch
		return Answer{Text: "123456"}, nil
	})
	if err != nil {
		t.Fatalf("authenticateATrust failed: %v", err)
	}
	if !tokenSeen || asked.Kind != "code" || asked.CodeKind != "totp" {
		t.Fatalf("TOTP challenge not completed: tokenSeen=%v challenge=%+v", tokenSeen, asked)
	}
	if result.Username != "alice" {
		t.Fatalf("username = %q, want alice", result.Username)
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
