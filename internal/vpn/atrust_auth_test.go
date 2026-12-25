package vpn

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestATrustManualPasswordChangeRespectsSecondaryAuth(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, step, check string
		cancel, wantOK    bool
	}{
		{"direct token", "auth/token", "", false, true},
		{"token after check", "auth/authCheck", `{"code":0,"data":{"nextService":"auth/token"}}`, false, true},
		{"cancel token", "auth/token", "", true, false},
		{"check rejected", "auth/authCheck", `{"code":403,"message":"拒绝验证"}`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var verified, submitted atomic.Bool
			gw := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/passport/v1/public/authConfig":
					fmt.Fprintf(w, `{"code":0,"data":{"defaultDomain":"local","pubKey":%q,"pubKeyExp":"%d"}}`, key.N.Text(16), key.E)
				case "/passport/v1/auth/psw":
					fmt.Fprintf(w, `{"code":0,"data":{"ticket":"ticket","nextService":%q}}`, tc.step)
				case "/controller/v1/public/endpointStrategy", "/controller/v1/public/reportEnv":
					fmt.Fprint(w, `{"code":0}`)
				case "/passport/v1/auth/authCheck":
					if tc.check == "" {
						t.Error("unexpected authCheck before the required token challenge")
					}
					fmt.Fprint(w, tc.check)
				case "/passport/v1/auth/token":
					verified.Store(true)
					fmt.Fprint(w, `{"code":0,"data":{}}`)
				case "/passport/v1/security/modifyPwd":
					if !verified.Load() {
						t.Error("password submitted before completing verification")
					}
					submitted.Store(true)
					fmt.Fprint(w, `{"code":0}`)
				default:
					http.NotFound(w, r)
				}
			}))
			defer gw.Close()
			err := ChangePassword(t.Context(), Settings{Gateway: gw.URL, Username: "alice"},
				PasswordChangeRequest{OldPassword: "old", NewPassword: "new"}, func(_ context.Context, ch Challenge) (Answer, error) {
					if ch.Kind != "code" || ch.CodeKind != "totp" {
						t.Fatalf("unexpected challenge: %s/%s", ch.Kind, ch.CodeKind)
					}
					if tc.cancel {
						return Answer{}, context.Canceled
					}
					return Answer{Text: "012345"}, nil
				})
			if (err == nil) != tc.wantOK || verified.Load() != tc.wantOK || submitted.Load() != tc.wantOK {
				t.Fatalf("change result = %v, verified=%t, submitted=%t", err, verified.Load(), submitted.Load())
			}
			if tc.cancel && !errors.Is(err, context.Canceled) {
				t.Fatalf("cancellation was lost: %v", err)
			}
		})
	}
}

func decryptATrustPwd(t *testing.T, key *rsa.PrivateKey, hexCipher string) string {
	t.Helper()
	raw, err := hex.DecodeString(hexCipher)
	if err != nil {
		t.Fatalf("decode cipher: %v", err)
	}
	block := key.Size()
	var out []byte
	for len(raw) > 0 {
		chunk, err := rsa.DecryptPKCS1v15(rand.Reader, key, raw[:block])
		if err != nil {
			t.Fatalf("decrypt chunk: %v", err)
		}
		out = append(out, chunk...)
		raw = raw[block:]
	}
	return string(out)
}

func TestATrustForcedPasswordChangeFlow(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	var attempts atomic.Int32
	var skipSeen atomic.Bool
	var changed, completed atomic.Bool
	var logins atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprintf(w, `{"code":0,"data":{"csrfToken":"csrf-1","pubKey":%q,"pubKeyExp":"%d","antiReplayRand":"rand-1","firstAuth":["auth/psw"],"defaultDomain":"local","authServerInfoList":[{"authType":"auth/psw","loginDomain":"other"},{"authType":"auth/psw","loginDomain":"local"}]}}`, key.N.Text(16), key.E)
		case "/passport/v1/auth/psw":
			var body struct {
				Username string `json:"username"`
				Password string `json:"password"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode auth/psw: %v", err)
			}
			logins.Add(1)
			if completed.Load() {
				want := "alice@local"
				if changed.Load() {
					want = "alice2@local"
				}
				if body.Username != want {
					t.Errorf("retry account = %q, want %q", body.Username, want)
				}
				if _, err := r.Cookie("sid"); err == nil {
					t.Error("retry reused a pre-change SID")
				}
				if _, err := r.Cookie("trusted"); err != nil {
					t.Error("retry lost device trust")
				}
				fmt.Fprint(w, `{"code":0,"data":{"ticket":"tk-1","nextService":"auth/authCheck"}}`)
				return
			}
			if body.Username != "alice@local" {
				t.Errorf("forced password change used %q, want alice@local", body.Username)
			}
			if got := decryptATrustPwd(t, key, body.Password); got != "oldpass_rand-1" {
				t.Errorf("unexpected auth/psw plaintext: %q", got)
			}
			fmt.Fprint(w, `{"code":0,"data":{"ticket":"tk-1","antiReplayRand":"rand-2","nextService":"auth/authCheck"}}`)
		case "/controller/v1/public/reportEnv":
			var payload struct {
				Env      map[string]any `json:"env"`
				Failure  []string       `json:"failure"`
				Timing   string         `json:"timing"`
				Ticket   string         `json:"ticket"`
				DeviceID string         `json:"deviceId"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode reportEnv: %v", err)
			}
			endpoint, _ := payload.Env["endpoint"].(map[string]any)
			device, _ := endpoint["device"].(map[string]any)
			if _, ok := endpoint["uem_client"]; ok {
				t.Error("legacy gateway received an unverified UEM version")
			}
			if device["type"] != "client" {
				t.Errorf("endpoint.device.type = %v, want client", device["type"])
			}
			if payload.Failure == nil || len(payload.Failure) != 0 {
				t.Errorf("legacy gateway must receive an empty failure list, got %#v", payload.Failure)
			}
			if payload.Timing != "pre-login" || payload.Ticket != "tk-1" || payload.DeviceID == "" {
				t.Errorf("unexpected reportEnv envelope: %+v", payload)
			}
			fmt.Fprint(w, `{"code":0}`)
		case "/passport/v1/auth/authCheck":
			if completed.Load() {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "renewed", Path: "/"})
				fmt.Fprint(w, `{"code":0,"data":{}}`)
				return
			}
			fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/token"}}`)
		case "/passport/v1/auth/token":
			http.SetCookie(w, &http.Cookie{Name: "trusted", Value: "device", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "before-change", Path: "/"})
			fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/modifyPwd","modifyPwdCode":75500404,"modifyPwdMessage":"密码已过期，请修改密码","pswStrategy":"{\"enablePswLength\":{\"enable\":1,\"value\":8},\"enablePswCombination\":{\"enable\":true,\"value\":{\"enableNumber\":true,\"enableAllLetter\":true}}}"}}`)
		case "/passport/v1/user/onlineInfo":
			fmt.Fprint(w, `{"code":0,"data":{"username":"alice"}}`)
		case "/controller/v1/user/clientResource":
			fmt.Fprint(w, `{"code":0,"data":{}}`)
		case "/passport/v1/auth/modifyPwd":
			if _, err := r.Cookie("trusted"); err != nil {
				t.Error("password change did not use the verified session")
			}
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse modifyPwd form: %v", err)
			}
			if r.FormValue("skip") == "true" {
				skipSeen.Store(true)
				completed.Store(true)
				fmt.Fprint(w, `{"code":0,"data":{"remainedSkipTimes":2}}`)
				return
			}
			if r.FormValue("newUserName") != "alice2" {
				t.Errorf("expected newUserName=alice2, got %q", r.FormValue("newUserName"))
			}
			if got := decryptATrustPwd(t, key, r.FormValue("oldPassword")); got != "oldpass_rand-2" {
				t.Errorf("unexpected oldPassword plaintext: %q", got)
			}
			newPlain := decryptATrustPwd(t, key, r.FormValue("newPassword"))
			if attempts.Add(1) == 1 {
				if newPlain != "weak_rand-2" {
					t.Errorf("expected weak_rand-2, got %q", newPlain)
				}
				fmt.Fprint(w, `{"code":75500409,"message":"密码长度不足 8 位"}`)
				return
			}
			if newPlain != "Strong123!_rand-2" {
				t.Errorf("expected Strong123!_rand-2, got %q", newPlain)
			}
			changed.Store(true)
			completed.Store(true)
			fmt.Fprint(w, `{"code":0,"data":{"ticket":"tk-2"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	var asked, tokens int
	var renamed, newPwd string
	result, err := authenticateATrust(
		t.Context(), u,
		u.Host,
		Settings{Username: "alice", Password: "oldpass", Method: "auth/psw",
			OnAccountRenamed: func(name, password string) error {
				renamed, newPwd = name, password
				return nil
			}},
		nil,
		func(_ context.Context, ch Challenge) (Answer, error) {
			if ch.CodeKind == "totp" {
				tokens++
				return Answer{Text: "012345"}, nil
			}
			asked++
			if ch.Kind != "password-change" || !ch.CanSkipPasswordChange || !ch.ShowNewUsername {
				t.Fatalf("unexpected challenge: %+v", ch)
			}
			if asked == 1 {
				if !strings.Contains(ch.PolicyHint, "至少 8 位") {
					t.Errorf("expected policy hint, got %q", ch.PolicyHint)
				}
				return Answer{NewPassword: "weak", NewUsername: "alice2"}, nil
			}
			if !strings.Contains(ch.Message, "75500409") && !strings.Contains(ch.Message, "不足 8 位") {
				t.Errorf("expected retry reason in message, got %q", ch.Message)
			}
			return Answer{NewPassword: "Strong123!", NewUsername: "alice2"}, nil
		},
	)
	if err != nil || result.SID != "renewed" || renamed != "alice2" || newPwd != "Strong123!" || tokens != 1 || logins.Load() != 2 {
		t.Fatalf("unexpected result: account=%q tokens=%d logins=%d err=%v", renamed, tokens, logins.Load(), err)
	}

	// Verify skip path on 75500404.
	changed.Store(false)
	completed.Store(false)
	result, err = authenticateATrust(
		t.Context(), u,
		u.Host,
		Settings{Username: "alice", Password: "oldpass", Method: "auth/psw"},
		nil,
		func(_ context.Context, ch Challenge) (Answer, error) {
			if ch.CodeKind == "totp" {
				return Answer{Text: "012345"}, nil
			}
			return Answer{SkipPasswordChange: true}, nil
		},
	)
	if err != nil || result.SID != "renewed" || changed.Load() || !skipSeen.Load() || logins.Load() != 4 {
		t.Fatalf("unexpected skip result: changed=%v skipSeen=%v err=%v", changed.Load(), skipSeen.Load(), err)
	}
}

func TestATrustManualSecurityModifyPwdFlow(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	var securityCalled atomic.Bool

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprintf(w, `{"code":0,"data":{"csrfToken":"csrf-1","pubKey":%q,"pubKeyExp":"%d","antiReplayRand":"rand-1","defaultDomain":"corp","authServerInfoList":[{"authType":"auth/psw","loginDomain":"corp"},{"authType":"auth/psw","loginDomain":"local"}]}}`, key.N.Text(16), key.E)
		case "/passport/v1/auth/psw":
			var login struct{ Username string }
			if err := json.NewDecoder(r.Body).Decode(&login); err != nil || login.Username != "alice@local" {
				t.Errorf("manual password change used %q, want explicit alice@local, err = %v", login.Username, err)
			}
			fmt.Fprint(w, `{"code":0,"data":{"ticket":"tk-1","antiReplayRand":"rand-2","nextService":"auth/authCheck"}}`)
		case "/controller/v1/public/reportEnv":
			fmt.Fprint(w, `{"code":0}`)
		case "/passport/v1/auth/authCheck":
			fmt.Fprint(w, `{"code":0,"data":{"nextService":""}}`)
		case "/passport/v1/security/modifyPwd":
			securityCalled.Store(true)
			var body struct {
				OldPassword string `json:"oldPassword"`
				NewPassword string `json:"newPassword"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode security/modifyPwd: %v", err)
			}
			if decryptATrustPwd(t, key, body.OldPassword) != "oldpass_rand-2" ||
				decryptATrustPwd(t, key, body.NewPassword) != "NewStrong#1_rand-2" {
				t.Errorf("unexpected encrypted passwords in security/modifyPwd")
			}
			fmt.Fprint(w, `{"code":0,"message":"ok"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var notified string
	err = changePasswordATrust(
		context.Background(),
		Settings{
			Gateway:  srv.URL,
			Domain:   "local",
			Username: "alice",
			OnPasswordChanged: func(next string) {
				notified = next
			},
		},
		PasswordChangeRequest{OldPassword: "oldpass", NewPassword: "NewStrong#1"},
		nil,
	)
	if err != nil {
		t.Fatalf("changePasswordATrust failed: %v", err)
	}
	if !securityCalled.Load() || notified != "NewStrong#1" {
		t.Fatalf("expected security/modifyPwd and callback, called=%v notified=%q", securityCalled.Load(), notified)
	}
}

func TestATrustPasswordChangeStopsAtEndpointRejection(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprintf(w, `{"code":0,"data":{"pubKey":%q,"pubKeyExp":"%d"}}`, key.N.Text(16), key.E)
		case "/passport/v1/auth/psw":
			fmt.Fprint(w, `{"code":0,"data":{"ticket":"tk","nextService":"auth/authCheck"}}`)
		case "/controller/v1/public/endpointStrategy":
			fmt.Fprint(w, `{"code":0,"data":{"env":[{"type":"var","name":"endpoint.mac_addresses"}]}}`)
		case "/controller/v1/public/reportEnv":
			var body struct {
				DeviceID string `json:"deviceId"`
				Env      struct {
					Endpoint struct {
						MAC []string `json:"mac_addresses"`
					} `json:"endpoint"`
				} `json:"env"`
				Failure []string `json:"failure"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			if body.DeviceID != "dev-keep" || len(body.Env.Endpoint.MAC) != 1 || body.Env.Endpoint.MAC[0] != "02:11:22:33:44:55" || len(body.Failure) > 0 {
				t.Error("password change lost saved identity")
			}
			fmt.Fprint(w, `{"code":0}`)
		case "/passport/v1/auth/authCheck":
			fmt.Fprint(w, `{"code":73700002,"message":"acl check not passed('L000001'): EndpointVarsIncompleted"}`)
		default:
			t.Errorf("unexpected call after failed authentication: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	resume, err := json.Marshal(testClientAuthData(strings.TrimPrefix(srv.URL, "https://"), "dev-keep", "02:11:22:33:44:55"))
	if err != nil {
		t.Fatal(err)
	}
	settings := Settings{Gateway: srv.URL, Username: "alice", Resume: resume, OnPasswordChanged: func(string) {
		t.Error("password change callback after gateway rejection")
	}}
	err = changePasswordATrust(t.Context(), settings, PasswordChangeRequest{OldPassword: "oldpass", NewPassword: "unused"}, nil)
	if err == nil || !strings.Contains(err.Error(), "73700002") || !strings.Contains(err.Error(), "L000001") {
		t.Fatalf("unexpected error: %v", err)
	}
}
