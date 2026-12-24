package vpn

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mythologyli/zju-connect/client/atrust/auth"
)

func TestBindingReasonAndPendingIdentity(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	var binds, prompts atomic.Int32
	var device atomic.Value
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprintf(w, `{"code":0,"data":{"csrfToken":"csrf","pubKey":%q,"pubKeyExp":"%d","antiReplayRand":"rnd","authServerInfoList":[{"authType":"auth/psw","loginDomain":"local"}]}}`, key.N.Text(16), key.E)
		case "/passport/v1/auth/psw":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "partial", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "temporary", Value: "unverified", Path: "/"})
			io.WriteString(w, `{"code":0,"data":{"ticket":"test","nextService":"auth/bindAuthDevice"}}`)
		case "/controller/v1/public/endpointStrategy":
			io.WriteString(w, `{"code":0}`)
		case "/controller/v1/public/reportEnv":
			var body struct{ DeviceID string }
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.DeviceID == "" {
				t.Error("missing endpoint identity")
			}
			if prev := device.Load(); prev != nil && prev != body.DeviceID {
				t.Error("approval retry used a different device ID")
			}
			device.Store(body.DeviceID)
			io.WriteString(w, `{"code":0}`)
		case "/passport/v1/auth/bindAuthDevice":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || r.Method != "POST" ||
				r.Header.Get("x-csrf-token") != "csrf" || body["unbindList"] != "[]" {
				t.Error("unexpected binding request")
			}
			switch binds.Add(1) {
			case 1:
				if body["reason"] != "" {
					t.Error("reason must be provided by the user")
				}
				io.WriteString(w, `{"code":75500004,"message":"Failed"}`)
			case 2:
				if body["reason"] != "申请办公使用" {
					t.Error("reason lost")
				}
				io.WriteString(w, `{"code":75500501,"message":"Failed"}`)
			case 3:
				io.WriteString(w, `{"code":75500501}`)
			default:
				t.Error("unsolicited additional request")
			}
		default:
			t.Errorf("unexpected step before approval: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	var saved []byte
	settings := Settings{Method: "auth/psw", Username: "alice", Password: "user-input", Save: func(raw []byte) error { saved = raw; return nil }}
	for range 2 {
		_, err := authenticateATrust(t.Context(), u, u.Host, settings, nil, func(_ context.Context, ch Challenge) (Answer, error) {
			if ch.Kind != "device-reason" {
				t.Fatalf("wrong challenge %s", ch.Kind)
			}
			prompts.Add(1)
			return Answer{Text: "  申请办公使用  "}, nil
		})
		if !errors.Is(err, ErrDeviceApprovalPending) {
			t.Fatalf("pending = %v", err)
		}
		var identity auth.ClientAuthData
		if err := json.Unmarshal(saved, &identity); err != nil || identity.DeviceID != device.Load() || len(identity.MACAddresses) == 0 || len(identity.Cookies) != 0 {
			t.Fatal("missing device identity or persisted unverified cookies")
		}
		settings.Resume = saved
	}
	if binds.Load() != 3 || prompts.Load() != 1 {
		t.Fatalf("requests = %d, prompts = %d", binds.Load(), prompts.Load())
	}
}

func TestBindingIncludesOnlyExplicitlySelectedDevices(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		switch requests.Add(1) {
		case 1:
			io.WriteString(w, `{"code":75500311,"data":{"bindStatus":1,"curBindNum":2,"bindNumLimit":2,"trustedDeviceList":[{"id":"first","deviceName":"Laptop A"},{"id":"second","deviceName":"Laptop B"}]}}`)
		case 2, 3:
			if body["unbindList"] != `["second"]` {
				t.Error("unexpected device IDs")
			}
			if body["reason"] == "" {
				io.WriteString(w, `{"code":75500004}`)
			} else {
				io.WriteString(w, `{"code":0,"data":{"nextServiceList":[{"authType":"auth/totp"}]}}`)
			}
		default:
			t.Error("binding loop")
		}
	}))
	defer server.Close()
	ask := func(_ context.Context, ch Challenge) (Answer, error) {
		switch {
		case ch.Kind == "device-reason":
			return Answer{Text: "换用新办公电脑"}, nil
		case ch.CodeKind == "device" && strings.Contains(ch.Message, "Laptop B"):
			return Answer{Text: "2"}, nil
		}
		return Answer{}, errors.New("wrong challenge")
	}
	s := newATrustLoginSession(strings.TrimPrefix(server.URL, "https://"), auth.ClientAuthData{}, nil, ask, challengeHandler(t.Context(), nil, ask))
	defer s.httpClient.CloseIdleConnections()
	next, err := s.bindAuthDevice(t.Context())
	if err != nil || next.Service != "auth/totp" || requests.Load() != 3 {
		t.Fatalf("next = %+v, err = %v", next, err)
	}
}

func TestBindingReasonIsBoundedAndOptional(t *testing.T) {
	for _, tc := range []struct {
		name, answer, want string
		calls              int32
	}{
		{"no UI", "", "75500004", 1},
		{"cancel", "", "canceled", 1},
		{"short", " 四个字符 ", "5 至 512", 1},
		{"long", strings.Repeat("字", 513), "5 至 512", 1},
		{"rejected again", "五个字符了", "75500004", 2},
		{"self-service", "", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if tc.name == "self-service" {
					io.WriteString(w, `{"code":0,"data":{"bindStatus":0}}`)
					return
				}
				io.WriteString(w, `{"code":75500004,"message":"Failed"}`)
			}))
			defer server.Close()
			s := newATrustPwdSession(strings.TrimPrefix(server.URL, "https://"), nil, nil)
			defer s.httpClient.CloseIdleConnections()
			if tc.name != "no UI" {
				s.ask = func(context.Context, Challenge) (Answer, error) {
					if tc.name == "cancel" {
						return Answer{}, context.Canceled
					}
					if tc.name == "self-service" {
						t.Fatal("self-service should not prompt")
					}
					return Answer{Text: tc.answer}, nil
				}
			}
			_, err := s.bindAuthDevice(t.Context())
			if (err == nil) != (tc.want == "") || !strings.Contains(ErrorDetail(err), tc.want) || requests.Load() != tc.calls {
				t.Fatalf("requests = %d, error = %v", requests.Load(), err)
			}
		})
	}
}
