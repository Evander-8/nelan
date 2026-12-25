package vpn

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRejectsUntrustedCertificateByDefault(t *testing.T) {
	t.Setenv(envCACertPath, "")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":0,"data":{"authServerInfoList":[{"authType":"auth/psw","loginDomain":"local"}]}}`))
	}))
	defer srv.Close()

	_, err := DetectGateway(t.Context(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "NELAN_CA_CERT") {
		t.Fatalf("expected untrusted cert rejection mentioning NELAN_CA_CERT, got %v", err)
	}

	ec := newEasyConnectHTTPClient(nil)
	defer ec.CloseIdleConnections()
	if _, err := ec.Get(srv.URL); err == nil {
		t.Fatal("expected EasyConnect HTTP client to reject untrusted certificate")
	}
}

func TestInvalidCACertFailsClosed(t *testing.T) {
	t.Setenv(envCACertPath, filepath.Join(t.TempDir(), "missing-ca.pem"))
	if _, err := gatewayTLSConfig("vpn.example.com"); err == nil {
		t.Fatal("expected missing NELAN_CA_CERT to fail closed")
	}

	bad := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(bad, []byte("not a pem cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envCACertPath, bad)
	if _, err := gatewayTLSConfig("vpn.example.com"); err == nil {
		t.Fatal("expected invalid PEM in NELAN_CA_CERT to fail closed")
	}

	sess := newATrustPwdSession("vpn.example.com", nil, nil)
	if _, err := sess.authConfig(t.Context()); err == nil {
		t.Fatal("expected aTrust session to fail closed with invalid NELAN_CA_CERT")
	}
	ec := newEasyConnectHTTPClient(nil)
	if _, err := ec.Get("https://vpn.example.com"); err == nil {
		t.Fatal("expected EasyConnect client to fail closed with invalid NELAN_CA_CERT")
	}
}

func TestAntiMITMFailsClosedOnTamperedOrRejectedResponse(t *testing.T) {
	const (
		mod       = "mod123"
		exp       = "65537"
		challenge = "chal456"
	)
	signKey := func() []byte {
		first := sha256.Sum256([]byte(mod + exp + atrustSignatureSalt))
		second := sha256.Sum256([]byte(strings.ToUpper(hex.EncodeToString(first[:])) + challenge))
		key := make([]byte, sha256.Size)
		for i := range key {
			key[i] = first[i] ^ second[i]
		}
		return key
	}()

	for _, tc := range []struct {
		name    string
		code    int
		tamper  bool
		badSig  bool
		wantErr bool
	}{
		{name: "valid", code: 0, wantErr: false},
		{name: "nonce mismatch", code: 0, tamper: true, wantErr: true},
		{name: "mitm detected", code: 10000008, wantErr: true},
		{name: "bad signature", code: 0, badSig: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTrustedTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/passport/v1/public/authConfig":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"code": 0,
						"data": map[string]any{
							"isLogin": 0,
							"antiMITMAttackData": map[string]any{
								"enable":          1,
								"antiMITMRequest": false,
								"devicePubKeyMod": mod,
								"devicePubKeyExp": exp,
								"challenge":       challenge,
								"ticket":          `tk-"1`,
							},
						},
					})
				case "/controller/v1/public/antiMITMRequest":
					var req struct {
						Nonce  string `json:"nonce"`
						Ticket string `json:"ticket"`
					}
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
						t.Errorf("invalid JSON payload: %v", err)
						http.Error(w, "bad json", http.StatusBadRequest)
						return
					}
					if req.Ticket != `tk-"1` {
						t.Errorf("ticket = %q, want escaped JSON round-trip", req.Ticket)
					}
					nonce := req.Nonce
					if tc.tamper {
						nonce = "TAMPERED"
					}
					body, _ := json.Marshal(map[string]any{
						"code": tc.code,
						"data": map[string]any{"nonce": nonce},
					})
					mac := hmac.New(sha256.New, signKey)
					mac.Write(body)
					sig := hex.EncodeToString(mac.Sum(nil))
					if tc.badSig {
						sig = strings.Repeat("0", len(sig))
					}
					w.Header().Set("X-Response-Sig", sig)
					_, _ = w.Write(body)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			sess := newATrustPwdSession(strings.TrimPrefix(srv.URL, "https://"), nil, nil)
			_, err := sess.authConfig(t.Context())
			if (err != nil) != tc.wantErr {
				t.Fatalf("authConfig err = %v, wantErr=%v", err, tc.wantErr)
			}
		})
	}
}

func TestATrustNonceIsRandom64Hex(t *testing.T) {
	a, err := atrustNonce()
	if err != nil {
		t.Fatal(err)
	}
	b, err := atrustNonce()
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 64 || len(b) != 64 || a == b {
		t.Fatalf("expected distinct 64-char hex nonces, got %q and %q", a, b)
	}
	if _, err := hex.DecodeString(a); err != nil {
		t.Fatalf("nonce is not valid hex: %v", err)
	}
}
