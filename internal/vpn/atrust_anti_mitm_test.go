package vpn

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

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
		{name: "session not found", code: 10000004, wantErr: true},
		{name: "mitm detected", code: 10000008, wantErr: true},
		{name: "bad signature", code: 0, badSig: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
