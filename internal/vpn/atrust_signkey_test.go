package vpn

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/mythologyli/zju-connect/client/atrust"
)

// The tunnel must sign with the key negotiated at login, not a random one.
func TestLoginSignKeyReachesTunnelClient(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/authConfig"):
			_, _ = w.Write([]byte(`{"code":0,"data":{"isLogin":1,"antiMITMAttackData":{"enable":1,"antiMITMRequest":true,"devicePubKeyMod":"ABCD","devicePubKeyExp":"65537","challenge":"abc"}}}`))
		default:
			_, _ = w.Write([]byte(`{"code":0,"data":{}}`))
		}
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "https://")
	s := newATrustPwdSession(host, nil, nil)
	s.httpClient.Jar.SetCookies(&url.URL{Scheme: "https", Host: host}, []*http.Cookie{{Name: "sid", Value: "test", Path: "/"}})
	if _, err := s.authConfig(context.Background()); err != nil {
		t.Fatal(err)
	}
	result, err := s.finishLogin(context.Background(), "tester")
	if err != nil {
		t.Fatal(err)
	}
	want := deriveTestSignKey("ABCD", "65537", "abc")
	client := atrust.NewClient(atrust.ClientOptions{Session: result.sessionOptions()})
	defer client.Close()
	if got, err := hex.DecodeString(client.SignKey); err != nil || string(got) != string(want) {
		t.Fatalf("tunnel SignKey = %q, want %X (err %v)", client.SignKey, want, err)
	}
}
