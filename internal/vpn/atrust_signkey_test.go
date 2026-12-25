package vpn

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mythologyli/zju-connect/client/atrust"
	"github.com/mythologyli/zju-connect/client/atrust/auth"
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

func TestLoginSignKeyFollowsAntiMITMConfig(t *testing.T) {
	for _, tc := range []struct {
		name     string
		anti     string
		wantSign bool
	}{
		{
			name:     "enabled",
			anti:     `,"antiMITMAttackData":{"enable":1,"antiMITMRequest":true,"devicePubKeyMod":"ABCD","devicePubKeyExp":"65537","challenge":"abc"}`,
			wantSign: true,
		},
		{
			name:     "disabled",
			anti:     `,"antiMITMAttackData":{"enable":0}`,
			wantSign: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/authConfig") {
					_, _ = io.WriteString(w, `{"code":0,"data":{"isLogin":1,"csrfToken":"csrf-1"`+tc.anti+`}}`)
					return
				}
				_, _ = io.WriteString(w, `{"code":0,"data":{}}`)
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
			if tc.wantSign {
				want := strings.ToUpper(hex.EncodeToString(deriveTestSignKey("ABCD", "65537", "abc")))
				if result.SignKey != want {
					t.Fatalf("SignKey = %q, want %q", result.SignKey, want)
				}
			} else if result.SignKey != "" {
				t.Fatalf("disabled anti-MITM must not pin a SignKey, got %q", result.SignKey)
			}
		})
	}
}

// The tunnel must sign with the key negotiated at login, not a random one.
func TestConnectPassesAntiMITMSignKeyToTunnel(t *testing.T) {
	wantKey := deriveTestSignKey("ABCD", "65537", "abc")
	nodeAddr := startMockTCPTunnelServer(t, func(c net.Conn) {
		reader := bufio.NewReader(c)
		head, err := reader.Peek(3)
		if err != nil {
			return
		}
		switch {
		case head[1] == 0x01 && head[2] == 0xD0:
			// getIP: consume the auth frame and VIP request, then return a VIP.
			if _, err := reader.Discard(3); err != nil {
				t.Errorf("discard IP header: %v", err)
				return
			}
			var authHeader [4]byte
			if _, err := io.ReadFull(reader, authHeader[:]); err != nil {
				t.Errorf("read IP auth header: %v", err)
				return
			}
			authLen := int(binary.BigEndian.Uint16(authHeader[2:4]))
			if _, err := io.CopyN(io.Discard, reader, int64(authLen)+10); err != nil {
				t.Errorf("read IP request: %v", err)
				return
			}
			authReply := []byte(`{"code":0,"message":"OK"}`)
			response := []byte{0x05, 0xD0, 0x53, 0x00, byte(len(authReply) >> 8), byte(len(authReply))}
			response = append(response, authReply...)
			response = append(response, 0x05, 0x00, 0x7F, 0x01, 10, 249, 8, 102, 0x00, 0x00)
			if _, err := c.Write(response); err != nil {
				t.Errorf("write IP response: %v", err)
			}
		case head[1] == 0x01 && head[2] == 0x81:
			var req tcpTunnelAuthRequest
			if err := json.Unmarshal(readTunnelHandshake(t, reader), &req); err != nil {
				t.Errorf("parse tunnel request: %v", err)
				return
			}
			signature := req.XRequestSig
			req.XRequestSig = ""
			unsigned, err := json.Marshal(req)
			if err != nil {
				t.Errorf("marshal unsigned request: %v", err)
				return
			}
			if !strings.EqualFold(signature, atrustHMAC(wantKey, unsigned)) {
				t.Errorf("tunnel request signature = %q, does not match login SignKey", signature)
				writeTunnelAuthReply(t, c, `{"code":10000004,"message":"invalid SID"}`)
				return
			}
			writeTunnelAuthReply(t, c, `{"code":0}`)
			_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80})
		default:
			t.Errorf("unexpected tunnel request prefix: % x", head)
		}
	})

	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/public/manifest":
			_, _ = io.WriteString(w, `{"code":0,"data":{}}`)
		case "/passport/v1/public/authConfig":
			if cookie, err := r.Cookie("sid"); err != nil || cookie.Value != "sid-1" {
				t.Errorf("authConfig missing restored SID: %v", err)
			}
			_, _ = io.WriteString(w, `{"code":0,"data":{"isLogin":1,"csrfToken":"csrf-1","antiMITMAttackData":{"enable":1,"antiMITMRequest":true,"devicePubKeyMod":"ABCD","devicePubKeyExp":"65537","challenge":"abc"}}}`)
		case "/passport/v1/user/onlineInfo":
			_, _ = io.WriteString(w, `{"code":0,"data":{"username":"alice"}}`)
		case "/controller/v1/user/clientResource":
			_, _ = io.WriteString(w, `{"code":0,"data":{"appList":{"data":{"appInfo":[{"apps":[{"ID":"app-ip","NodeGroupID":"g1","AccessModel":"L3VPN","AddressList":[{"Protocol":"tcp","Port":"80","Host":"10.0.0.1"}]}]}],"config":{"nodeGroupConf":{"majorNodeGroup":{"ID":"g1"},"nodeGroupList":[{"ID":"g1","addressInfo":[{"Address":"`+nodeAddr+`","Type":"wan"}]}]}}}}}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer gateway.Close()

	gatewayURL, _, err := ParseGateway(gateway.URL)
	if err != nil {
		t.Fatal(err)
	}
	resume, err := json.Marshal(auth.ClientAuthData{
		DeviceID: "dev-1",
		Cookies:  []auth.Cookie{{Host: gatewayURL.Host, Scheme: "https", Name: "sid", Value: "sid-1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	sess, err := Connect(ctx, Settings{Gateway: gateway.URL, Method: "auth/psw", ResumeOnly: true, Resume: resume}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if got := sess.client.SignKey; got != strings.ToUpper(hex.EncodeToString(wantKey)) {
		t.Fatalf("client SignKey = %q, want login-negotiated key", got)
	}
	conn, err := sess.DialContext(ctx, "tcp", "10.0.0.1:80")
	if err != nil {
		t.Fatalf("tunnel dial with negotiated SignKey failed: %v", err)
	}
	_ = conn.Close()
}
