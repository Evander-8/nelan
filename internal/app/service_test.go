package app_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"nelan/internal/app"
	"nelan/internal/network"
	"nelan/internal/network/routing"
	"nelan/internal/store"
	"nelan/internal/vpn"
)

type gateway struct {
	label     string
	resources []routing.Resource
}

func (g gateway) Resources() []routing.Resource { return g.resources }
func (g gateway) Close() error                  { return nil }
func (g gateway) DialContext(context.Context, string, string) (net.Conn, error) {
	conn, peer := net.Pipe()
	go func() {
		defer peer.Close()
		if _, err := io.WriteString(peer, g.label); err == nil {
			_, _ = io.Copy(io.Discard, peer)
		}
	}()
	return conn, nil
}

func TestTwoGatewaysThroughSOCKS(t *testing.T) {
	common := routing.Resource{AppID: "shared", Domain: "shared.test", FirstPort: 443, LastPort: 443, Protocol: "tcp"}
	ip := netip.MustParseAddr("192.0.2.5")
	database := routing.Resource{AppID: "db", First: ip, Last: ip, FirstPort: 5432, LastPort: 5432, Protocol: "tcp"}
	path := filepath.Join(t.TempDir(), "config.json")
	service, err := app.Open(path, nil, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		if settings.Username == "A" {
			return gateway{label: "A", resources: []routing.Resource{common, database}}, nil
		}
		return gateway{label: "B", resources: []routing.Resource{common}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	for _, id := range []string{"A", "B"} {
		if err := service.SaveProfile(store.Profile{ID: id, Name: id, Username: id, Gateway: "vpn.example.org"}); err != nil {
			t.Fatal(err)
		}
		if err := service.Connect(id, ""); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		state := service.State()
		if state.Profiles[0].Status == app.Online && state.Profiles[1].Status == app.Online {
			break
		}
		select {
		case <-service.Changes():
		case <-ctx.Done():
			t.Fatal("两个接入点未上线")
		}
	}
	listener, err := network.ListenSOCKS("127.0.0.1:0", service.DialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	address := listener.Addr().String()
	if executable := os.Getenv("NELAN_TEST_MIHOMO"); executable != "" {
		address = startMihomo(t, executable, address)
	}
	dialer, err := proxy.SOCKS5("tcp", address, nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	dial := dialer.(proxy.ContextDialer).DialContext
	blocked := func(address string) {
		t.Helper()
		conn, err := dial(ctx, "tcp", address)
		if err != nil {
			return
		}
		defer conn.Close()
		// Some SOCKS5 clients acknowledge the inbound handshake before dialing their outbound.
		_, _ = io.WriteString(conn, "test")
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [1]byte
		n, err := conn.Read(b[:])
		if n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("%s 未关闭连接，收到 %q，错误 %v", address, b[:n], err)
		}
	}
	blocked("shared.test:443")
	conflict := service.State().Conflict
	if conflict == nil || len(conflict.Candidates) != 2 {
		t.Fatalf("冲突选项错误：%v", conflict)
	}
	read := func(address, expected string) net.Conn {
		t.Helper()
		conn, err := dial(ctx, "tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		if _, err := io.WriteString(conn, "test"); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		var got [1]byte
		if _, err := io.ReadFull(conn, got[:]); err != nil || string(got[:]) != expected {
			t.Fatalf("%s 返回 %q，预期 %s，错误 %v", address, got, expected, err)
		}
		return conn
	}
	flow := read("192.0.2.5:5432", "A")
	if err := service.Choose(conflict.Target, "B"); err != nil {
		t.Fatal(err)
	}
	read("shared.test:443", "B")
	if err := service.SetEnabled("A", "db", false); err != nil {
		t.Fatal(err)
	}
	_, err = flow.Read(make([]byte, 1))
	if !errors.Is(err, io.EOF) {
		t.Fatalf("停用应用后预期连接关闭，实际 %v", err)
	}
	blocked("192.0.2.5:5432")
	if err := service.Disconnect("B", false); err != nil {
		t.Fatal(err)
	}
	if _, err := service.DialContext(ctx, "tcp", "shared.test:443"); !errors.Is(err, routing.ErrOffline) {
		t.Fatalf("选定接入点离线后的错误 %v", err)
	}
	persisted, err := store.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !persisted.Profiles[0].Disabled["db"] || len(persisted.Choices) != 1 || persisted.Choices[0].ProfileID != "B" {
		t.Fatalf("配置未保存：%+v", persisted)
	}
}

func startMihomo(t *testing.T, executable, upstream string) string {
	t.Helper()
	reservation, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	address := reservation.Addr().String()
	port := reservation.Addr().(*net.TCPAddr).Port
	reservation.Close()
	_, upstreamPort, _ := net.SplitHostPort(upstream)
	dir := t.TempDir()
	config := fmt.Sprintf(`socks-port: %d
bind-address: 127.0.0.1
mode: rule
log-level: debug
find-process-mode: off
proxies:
  - name: nelan
    type: socks5
    server: 127.0.0.1
    port: %s
rules:
  - DOMAIN,shared.test,nelan
  - IP-CIDR,192.0.2.5/32,nelan,no-resolve
  - MATCH,REJECT
`, port, upstreamPort)
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	command := exec.CommandContext(ctx, executable, "-d", dir, "-f", path)
	var output bytes.Buffer
	command.Stdout, command.Stderr = &output, &output
	if err := command.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- command.Wait() }()
	t.Cleanup(func() {
		cancel()
		<-stopped
		if t.Failed() {
			t.Log(output.String())
		}
	})
	dialer, err := proxy.SOCKS5("tcp", address, nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		probe, stop := context.WithTimeout(ctx, 300*time.Millisecond)
		conn, err := dialer.(proxy.ContextDialer).DialContext(probe, "tcp", "192.0.2.5:5432")
		if err == nil {
			_ = conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = io.WriteString(conn, "test")
			var reply [1]byte
			_, err = io.ReadFull(conn, reply[:])
			conn.Close()
			if err == nil && reply[0] == 'A' {
				stop()
				return address
			}
		}
		stop()
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("mihomo 的 SOCKS5 入口未启动")
	return ""
}

func TestCancelOnlyOneLogin(t *testing.T) {
	challenge := make(chan struct{}, 1)
	connector := func(ctx context.Context, settings vpn.Settings, ask func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		if settings.Username == "B" {
			return gateway{label: "B"}, nil
		}
		challenge <- struct{}{}
		_, err := ask(ctx, vpn.Challenge{Kind: "code"})
		return nil, err
	}
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, connector)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	for _, id := range []string{"A", "B"} {
		if err := service.SaveProfile(store.Profile{ID: id, Name: id, Gateway: "vpn.example.org", Username: id}); err != nil {
			t.Fatal(err)
		}
		if err := service.Connect(id, ""); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-challenge:
	case <-time.After(time.Second):
		t.Fatal("登录验证未启动")
	}
	if err := service.Disconnect("A", false); err != nil {
		t.Fatal(err)
	}
	timeout := time.After(time.Second)
	for {
		state := service.State()
		if state.Profiles[0].Status != app.Offline || state.Profiles[0].Pending != nil {
			t.Fatal("取消后仍保留登录验证")
		}
		if state.Profiles[1].Status == app.Online {
			return
		}
		select {
		case <-service.Changes():
		case <-timeout:
			t.Fatal("取消 A 后 B 未上线")
		}
	}
}

func trustTestCert(t *testing.T, cert *x509.Certificate) {
	t.Helper()
	caPath := filepath.Join(t.TempDir(), "test-ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := os.WriteFile(caPath, data, 0o600); err != nil {
		t.Fatalf("write test CA: %v", err)
	}
	t.Setenv("NELAN_CA_CERT", caPath)
}

func TestDefaultConnectorCancelAutoLogin(t *testing.T) {
	t.Run("CancelWhileStallingManifest", func(t *testing.T) {
		arrived := make(chan struct{}, 1)
		release := make(chan struct{})
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case arrived <- struct{}{}:
			default:
			}
			<-release
		}))
		defer srv.Close()
		defer close(release)
		trustTestCert(t, srv.Certificate())

		service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer service.Close()

		if err := service.SaveProfile(store.Profile{
			ID:        "auto-stall",
			Name:      "自动登录卡住节点",
			Gateway:   srv.URL,
			Method:    "auth/smsCheckCode",
			Phone:     "13800138000",
			Domain:    "example.com",
			AutoLogin: true,
		}); err != nil {
			t.Fatal(err)
		}

		service.StartAutoLogin()

		select {
		case <-arrived:
		case <-time.After(5 * time.Second):
			t.Fatal("未收到网关请求")
		}

		if err := service.Disconnect("auto-stall", false); err != nil {
			t.Fatalf("Disconnect() error = %v", err)
		}
		st := service.State()
		if len(st.Profiles) != 1 || st.Profiles[0].Status != app.Offline || st.Profiles[0].Pending != nil {
			t.Fatalf("取消登录后状态应恢复 Offline：%#v", st.Profiles)
		}
	})

	t.Run("CancelWhileWaitingChallenge", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		defer srv.Close()
		trustTestCert(t, srv.Certificate())

		service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer service.Close()

		if err := service.SaveProfile(store.Profile{
			ID:        "auto-sms",
			Name:      "自动登录短信节点",
			Gateway:   srv.URL,
			Method:    "auth/smsCheckCode",
			Phone:     "13800138000",
			Domain:    "example.com",
			AutoLogin: true,
		}); err != nil {
			t.Fatal(err)
		}

		ch, unsub := service.Subscribe()
		defer unsub()
		service.StartAutoLogin()

		deadline := time.After(5 * time.Second)
		for {
			st := service.State()
			if len(st.Profiles) == 1 && st.Profiles[0].Pending != nil {
				break
			}
			select {
			case <-ch:
			case <-deadline:
				t.Fatalf("等待短信验证弹窗超时：%+v", st.Profiles)
			}
		}

		if err := service.Disconnect("auto-sms", false); err != nil {
			t.Fatalf("Disconnect() error = %v", err)
		}
		st := service.State()
		if len(st.Profiles) != 1 || st.Profiles[0].Status != app.Offline || st.Profiles[0].Pending != nil {
			t.Fatalf("取消验证后状态应恢复 Offline：%#v", st.Profiles)
		}
	})
}
