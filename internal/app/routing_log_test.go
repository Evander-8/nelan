package app_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nelan/internal/app"
	"nelan/internal/atrust"
	"nelan/internal/routing"
	"nelan/internal/store"
)

type failingDialGateway struct {
	resources []routing.Resource
	dialErr   error
}

func (g failingDialGateway) Resources() []routing.Resource { return g.resources }
func (g failingDialGateway) Close() error                  { return nil }
func (g failingDialGateway) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, g.dialErr
}

func routingLogsAfter(service *app.Service, minID uint64) []app.LogEntry {
	var out []app.LogEntry
	for _, e := range service.Logs().Entries() {
		if e.ID > minID {
			out = append(out, e)
		}
	}
	return out
}

func lastLogID(service *app.Service) uint64 {
	entries := service.Logs().Entries()
	if len(entries) == 0 {
		return 0
	}
	return entries[len(entries)-1].ID
}

func waitForProfileOnline(t *testing.T, service *app.Service, id string) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		for _, p := range service.State().Profiles {
			if p.ID == id && p.Status == app.Online {
				return
			}
		}
		select {
		case <-service.Changes():
		case <-deadline:
			t.Fatalf("接入点 %s 未上线", id)
		}
	}
}

func TestConnectionRoutingLogs(t *testing.T) {
	directListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer directListener.Close()
	go func() {
		for {
			c, err := directListener.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	directPort := uint16(directListener.Addr().(*net.TCPAddr).Port)

	// Reserve a closed port on 127.0.0.1 for direct failure test.
	closedLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closedLn.Addr().String()
	closedLn.Close()

	// Dedicated listener for resolved-IP tunnel matching test (localhost -> 127.0.0.1).
	localMatchLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	localMatchPort := uint16(localMatchLn.Addr().(*net.TCPAddr).Port)
	localMatchLn.Close()

	sshIP := netip.MustParseAddr("10.20.0.10")
	offIP := netip.MustParseAddr("10.30.0.5")
	loopbackIP := netip.MustParseAddr("127.0.0.1")

	resA := []routing.Resource{
		{AppID: "gitlab", AppName: "GitLab", Domain: "gitlab.corp.example.com", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		{AppID: "noapp", AppName: "", Domain: "noapp.corp.example.com", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		{AppID: "ssh", AppName: "SSH", First: sshIP, Last: sshIP, FirstPort: 22, LastPort: 22, Protocol: "tcp"},
		{AppID: "disabled", AppName: "Legacy ERP", Domain: "erp.corp.example.com", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		{AppID: "shared", AppName: "Shared A", Domain: "shared.corp.example.com", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		{AppID: "localip", AppName: "LocalIP", First: loopbackIP, Last: loopbackIP, FirstPort: localMatchPort, LastPort: localMatchPort, Protocol: "tcp"},
	}
	resB := []routing.Resource{
		{AppID: "shared-b", AppName: "Shared B", Domain: "shared.corp.example.com", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
	}
	resC := []routing.Resource{
		{AppID: "offdb", AppName: "Offline DB", First: offIP, Last: offIP, FirstPort: 5432, LastPort: 5432, Protocol: "tcp"},
	}

	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(_ context.Context, settings atrust.Settings, _ func(context.Context, atrust.Challenge) (atrust.Answer, error)) (app.Session, error) {
		switch settings.Username {
		case "A":
			return echoGateway{resources: resA}, nil
		case "B":
			return echoGateway{resources: resB}, nil
		case "FAIL":
			return failingDialGateway{
				resources: []routing.Resource{
					{AppID: "failapp", AppName: "FailApp", Domain: "fail.corp.example.com", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
				},
				dialErr: errors.New("upstream refused"),
			}, nil
		default:
			return echoGateway{resources: resC}, nil
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	for _, p := range []store.Profile{
		{ID: "A", Name: "办公网", Gateway: "vpn-a.example.org", Username: "A"},
		{ID: "B", Name: "研发网", Gateway: "vpn-b.example.org", Username: "B"},
		{ID: "C", Name: "备用网", Gateway: "vpn-c.example.org", Username: "C"},
		{ID: "F", Name: "故障网", Gateway: "vpn-f.example.org", Username: "FAIL"},
	} {
		if err := service.SaveProfile(p); err != nil {
			t.Fatal(err)
		}
	}

	// Connect C then disconnect so C stays offline with cached resources.
	if err := service.Connect("C", ""); err != nil {
		t.Fatal(err)
	}
	waitForProfileOnline(t, service, "C")
	if err := service.Disconnect("C", false); err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"A", "B", "F"} {
		if err := service.Connect(id, ""); err != nil {
			t.Fatal(err)
		}
		waitForProfileOnline(t, service, id)
	}
	if err := service.SetEnabled("A", "disabled", false); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	assertSingleLog := func(t *testing.T, sinceID uint64, wantLevel app.LogLevel, wantSubstr string) app.LogEntry {
		t.Helper()
		got := routingLogsAfter(service, sinceID)
		if len(got) != 1 {
			t.Fatalf("expected exactly 1 log entry, got %d: %+v", len(got), got)
		}
		if got[0].Level != wantLevel {
			t.Fatalf("log level = %s, want %s (msg=%q)", got[0].Level, wantLevel, got[0].Message)
		}
		if !strings.Contains(got[0].Message, wantSubstr) {
			t.Fatalf("log message = %q, want substring %q", got[0].Message, wantSubstr)
		}
		return got[0]
	}

	t.Run("HTTP matched with profile and app name", func(t *testing.T) {
		since := lastLogID(service)
		c, err := service.DialHTTPContext(ctx, "tcp", "gitlab.corp.example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		assertSingleLog(t, since, app.LogInfo, "[分流] 系统代理 -> 隧道（办公网 / GitLab） gitlab.corp.example.com:443")
	})

	t.Run("HTTP matched without app name", func(t *testing.T) {
		since := lastLogID(service)
		c, err := service.DialHTTPContext(ctx, "tcp", "noapp.corp.example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		assertSingleLog(t, since, app.LogInfo, "[分流] 系统代理 -> 隧道（办公网） noapp.corp.example.com:443")
	})

	t.Run("HTTP matched via resolved IP includes resolved target and no spurious unmatched", func(t *testing.T) {
		since := lastLogID(service)
		c, err := service.DialHTTPContext(ctx, "tcp", fmt.Sprintf("localhost:%d", localMatchPort))
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		entry := assertSingleLog(t, since, app.LogInfo, fmt.Sprintf("[分流] 系统代理 -> 隧道（办公网 / LocalIP） localhost:%d -> 127.0.0.1:%d", localMatchPort, localMatchPort))
		if strings.Contains(entry.Message, "未匹配") {
			t.Fatalf("unexpected unmatched text in %q", entry.Message)
		}
	})

	t.Run("HTTP unmatched IP direct fallback", func(t *testing.T) {
		since := lastLogID(service)
		c, err := service.DialHTTPContext(ctx, "tcp", directListener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		entry := assertSingleLog(t, since, app.LogInfo, "[分流] 系统代理 -> 直连 "+directListener.Addr().String())
		if strings.Contains(entry.Message, "未匹配") {
			t.Fatalf("spurious unmatched warning: %q", entry.Message)
		}
	})

	t.Run("HTTP unmatched domain direct fallback without spurious unmatched", func(t *testing.T) {
		since := lastLogID(service)
		addr := fmt.Sprintf("localhost:%d", directPort)
		c, err := service.DialHTTPContext(ctx, "tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		entry := assertSingleLog(t, since, app.LogInfo, "[分流] 系统代理 -> 直连 "+addr)
		if strings.Contains(entry.Message, "未匹配") {
			t.Fatalf("spurious unmatched warning: %q", entry.Message)
		}
	})

	t.Run("HTTP unmatched direct failure", func(t *testing.T) {
		since := lastLogID(service)
		if c, err := service.DialHTTPContext(ctx, "tcp", closedAddr); err == nil {
			_ = c.Close()
			t.Fatal("expected dial error on closed port")
		}
		assertSingleLog(t, since, app.LogWarn, "[分流] 系统代理 -> 直连失败 "+closedAddr+"：")
	})

	t.Run("HTTP disabled app blocked", func(t *testing.T) {
		since := lastLogID(service)
		if c, err := service.DialHTTPContext(ctx, "tcp", "erp.corp.example.com:443"); !errors.Is(err, routing.ErrDisabled) {
			if c != nil {
				_ = c.Close()
			}
			t.Fatalf("got err = %v, want ErrDisabled", err)
		}
		assertSingleLog(t, since, app.LogWarn, "[分流] 系统代理 -> 已拦截（应用已停用） erp.corp.example.com:443")
	})

	t.Run("SOCKS5 matched and unmatched and tunnel failure", func(t *testing.T) {
		since := lastLogID(service)
		c, err := service.DialSOCKSContext(ctx, "tcp", "gitlab.corp.example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		assertSingleLog(t, since, app.LogInfo, "[分流] SOCKS5 -> 隧道（办公网 / GitLab） gitlab.corp.example.com:443")

		since = lastLogID(service)
		if c, err := service.DialSOCKSContext(ctx, "tcp", "unmatched.example.com:443"); !errors.Is(err, routing.ErrUnmatched) {
			if c != nil {
				_ = c.Close()
			}
			t.Fatalf("got err = %v, want ErrUnmatched", err)
		}
		assertSingleLog(t, since, app.LogWarn, "[分流] SOCKS5 -> 未匹配已拒绝 unmatched.example.com:443")

		since = lastLogID(service)
		if c, err := service.DialSOCKSContext(ctx, "tcp", "fail.corp.example.com:443"); err == nil {
			_ = c.Close()
			t.Fatal("expected tunnel dial error")
		}
		assertSingleLog(t, since, app.LogWarn, "[分流] SOCKS5 -> 隧道失败（故障网 / FailApp） fail.corp.example.com:443：upstream refused")
	})

	t.Run("TUN matched, offline, disabled, unmatched", func(t *testing.T) {
		since := lastLogID(service)
		c, err := service.DialTUNContext(ctx, "tcp", "10.20.0.10:22")
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		assertSingleLog(t, since, app.LogInfo, "[分流] TUN -> 隧道（办公网 / SSH） 10.20.0.10:22")

		since = lastLogID(service)
		if c, err := service.DialTUNContext(ctx, "tcp", "10.30.0.5:5432"); !errors.Is(err, routing.ErrOffline) {
			if c != nil {
				_ = c.Close()
			}
			t.Fatalf("got err = %v, want ErrOffline", err)
		}
		assertSingleLog(t, since, app.LogWarn, "[分流] TUN -> 已拦截（接入点未连接） 10.30.0.5:5432")

		since = lastLogID(service)
		if c, err := service.DialTUNContext(ctx, "tcp", "erp.corp.example.com:443"); !errors.Is(err, routing.ErrDisabled) {
			if c != nil {
				_ = c.Close()
			}
			t.Fatalf("got err = %v, want ErrDisabled", err)
		}
		assertSingleLog(t, since, app.LogWarn, "[分流] TUN -> 已拦截（应用已停用） erp.corp.example.com:443")

		since = lastLogID(service)
		if c, err := service.DialTUNContext(ctx, "tcp", "198.51.100.1:443"); !errors.Is(err, routing.ErrUnmatched) {
			if c != nil {
				_ = c.Close()
			}
			t.Fatalf("got err = %v, want ErrUnmatched", err)
		}
		assertSingleLog(t, since, app.LogWarn, "[分流] TUN -> 未匹配已拒绝 198.51.100.1:443")
	})

	t.Run("Conflict keeps single existing conflict log", func(t *testing.T) {
		since := lastLogID(service)
		var conflict *routing.Conflict
		if c, err := service.DialHTTPContext(ctx, "tcp", "shared.corp.example.com:443"); !errors.As(err, &conflict) {
			if c != nil {
				_ = c.Close()
			}
			t.Fatalf("got err = %v, want *routing.Conflict", err)
		}
		assertSingleLog(t, since, app.LogWarn, "检测到路由归属冲突：shared.corp.example.com:443（2 个候选接入点）")
	})

	t.Run("DialContext preserves compatibility and logs", func(t *testing.T) {
		since := lastLogID(service)
		c, err := service.DialContext(ctx, "tcp", "gitlab.corp.example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		assertSingleLog(t, since, app.LogInfo, "[分流] 代理 -> 隧道（办公网 / GitLab） gitlab.corp.example.com:443")
	})
}
