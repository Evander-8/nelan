package workspace

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"nelan/internal/app"
	"nelan/internal/network/routing"
	"nelan/internal/store"
	"nelan/internal/vpn"
)

type uiDNSGateway struct {
	mockRouteSession
	started chan string
	stopped chan string
}

func (*uiDNSGateway) HasDNS() bool                            { return true }
func (*uiDNSGateway) PublishedHosts() map[string][]netip.Addr { return nil }
func (g *uiDNSGateway) LookupInternal(ctx context.Context, host string) ([]netip.Addr, error) {
	g.started <- host
	if host == "fast.example.org" {
		return []netip.Addr{netip.MustParseAddr("10.2.3.42")}, nil
	}
	if host == "failed.example.org" {
		return nil, errors.New("temporary failure")
	}
	<-ctx.Done()
	g.stopped <- host
	return nil, ctx.Err()
}

func TestOverrideAsyncDNSDiagnostic(t *testing.T) {
	gateway := &uiDNSGateway{
		mockRouteSession: mockRouteSession{resources: []routing.Resource{{
			AppID: "net", AppName: "研发", Protocol: "tcp", First: netip.MustParseAddr("10.2.3.0"), Last: netip.MustParseAddr("10.2.3.255"), FirstPort: 443, LastPort: 443,
		}}},
		started: make(chan string, 8), stopped: make(chan string, 8),
	}
	s, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(context.Context, vpn.Settings, func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return gateway, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.SaveProfile(store.Profile{ID: "test", Name: "办公网", Gateway: "vpn.example.org", Username: "alice"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Connect("test", "pw"); err != nil {
		t.Fatal(err)
	}
	tt := ui.NewTester(View(s, "", NetworkOptions{}), 840, 560)
	defer tt.Close()
	defer assertCleanUI(t, tt)
	waitForNetworkState(t, tt, func() bool { return s.State().Profiles[0].Status == app.Online })
	tt.Key(ui.Cmd, ui.Key3)
	tt.Advance(350 * time.Millisecond)
	run := func(host string) {
		t.Helper()
		if err := tt.Click("路由测试目标"); err != nil {
			t.Fatal(err)
		}
		tt.Key(ui.Cmd, ui.KeyA)
		tt.Type(host)
		if err := tt.Click("测试路由"); err != nil {
			t.Fatal(err)
		}
		tt.Frame()
	}
	waitForHost := func(ch chan string, want string) {
		t.Helper()
		waitForNetworkState(t, tt, func() bool { return len(ch) > 0 })
		if got := <-ch; got != want {
			t.Fatalf("DNS request=%s, want %s", got, want)
		}
	}
	run("slow.example.org")
	waitForHost(gateway.started, "slow.example.org")
	if !tt.HasText("正在通过接入点解析内网域名…") {
		t.Fatal(tt.Texts())
	}
	run("fast.example.org")
	waitForHost(gateway.stopped, "slow.example.org")
	waitForHost(gateway.started, "fast.example.org")
	waitForAuthText(t, tt, "已命中")
	if !strings.Contains(strings.Join(tt.Texts(), " "), "内网 IP 10.2.3.42 · 办公网 · 研发") {
		t.Fatal(tt.Texts())
	}
	run("failed.example.org")
	waitForHost(gateway.started, "failed.example.org")
	waitForAuthText(t, tt, "解析失败")
	run("outside.example.net")
	if !tt.HasText("未匹配") || len(gateway.started) > 0 {
		t.Fatal(tt.Texts())
	}
	run("changed.example.org")
	waitForHost(gateway.started, "changed.example.org")
	if err := s.SetEnabled("test", "net", false); err != nil {
		t.Fatal(err)
	}
	waitForHost(gateway.stopped, "changed.example.org")
	waitForAuthText(t, tt, "输入域名、URL 或 IP:端口，点击「测试路由」查看分流命中结果")
	run("away.example.org")
	waitForHost(gateway.started, "away.example.org")
	tt.Key(ui.Cmd, ui.Key1)
	tt.Advance(500 * time.Millisecond)
	waitForHost(gateway.stopped, "away.example.org")
	tt.Key(ui.Cmd, ui.Key3)
	tt.Advance(500 * time.Millisecond)
	if tt.HasText("正在通过接入点解析内网域名…") || tt.HasText("解析失败") {
		t.Fatal(tt.Texts())
	}
}
