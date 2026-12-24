package workspace

import (
	"context"
	"net/netip"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"nelan/internal/app"
	"nelan/internal/network/routing"
	"nelan/internal/network/tun"
	"nelan/internal/platform"
	"nelan/internal/store"
	"nelan/internal/vpn"
)

func waitForNetworkState(t *testing.T, tt *ui.Tester, ready func() bool) {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for !ready() {
		if time.Now().After(until) {
			t.Fatalf("timed out waiting for network state: %v", tt.Texts())
		}
		runtime.Gosched()
		tt.Advance(16 * time.Millisecond)
	}
}

func TestRestoreTUNOnceAfterLogin(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := store.Save(path, store.Config{Version: 1, LastMode: store.ModeTUN, Profiles: []store.Profile{
			{ID: "test", Name: "Test", Gateway: "https://vpn.example.org", Username: "test"},
		}}); err != nil {
			t.Fatal(err)
		}
		s, err := app.Open(path, nil, func(context.Context, vpn.Settings, func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
			return &mockRouteSession{resources: []routing.Resource{{
				AppID: "a", Protocol: "tcp", First: netip.MustParseAddr("192.0.2.1"), Last: netip.MustParseAddr("192.0.2.1"), FirstPort: 443, LastPort: 443,
			}}}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		var attempts atomic.Int32
		mode := app.NewTunMode(s.IPv4Routes, nil, func(context.Context, []netip.Prefix, tun.Dial) (app.TunDevice, error) {
			attempts.Add(1)
			if cancel {
				return nil, platform.ErrElevationCanceled
			}
			return noopTestTunDevice{}, nil
		})
		defer mode.Close(t.Context())
		tt := ui.NewTester(View(s, "", NetworkOptions{TUN: mode}), 840, 560)
		defer tt.Close()
		defer assertCleanUI(t, tt)
		tt.Advance(500 * time.Millisecond)
		if attempts.Load() != 0 {
			t.Fatal("TUN started offline")
		}
		if err := s.Connect("test", "pw"); err != nil {
			t.Fatal(err)
		}
		waitForNetworkState(t, tt, func() bool {
			sw, ok := tt.AccessByRole(ui.RoleSwitch, "TUN 模式")
			return ok && attempts.Load() > 0 && !sw.Disabled && sw.Checked != cancel
		})
		if !cancel {
			clickAuthControl(t, tt, "TUN 模式")
			waitForNetworkState(t, tt, func() bool { return !mode.Active() && s.LastNetworkMode() == store.ModeOff })
		}
		if err := s.SetEnabled("test", "a", false); err != nil {
			t.Fatal(err)
		}
		if err := s.SetEnabled("test", "a", true); err != nil {
			t.Fatal(err)
		}
		tt.Advance(500 * time.Millisecond)
		if attempts.Load() != 1 {
			t.Fatal("unexpected second authorization request")
		}
		tt.Key(ui.Cmd, ui.Key5)
		tt.Advance(300 * time.Millisecond)
		clickAuthControl(t, tt, "记住上次网络模式")
		waitForNetworkState(t, tt, func() bool {
			sw, ok := tt.AccessByRole(ui.RoleSwitch, "记住上次网络模式")
			return ok && !sw.Checked && s.LastNetworkMode() == store.ModeForget
		})
	}
}

type fakeTUNAccess struct {
	installed atomic.Bool
	calls     atomic.Int32
	cancel    atomic.Bool
}

func (a *fakeTUNAccess) TUNAccessInstalled() bool { return a.installed.Load() }
func (a *fakeTUNAccess) SetTUNAccess(ctx context.Context, enabled bool, _ []netip.Prefix) error {
	a.calls.Add(1)
	if a.cancel.Load() {
		return platform.ErrElevationCanceled
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	a.installed.Store(enabled)
	return nil
}

func TestExplicitTUNAccessSettings(t *testing.T) {
	s, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	access := new(fakeTUNAccess)
	mode := app.NewTunMode(func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} }, nil,
		func(context.Context, []netip.Prefix, tun.Dial) (app.TunDevice, error) {
			return noopTestTunDevice{}, nil
		})
	defer mode.Close(t.Context())
	tt := ui.NewTester(View(s, "", NetworkOptions{TUN: mode, TUNAccess: access}), 840, 560)
	defer tt.Close()
	defer assertCleanUI(t, tt)
	tt.Key(ui.Cmd, ui.Key5)
	tt.Advance(300 * time.Millisecond)
	if _, hasRemove := tt.AccessByRole(ui.RoleButton, "移除助手"); !tt.HasText("安装助手") || hasRemove || access.calls.Load() != 0 {
		t.Fatalf("unexpected initial controls: %v", tt.Texts())
	}
	clickAuthControl(t, tt, "安装助手")
	waitForNetworkState(t, tt, func() bool { return tt.HasText("更新授权") && tt.HasText("移除助手") })
	if !access.installed.Load() || mode.Active() {
		t.Fatal("installation affected the data plane")
	}
	access.cancel.Store(true)
	clickAuthControl(t, tt, "移除助手")
	waitForAuthText(t, tt, "已取消管理员授权")
	if !tt.HasText("移除助手") || !access.installed.Load() {
		t.Fatal("cancelled removal lost the grant")
	}
	access.cancel.Store(false)
	tt.Key(ui.Cmd, ui.Key1)
	tt.Advance(300 * time.Millisecond)
	clickAuthControl(t, tt, "TUN 模式")
	waitForNetworkState(t, tt, func() bool {
		sw, ok := tt.AccessByRole(ui.RoleSwitch, "TUN 模式")
		return ok && sw.Checked && !sw.Disabled
	})
	tt.Key(ui.Cmd, ui.Key5)
	tt.Advance(300 * time.Millisecond)
	for _, label := range []string{"更新授权", "移除助手"} {
		button, ok := tt.AccessByRole(ui.RoleButton, label)
		if !ok || !button.Disabled || button.Bounds.X+button.Bounds.W > 840 {
			t.Fatalf("unsafe or clipped %s: %+v", label, button)
		}
	}
	tt.Key(ui.Cmd, ui.Key1)
	tt.Advance(300 * time.Millisecond)
	clickAuthControl(t, tt, "TUN 模式")
	waitForNetworkState(t, tt, func() bool {
		sw, ok := tt.AccessByRole(ui.RoleSwitch, "TUN 模式")
		return ok && !sw.Checked && !sw.Disabled
	})
	tt.Key(ui.Cmd, ui.Key5)
	tt.Advance(300 * time.Millisecond)
	clickAuthControl(t, tt, "移除助手")
	waitForNetworkState(t, tt, func() bool { return !access.installed.Load() && tt.HasText("安装助手") })
	if access.calls.Load() != 3 {
		t.Fatal("TUN toggle changed installation")
	}
}
