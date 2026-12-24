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
	"nelan/internal/platform"
	"nelan/internal/routing"
	"nelan/internal/store"
	"nelan/internal/tun"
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
