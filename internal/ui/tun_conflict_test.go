package workspace

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/egoist/mygo/ui"

	"nelan/internal/app"
	"nelan/internal/network/tun"
	"nelan/internal/platform"
)

type conflictingRoutes struct {
	lan netip.Prefix
}

func (r conflictingRoutes) Install(_ context.Context, _ string, routes []netip.Prefix) error {
	if slices.Contains(routes, r.lan) {
		return &platform.RouteConflictError{
			Existing:  []platform.Route{{Prefix: r.lan, Interface: "本地连接"}},
			Remaining: slices.DeleteFunc(slices.Clone(routes), func(p netip.Prefix) bool { return p == r.lan }),
		}
	}
	return nil
}

func (conflictingRoutes) Remove(context.Context) error { return nil }

func TestConflictLabelCountsDistinctNetworks(t *testing.T) {
	lan := netip.MustParsePrefix("10.10.254.0/24")
	conflict := &platform.RouteConflictError{Existing: []platform.Route{
		{Prefix: lan, Interface: "en0"},
		{Prefix: lan, Interface: "en1"},
	}}
	if got := conflictLabel(conflict); got != lan.String() {
		t.Fatalf("single network = %q", got)
	}
	conflict.Existing = append(conflict.Existing, platform.Route{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Interface: "en1"})
	if got := conflictLabel(conflict); got != "10.10.254.0/24 等 2 个网段" {
		t.Fatalf("two networks = %q", got)
	}
}

func TestHomeTUNAuthorizationCanceledRestoresProxy(t *testing.T) {
	svc, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	settings := &blockingSystemProxy{release: make(chan struct{})}
	close(settings.release)
	proxy := app.NewProxyMode(settings, svc.DialHTTPContext)
	defer proxy.Close(t.Context())
	mode := app.NewTunMode(func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} }, nil,
		func(context.Context, []netip.Prefix, tun.Dial) (app.TunDevice, error) {
			return nil, platform.ErrElevationCanceled
		})
	defer mode.Close(t.Context())
	mode.WithLogger(svc.Logs())
	app.LinkModes(proxy, mode)
	if err := proxy.Set(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	tt := ui.NewTester(View(svc, "", NetworkOptions{Proxy: proxy, TUN: mode}), 840, 560)
	defer tt.Close()
	clickAuthControl(t, tt, "TUN 模式")
	waitForAuthText(t, tt, "已取消 TUN 管理员授权")
	if !proxy.Active() || mode.Active() || tt.HasText("以管理员身份重启") {
		t.Fatalf("unexpected state after cancellation: %v", tt.Texts())
	}
	for _, e := range svc.Logs().Entries() {
		if e.Level == app.LogError {
			t.Fatalf("cancellation logged as a failure: %v", e)
		}
	}
	assertCleanUI(t, tt)
}

func TestHomeTUNConflictRequiresExplicitRetry(t *testing.T) {
	for _, partial := range []bool{true, false} {
		svc, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer svc.Close()
		lan := netip.MustParsePrefix("10.10.254.0/24")
		routes := []netip.Prefix{lan}
		if partial {
			routes = append(routes, netip.MustParsePrefix("192.0.2.0/24"))
		}
		mode := app.NewTunMode(func() []netip.Prefix { return routes }, nil,
			func(context.Context, []netip.Prefix, tun.Dial) (app.TunDevice, error) {
				return noopTestTunDevice{}, nil
			})
		mode.WithRoutes(conflictingRoutes{lan})
		defer mode.Close(t.Context())
		tt := ui.NewTester(View(svc, "", NetworkOptions{TUN: mode}), 840, 560)
		defer tt.Close()
		clickAuthControl(t, tt, "TUN 模式")
		waitForAuthText(t, tt, "10.10.254.0/24 已有路由")
		if mode.Active() || tt.HasText("仅启用其余路由") != partial {
			t.Fatalf("bad conflict state: %v", tt.Texts())
		}
		if partial {
			clickAuthControl(t, tt, "仅启用其余路由")
			waitForAuthText(t, tt, "10.10.254.0/24 仍走原路由")
			if !mode.Active() || tt.HasText("仅启用其余路由") {
				t.Fatalf("unexpected retry state: %v", tt.Texts())
			}
			clickAuthControl(t, tt, "TUN 模式")
			waitForAuthText(t, tt, "TUN 模式已关闭")
		} else {
			waitForAuthText(t, tt, "请改用 SOCKS5 或系统代理")
			clickAuthControl(t, tt, "关闭路由提示")
		}
		if mode.Active() || tt.HasText("10.10.254.0/24") {
			t.Fatalf("conflict remained after dismissal: %v", tt.Texts())
		}
		assertCleanUI(t, tt)
	}
}

func TestHomeTUNConflictSurvivesCanceledAuthorization(t *testing.T) {
	svc, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	lan := netip.MustParsePrefix("10.10.254.0/24")
	free := netip.MustParsePrefix("192.0.2.0/24")
	var prompts atomic.Int32
	mode := app.NewTunMode(func() []netip.Prefix { return []netip.Prefix{lan, free} }, nil,
		func(_ context.Context, routes []netip.Prefix, _ tun.Dial) (app.TunDevice, error) {
			if slices.Contains(routes, lan) {
				return nil, &platform.RouteConflictError{Existing: []platform.Route{{Prefix: lan, Interface: "en0"}}, Remaining: []netip.Prefix{free}}
			}
			if prompts.Add(1) == 1 {
				return nil, platform.ErrElevationCanceled
			}
			return noopTestTunDevice{}, nil
		})
	defer mode.Close(t.Context())
	tt := ui.NewTester(View(svc, "", NetworkOptions{TUN: mode}), 840, 560)
	defer tt.Close()
	defer assertCleanUI(t, tt)
	clickAuthControl(t, tt, "TUN 模式")
	waitForAuthText(t, tt, "仅启用其余路由")
	clickAuthControl(t, tt, "仅启用其余路由")
	waitForAuthText(t, tt, "已取消 TUN 管理员授权")
	if mode.Active() || !tt.HasText("10.10.254.0/24 已有路由") || !tt.HasText("仅启用其余路由") {
		t.Fatalf("lost pending route exclusions: %v", tt.Texts())
	}
	clickAuthControl(t, tt, "仅启用其余路由")
	waitForAuthText(t, tt, "10.10.254.0/24 仍走原路由")
	if !mode.Active() || prompts.Load() != 2 {
		t.Fatal("retry failed after authorization was canceled")
	}
}
