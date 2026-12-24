package workspace

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"

	"github.com/egoist/mygo/ui"

	"nelan/internal/app"
	"nelan/internal/platform"
	"nelan/internal/tun"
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
