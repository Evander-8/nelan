package app_test

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"nelan/internal/app"
	"nelan/internal/network/tun"
	"nelan/internal/store"
)

func TestNetworkModeOptInAndPartialPlan(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "config.json")
	s, err := app.Open(path, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	proxy := app.NewProxyMode(&fakeSystemProxy{}, s.DialHTTPContext)
	defer proxy.Close(ctx)
	routes := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24")}
	tunnel := app.NewTunMode(func() []netip.Prefix { return routes }, nil,
		func(context.Context, []netip.Prefix, tun.Dial) (app.TunDevice, error) { return &fakeTunnel{}, nil })
	defer tunnel.Close(ctx)
	app.LinkModes(proxy, tunnel)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	assertMode := func(want store.NetworkMode) {
		t.Helper()
		cfg, err := store.Load(path)
		must(err)
		if got := s.LastNetworkMode(); got != want || cfg.LastMode != want {
			t.Fatalf("memory = %q, disk = %q, want %q", got, cfg.LastMode, want)
		}
	}
	must(proxy.Set(ctx, true))
	s.RecordNetworkMode(proxy, tunnel)
	assertMode(store.ModeForget)
	must(s.RememberNetworkMode(true, proxy, tunnel))
	assertMode(store.ModeProxy)
	must(proxy.Set(ctx, false))
	must(tunnel.Set(ctx, true))
	s.RecordNetworkMode(proxy, tunnel)
	must(s.UpdateSettings(store.DefaultSettings()))
	assertMode(store.ModeTUN)
	must(tunnel.Set(ctx, false))
	must(tunnel.EnableOnly(ctx, routes[:1]))
	s.RecordNetworkMode(proxy, tunnel)
	assertMode(store.ModeOff)
	must(s.RememberNetworkMode(false, proxy, tunnel))
	s.RecordNetworkMode(proxy, tunnel)
	assertMode(store.ModeForget)
}

func TestNetworkModeFailedSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	s, err := app.Open(path, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.RememberNetworkMode(true, nil, nil); err == nil || s.LastNetworkMode() != store.ModeForget {
		t.Fatal("failed save changed in-memory preference")
	}
}
