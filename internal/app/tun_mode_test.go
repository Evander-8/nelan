package app_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"nelan/internal/app"
	"nelan/internal/network/routing"
	"nelan/internal/network/tun"
	"nelan/internal/store"
	"nelan/internal/vpn"
)

var (
	_ app.Mode = (*app.TunMode)(nil)
	_ app.Mode = (*app.ProxyMode)(nil)
)

type fakeTunnel struct {
	name     string
	closeErr error
	closed   bool
}

func (f *fakeTunnel) InterfaceName() string { return f.name }
func (f *fakeTunnel) Close() error          { f.closed = true; return f.closeErr }

type watchedTunnel struct {
	*fakeTunnel
	done chan struct{}
}

func (d watchedTunnel) Done() <-chan struct{} { return d.done }

func TestTunUnexpectedStopCleansRoutesAndAllowsRetry(t *testing.T) {
	for _, failRemoval := range []bool{false, true} {
		device := watchedTunnel{&fakeTunnel{name: "test"}, make(chan struct{})}
		routes := &fakeRouteManager{device: device.fakeTunnel}
		if failRemoval {
			routes.removeErr = errors.New("retry")
		}
		mode := app.NewTunMode(func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} }, nil,
			func(context.Context, []netip.Prefix, tun.Dial) (app.TunDevice, error) { return device, nil })
		mode.WithRoutes(routes)
		if err := mode.Set(t.Context(), true); err != nil {
			t.Fatal(err)
		}
		close(device.done)
		select {
		case <-mode.UnexpectedStops():
		case <-time.After(2 * time.Second):
			t.Fatal("device exit was not observed")
		}
		if mode.Active() != failRemoval || (len(routes.installed) > 0) != failRemoval {
			t.Fatalf("unexpected cleanup state with removal failure = %v", failRemoval)
		}
		routes.removeErr = nil
		if err := mode.Close(t.Context()); err != nil || mode.Active() || len(routes.installed) != 0 {
			t.Fatalf("pending routes were not cleaned up: %v", err)
		}
	}
}

func TestTunCancellationDuringStartup(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	mode := app.NewTunMode(func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} }, nil,
		func(startCtx context.Context, _ []netip.Prefix, _ tun.Dial) (app.TunDevice, error) {
			cancel()
			select {
			case <-startCtx.Done():
				return nil, startCtx.Err()
			case <-time.After(time.Second):
				return nil, errors.New("startup ignored cancellation")
			}
		})
	if err := mode.Set(ctx, true); !errors.Is(err, context.Canceled) || mode.Active() {
		t.Fatalf("startup result = %v, active = %v", err, mode.Active())
	}
}

func TestTunCloseCancelsPendingAuthorization(t *testing.T) {
	for _, closing := range []bool{false, true} {
		started := make(chan struct{})
		device := &fakeTunnel{name: "utun4"}
		routes := &fakeRouteManager{device: device}
		mode := app.NewTunMode(func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} }, nil,
			func(ctx context.Context, _ []netip.Prefix, _ tun.Dial) (app.TunDevice, error) {
				close(started)
				<-ctx.Done()
				// Simulate the device arriving just as the prompt is canceled.
				return device, nil
			})
		mode.WithRoutes(routes)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		result := make(chan error, 1)
		go func() { result <- mode.Set(ctx, true) }()
		<-started
		stopped := make(chan error, 1)
		go func() {
			if mode.Active() || mode.InterfaceName() != "" {
				stopped <- errors.New("authorization published a device before it was ready")
				return
			}
			if closing {
				stopped <- mode.Close(ctx)
			} else {
				stopped <- mode.Set(ctx, false)
			}
		}()
		select {
		case err := <-stopped:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("mode query or cancellation blocked behind the authorization prompt")
		}
		if err := <-result; !errors.Is(err, context.Canceled) || !device.closed || mode.Active() || len(routes.installed) != 0 {
			t.Fatalf("canceled startup = %v, closed = %t, installed = %v", err, device.closed, routes.installed)
		}
	}
}

func TestTunRechecksResourcesAfterAuthorization(t *testing.T) {
	available := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	device := &fakeTunnel{name: "utun4"}
	routes := &fakeRouteManager{device: device}
	mode := app.NewTunMode(func() []netip.Prefix { return available }, nil,
		func(context.Context, []netip.Prefix, tun.Dial) (app.TunDevice, error) {
			available = nil // The VPN disconnected during authorization.
			return device, nil
		})
	mode.WithRoutes(routes)
	if err := mode.Set(t.Context(), true); err == nil || !strings.Contains(err.Error(), "可用路由已变化") || !device.closed || mode.Active() || len(routes.installed) != 0 {
		t.Fatalf("stale plan = %v, closed = %t, installed = %v", err, device.closed, routes.installed)
	}
}

func TestTunModeUsesServiceRoutesAndDialer(t *testing.T) {
	db := netip.MustParseAddr("192.0.2.5")
	off := netip.MustParseAddr("192.0.2.8")
	udp := netip.MustParseAddr("192.0.2.16")
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return gateway{label: "A", resources: []routing.Resource{
			{AppID: "db", First: db, Last: db, FirstPort: 5432, LastPort: 5432, Protocol: "tcp"},
			{AppID: "off", First: off, Last: off, FirstPort: 443, LastPort: 443, Protocol: "tcp"},
			{AppID: "udp", First: udp, Last: udp, FirstPort: 53, LastPort: 53, Protocol: "udp"},
		}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	if err := service.SaveProfile(store.Profile{ID: "A", Name: "A", Username: "A", Gateway: "vpn.example.org"}); err != nil {
		t.Fatal(err)
	}
	if err := service.Connect("A", ""); err != nil {
		t.Fatal(err)
	}
	waitForOnline(t, service)
	if err := service.SetEnabled("A", "off", false); err != nil {
		t.Fatal(err)
	}
	var gotRoutes []netip.Prefix
	var gotDial tun.Dial
	device := &fakeTunnel{name: "nelan"}
	mode := app.NewTunMode(service.IPv4Routes, service.DialContext, func(_ context.Context, routes []netip.Prefix, dial tun.Dial) (app.TunDevice, error) {
		gotRoutes, gotDial = slices.Clone(routes), dial
		return device, nil
	})
	t.Cleanup(func() { _ = mode.Close(context.Background()) })
	ctx := context.Background()
	if err := mode.Set(ctx, true); err != nil {
		t.Fatal(err)
	}
	if !mode.Active() || mode.InterfaceName() != "nelan" {
		t.Fatalf("TUN 未处于活动状态，接口 %q", mode.InterfaceName())
	}
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.5/32")}
	if !slices.Equal(gotRoutes, want) {
		t.Fatalf("路由 %v，预期 %v", gotRoutes, want)
	}
	conn, err := gotDial(ctx, "tcp", "192.0.2.5:5432")
	if err != nil {
		t.Fatalf("经服务拨号失败：%v", err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	var reply [1]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[0] != 'A' {
		t.Fatalf("TUN 拨号未经过接入点 A：%q，错误 %v", reply[:], err)
	}
	if _, err := gotDial(ctx, "tcp", "192.0.2.8:443"); !errors.Is(err, routing.ErrDisabled) {
		t.Fatalf("停用应用的拨号错误 %v，预期已停用", err)
	}
	if err := mode.Set(ctx, false); err != nil {
		t.Fatal(err)
	}
	if mode.Active() || mode.InterfaceName() != "" || !device.closed {
		t.Fatal("关闭后 TUN 数据面仍在运行")
	}
}

func TestTunModeNeedsEnabledRoutes(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	started := false
	mode := app.NewTunMode(service.IPv4Routes, service.DialContext, func(context.Context, []netip.Prefix, tun.Dial) (app.TunDevice, error) {
		started = true
		return &fakeTunnel{}, nil
	})
	err = mode.Set(context.Background(), true)
	if err == nil || !strings.Contains(err.Error(), "接入点") {
		t.Fatalf("没有路由时应说明原因，实际 %v", err)
	}
	if started || mode.Active() {
		t.Fatal("没有路由时不应启动数据面")
	}
}

func TestTunEnableOnlyRestrictsBothDeviceAndRoutes(t *testing.T) {
	lan := netip.MustParsePrefix("10.10.254.0/24")
	free := netip.MustParsePrefix("10.50.0.0/16")
	all := []netip.Prefix{lan, free}
	var started []netip.Prefix
	device := &fakeTunnel{name: "nelan"}
	manager := &fakeRouteManager{device: device}
	mode := app.NewTunMode(func() []netip.Prefix { return all }, nil,
		func(_ context.Context, prefixes []netip.Prefix, _ tun.Dial) (app.TunDevice, error) {
			started = prefixes
			return device, nil
		})
	mode.WithRoutes(manager)
	defer mode.Close(t.Context())
	for _, invalid := range [][]netip.Prefix{nil, {free, free}, {netip.MustParsePrefix("10.0.0.0/8")}} {
		if err := mode.EnableOnly(t.Context(), invalid); err == nil || started != nil {
			t.Fatalf("unexpected start for %v, err = %v", invalid, err)
		}
	}
	only := []netip.Prefix{free}
	if err := mode.EnableOnly(t.Context(), only); err != nil {
		t.Fatal(err)
	}
	only[0] = lan
	if !slices.Equal(started, []netip.Prefix{free}) || !slices.Equal(manager.installed, started) {
		t.Fatalf("device and OS should only see %v: %v, %v", free, started, manager.installed)
	}
	if err := mode.Set(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	device.closed = false
	if err := mode.Restore(t.Context()); err != nil || !slices.Equal(manager.installed, []netip.Prefix{free}) {
		t.Fatalf("restore widened approved subset to %v: %v", manager.installed, err)
	}
}

func TestTunModeIsExclusiveWithSystemProxy(t *testing.T) {
	routes := func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} }
	peer := app.NewProxyMode(&fakeSystemProxy{}, (&net.Dialer{}).DialContext)
	device := &fakeTunnel{name: "nelan"}
	started := 0
	mode := app.NewTunMode(routes, nil, func(context.Context, []netip.Prefix, tun.Dial) (app.TunDevice, error) {
		started++
		return device, nil
	})
	app.LinkModes(peer, mode)
	ctx := context.Background()
	t.Cleanup(func() { _ = peer.Close(ctx); _ = mode.Close(ctx) })
	if err := peer.Set(ctx, true); err != nil {
		t.Fatal(err)
	}
	if err := mode.Set(ctx, true); err == nil || !strings.Contains(err.Error(), "系统代理") {
		t.Fatalf("系统代理开启时应拒绝启用 TUN，实际 %v", err)
	}
	if started != 0 || mode.Active() {
		t.Fatal("拒绝后不应启动数据面")
	}
	if err := peer.Set(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := mode.Set(ctx, true); err != nil {
		t.Fatal(err)
	}
	if started != 1 || !mode.Active() {
		t.Fatalf("系统代理关闭后应能启用 TUN，启动次数 %d", started)
	}
	if err := mode.Set(ctx, true); err != nil || started != 1 {
		t.Fatalf("重复启用不应重启数据面，启动次数 %d", started)
	}
}

func TestTunModeReportsStartFailure(t *testing.T) {
	routes := func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} }
	startErr := errors.New("create interface denied")
	mode := app.NewTunMode(routes, nil, func(context.Context, []netip.Prefix, tun.Dial) (app.TunDevice, error) {
		return nil, startErr
	})
	ctx := context.Background()
	err := mode.Set(ctx, true)
	if err == nil || !strings.Contains(err.Error(), "启用 TUN 失败") || !errors.Is(err, startErr) {
		t.Fatalf("启动失败应返回可读错误并保留原因，实际 %v", err)
	}
	if mode.Active() {
		t.Fatal("启动失败后不应处于活动状态")
	}
	if err := mode.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := mode.Set(ctx, true); err == nil || !strings.Contains(err.Error(), "退出") {
		t.Fatalf("关闭后应拒绝启用，实际 %v", err)
	}
}

func TestTunModeCloseStopsTunnel(t *testing.T) {
	routes := func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} }
	device := &fakeTunnel{name: "nelan"}
	mode := app.NewTunMode(routes, nil, func(context.Context, []netip.Prefix, tun.Dial) (app.TunDevice, error) {
		return device, nil
	})
	ctx := context.Background()
	if err := mode.Set(ctx, true); err != nil {
		t.Fatal(err)
	}
	if err := mode.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if !device.closed || mode.Active() || mode.InterfaceName() != "" {
		t.Fatal("Close 后数据面应停止")
	}
	if err := mode.Set(ctx, false); err != nil {
		t.Fatalf("停止后再次停止应为空操作：%v", err)
	}
}

func waitForOnline(t *testing.T, service *app.Service) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		if service.State().Profiles[0].Status == app.Online {
			return
		}
		select {
		case <-service.Changes():
		case <-deadline:
			t.Fatal("接入点未上线")
		}
	}
}

type fakeRouteManager struct {
	device     *fakeTunnel
	installed  []netip.Prefix
	installErr error
	removeErr  error
}

func (r *fakeRouteManager) Install(_ context.Context, name string, prefixes []netip.Prefix) error {
	if name != r.device.name || r.device.closed {
		return errors.New("测试设备不可用")
	}
	r.installed = slices.Clone(prefixes)
	return r.installErr
}

func (r *fakeRouteManager) Remove(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.device.closed && len(r.installed) != 0 {
		return errors.New("设备在路由移除前关闭")
	}
	if r.removeErr != nil {
		return r.removeErr
	}
	r.installed = nil
	return nil
}

func TestTunRouteCleanupCanBeRetried(t *testing.T) {
	prefixes := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	for _, installFails := range []bool{false, true} {
		device := &fakeTunnel{name: "nelan0"}
		mode := app.NewTunMode(func() []netip.Prefix { return prefixes }, nil,
			func(context.Context, []netip.Prefix, tun.Dial) (app.TunDevice, error) { return device, nil })
		blocked := errors.New("无法移除路由")
		routes := &fakeRouteManager{device: device, removeErr: blocked}
		if installFails {
			routes.installErr = errors.New("部分路由安装失败")
		}
		mode.WithRoutes(routes)
		ctx := t.Context()
		err := mode.Set(ctx, true)
		if installFails && (!errors.Is(err, routes.installErr) || !errors.Is(err, blocked)) || !installFails && err != nil {
			t.Fatalf("启用 TUN 返回意外结果：%v", err)
		}
		if !slices.Equal(routes.installed, prefixes) {
			t.Fatalf("接管网段 %v，预期 %v", routes.installed, prefixes)
		}
		if err := mode.Set(ctx, false); !errors.Is(err, blocked) || !mode.Active() || device.closed {
			t.Fatalf("清理失败时应保留运行中的设备：%v", err)
		}
		routes.removeErr = nil
		if err := mode.Set(ctx, false); err != nil || mode.Active() || !device.closed || len(routes.installed) != 0 {
			t.Fatalf("重试后应清理路由并关闭设备：%v", err)
		}
	}
}

func TestNetworkModesConcurrentEnable(t *testing.T) {
	proxy := app.NewProxyMode(&fakeSystemProxy{}, (&net.Dialer{}).DialContext)
	tunnel := app.NewTunMode(func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} }, nil,
		func(context.Context, []netip.Prefix, tun.Dial) (app.TunDevice, error) { return &fakeTunnel{}, nil })
	app.LinkModes(proxy, tunnel)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start, results := make(chan struct{}), make(chan error, 2)
	for _, mode := range []app.Mode{proxy, tunnel} {
		go func() {
			<-start
			results <- mode.Set(ctx, true)
		}()
	}
	close(start)
	successes := 0
	for range 2 {
		select {
		case err := <-results:
			if err == nil {
				successes++
			}
		case <-ctx.Done():
			t.Fatal("并发启用两个模式未返回")
		}
	}
	defer proxy.Close(ctx)
	defer tunnel.Close(ctx)
	if successes != 1 || proxy.Active() == tunnel.Active() {
		t.Fatal("并发启用后应只有一种接管模式运行")
	}
}
