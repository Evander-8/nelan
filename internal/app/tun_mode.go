package app

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"time"

	"nelan/internal/network/tun"
	"nelan/internal/platform"
)

// The macOS prompt has its own two-minute limit. Leave time for the helper
// handshake and route installation even if the user approves near that limit.
func TunStartTimeout() time.Duration {
	if runtime.GOOS == "darwin" && !platform.IsElevated() {
		return 3 * time.Minute
	}
	return 30 * time.Second
}

type tunContextError struct {
	msg string
	err error
}

func (e tunContextError) Error() string { return e.msg }
func (e tunContextError) Unwrap() error { return e.err }

// Mode is the toggle surface shared by nelan's mutually exclusive network
// modes: the system proxy and the TUN plane. Each mode refuses to start while
// its peer is active; the loopback SOCKS5 entry point runs independently.
type Mode interface {
	Active() bool
	Set(ctx context.Context, enabled bool) error
	Close(ctx context.Context) error
}

// TunDevice is the running TUN data plane surface TunMode needs. *tun.Tunnel
// satisfies it, so tests can substitute a fake.
type TunDevice interface {
	InterfaceName() string
	Close() error
}

// TunStarter starts the TUN data plane. Passing nil to NewTunMode uses
// startTUN; tests substitute a fake.
type TunStarter func(ctx context.Context, routes []netip.Prefix, dial tun.Dial) (TunDevice, error)

// RouteManager installs and removes system routes that direct resource
// addresses to the TUN interface.
type RouteManager interface {
	Install(context.Context, string, []netip.Prefix) error
	Remove(context.Context) error
}

func startTUN(ctx context.Context, routes []netip.Prefix, dial tun.Dial) (TunDevice, error) {
	tunnel, err := tun.Start(ctx, routes, dial)
	if err != nil {
		return nil, err
	}
	return tunnel, nil
}

// TunMode owns the TUN device and the system routes that point to it.
type TunMode struct {
	mu           sync.Mutex
	enableMu     *sync.Mutex
	routes       func() []netip.Prefix
	start        TunStarter
	dial         tun.Dial
	peer         Mode
	systemRoutes RouteManager
	lastSubset   []netip.Prefix
	tunnel       TunDevice
	cancel       context.CancelFunc
	startCancel  context.CancelFunc
	startDone    chan struct{}
	unexpected   chan struct{}
	logs         *LogStore
	closed       bool
}

// NewTunMode builds the TUN mode controller. routes reports the service's
// current IPv4 TCP route set and dial is the service's DialTUNContext. start may
// be nil to use tun.Start.
func NewTunMode(routes func() []netip.Prefix, dial tun.Dial, start TunStarter) *TunMode {
	if start == nil {
		start = startTUN
	}
	return &TunMode{routes: routes, dial: dial, start: start, enableMu: new(sync.Mutex), unexpected: make(chan struct{}, 1)}
}

// LinkModes serializes enable requests for the paired modes. Call it before
// either mode is used.
func LinkModes(proxy *ProxyMode, tunnel *TunMode) {
	gate := new(sync.Mutex)
	proxy.enableMu, tunnel.enableMu = gate, gate
	proxy.peer, tunnel.peer = tunnel, proxy
}

// WithRoutes configures the system route manager used with the TUN data plane.
func (m *TunMode) WithRoutes(routes RouteManager) { m.systemRoutes = routes }

// WithLogger attaches an optional LogStore to record TUN mode lifecycle events.
func (m *TunMode) WithLogger(logs *LogStore) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.logs = logs
}

// Set starts or stops the data plane. The tunnel outlives this call: only
// stopping or Close cancels it. Starting again while active is a no-op.
func (m *TunMode) Set(ctx context.Context, enabled bool) error {
	return m.set(ctx, enabled, nil)
}

// EnableOnly retries a user-approved subset after a conflict. Never widen it
// to include newly enabled resources, or install a route that disappeared.
func (m *TunMode) EnableOnly(ctx context.Context, prefixes []netip.Prefix) error {
	if len(prefixes) == 0 {
		return errors.New("所有路由均冲突，请改用 SOCKS5 或系统代理")
	}
	return m.set(ctx, true, prefixes)
}

// Restore is used if switching to the system proxy failed. Preserve any
// explicit route exclusions the user approved for the last active tunnel.
func (m *TunMode) Restore(ctx context.Context) error {
	m.mu.Lock()
	only := m.lastSubset
	m.mu.Unlock()
	return m.set(ctx, true, only)
}

func availableTUNRoutes(routes, selected []netip.Prefix) bool {
	available := make(map[netip.Prefix]bool, len(routes))
	for _, prefix := range routes {
		available[prefix] = true
	}
	for _, prefix := range selected {
		if !available[prefix] {
			return false
		}
		delete(available, prefix)
	}
	return true
}

func (m *TunMode) set(ctx context.Context, enabled bool, only []netip.Prefix) error {
	if enabled {
		m.enableMu.Lock()
		defer m.enableMu.Unlock()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !enabled {
		return m.stop(ctx)
	}
	if m.closed {
		return errors.New("客户端正在退出")
	}
	if m.tunnel != nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return tunContextError{msg: "启用 TUN 超时，请重试", err: err}
		}
		if errors.Is(err, context.Canceled) {
			return tunContextError{msg: "已取消启用 TUN", err: err}
		}
		return err
	}
	if m.peer != nil && m.peer.Active() {
		return errors.New("系统代理正在使用，请先关闭系统代理再启用 TUN")
	}
	routes := slices.Clone(m.routes())
	if len(routes) == 0 {
		return errors.New("没有可用的 IPv4 TCP 路由，请先连接接入点并启用应用")
	}
	if only != nil {
		if !availableTUNRoutes(routes, only) {
			return errors.New("可用路由已变化，请重新启用 TUN")
		}
		routes = slices.Clone(only)
	}
	tunnelCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stopStart := context.AfterFunc(ctx, cancel)
	// Keep the shared enable gate, but leave Active, Close and Set(false)
	// available while the system authorization dialog is waiting for a user.
	started := make(chan struct{})
	m.startCancel, m.startDone = cancel, started
	m.mu.Unlock()
	device, err := m.start(tunnelCtx, routes, m.dial)
	stopStart()
	m.mu.Lock()
	defer close(started)
	m.startCancel, m.startDone = nil, nil
	if err != nil {
		cancel()
		if errors.Is(err, platform.ErrElevationCanceled) {
			m.logs.Add(LogInfo, "已取消 TUN 管理员授权")
			return err
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
			err = tunContextError{msg: "启用 TUN 超时，请重试", err: context.DeadlineExceeded}
		} else if errors.Is(err, context.Canceled) {
			return tunContextError{msg: "已取消启用 TUN", err: err}
		}
		m.logs.Addf(LogError, "启用 TUN 失败：%v", err)
		return fmt.Errorf("启用 TUN 失败：%w", err)
	}
	if err = ctx.Err(); err == nil {
		err = tunnelCtx.Err()
	}
	if err == nil && !availableTUNRoutes(m.routes(), routes) {
		err = errors.New("可用路由已变化，请重新启用 TUN")
	}
	if err != nil {
		cancel()
		return errors.Join(err, device.Close())
	}
	if m.systemRoutes != nil {
		if err := m.systemRoutes.Install(ctx, device.InterfaceName(), routes); err != nil {
			rollback, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer stop()
			cleanupErr := m.systemRoutes.Remove(rollback)
			m.logs.Addf(LogError, "启用 TUN 系统路由失败：%v", err)
			// The device can still forward traffic while cleanup is pending.
			if cleanupErr != nil {
				m.trackDevice(tunnelCtx, device, cancel)
				return errors.Join(fmt.Errorf("启用 TUN 系统路由失败：%w", err), fmt.Errorf("仍有路由待清理，请关闭 TUN 重试：%w", cleanupErr))
			}
			cancel()
			return errors.Join(fmt.Errorf("启用 TUN 系统路由失败：%w", err), device.Close())
		}
	}
	m.trackDevice(tunnelCtx, device, cancel)
	m.lastSubset = slices.Clone(only)
	if only != nil {
		m.logs.Addf(LogWarn, "TUN 已跳过冲突网段，仅启用其余 %d 条路由（接口 %s）", len(routes), device.InterfaceName())
	} else {
		m.logs.Addf(LogInfo, "TUN 已启用（接口 %s，%d 条路由）", device.InterfaceName(), len(routes))
	}
	return nil
}

// UnexpectedStops signals that a device stopped independently of a mode
// switch. Read Active again to see if route cleanup needs a retry.
func (m *TunMode) UnexpectedStops() <-chan struct{} { return m.unexpected }

func (m *TunMode) trackDevice(ctx context.Context, device TunDevice, cancel context.CancelFunc) {
	m.tunnel, m.cancel = device, cancel
	watched, ok := device.(interface{ Done() <-chan struct{} })
	if !ok {
		return
	}
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-watched.Done():
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		// A normal stop cancels this device's context before closing it.
		// Ignore a delayed event from a previously closed device.
		if ctx.Err() != nil {
			return
		}
		m.logs.Add(LogError, "TUN 设备意外停止，正在清理系统路由")
		cleanup, finish := context.WithTimeout(context.Background(), 15*time.Second)
		defer finish()
		_ = m.stop(cleanup) // stop logs failures and keeps cleanup retryable
		select {
		case m.unexpected <- struct{}{}:
		default:
		}
	}()
}

// Active reports whether the TUN data plane is running.
func (m *TunMode) Active() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tunnel != nil
}

// InterfaceName is the system interface the tunnel runs on, or "" while
// stopped. The platform layer installs the route CIDRs on it.
func (m *TunMode) InterfaceName() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tunnel == nil {
		return ""
	}
	return m.tunnel.InterfaceName()
}

// Close stops the data plane and refuses further toggles.
func (m *TunMode) Close(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return m.stop(ctx)
}

func (m *TunMode) stop(ctx context.Context) error {
	if m.startCancel != nil {
		m.startCancel()
		done := m.startDone
		m.mu.Unlock()
		var err error
		select {
		case <-done:
		case <-ctx.Done():
			err = ctx.Err()
		}
		m.mu.Lock()
		return err
	}
	if m.tunnel == nil {
		return nil
	}
	if m.systemRoutes != nil {
		if err := m.systemRoutes.Remove(ctx); err != nil {
			m.logs.Addf(LogError, "移除 TUN 系统路由失败：%v", err)
			return fmt.Errorf("移除 TUN 系统路由失败，请关闭 TUN 重试：%w", err)
		}
	}
	device, cancel := m.tunnel, m.cancel
	m.tunnel, m.cancel = nil, nil
	cancel()
	err := device.Close()
	if err != nil {
		m.logs.Addf(LogWarn, "关闭 TUN 设备时出现错误：%v", err)
	} else {
		m.logs.Add(LogInfo, "TUN 已关闭")
	}
	return err
}
