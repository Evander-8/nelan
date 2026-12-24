package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"

	"nelan/internal/network"
	"nelan/internal/store"
)

// ProfileSOCKSStatus reports the live state of one profile's dedicated
// loopback SOCKS5 listener. Address is empty while the listener is not active.
type ProfileSOCKSStatus struct {
	Address string
	Error   string
}

type profileSOCKSListener struct {
	name     string
	listener *network.SOCKS
	address  string
	target   string
	lastErr  string
}

// SOCKSManager manages the unified loopback SOCKS5 listener plus optional
// per-profile listeners according to Settings and profile configuration.
type SOCKSManager struct {
	applyMu  sync.Mutex
	mu       sync.Mutex
	service  *Service
	listener *network.SOCKS
	address  string
	target   string
	enabled  bool
	lastErr  string
	profiles map[string]*profileSOCKSListener
	closed   bool
}

func NewSOCKSManager(service *Service) *SOCKSManager {
	return &SOCKSManager{
		service:  service,
		profiles: make(map[string]*profileSOCKSListener),
	}
}

func (m *SOCKSManager) Apply(settings store.Settings) error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return net.ErrClosed
	}
	service := m.service
	m.mu.Unlock()

	if service == nil {
		return errors.New("SOCKS5 服务未初始化")
	}

	validated, err := validateAndNormalizeSettings(settings)
	if err != nil {
		m.mu.Lock()
		m.lastErr = err.Error()
		m.mu.Unlock()
		service.Logf(LogError, "SOCKS5 配置无效：%v", err)
		return err
	}

	return m.applyListeners(service, validated)
}

func (m *SOCKSManager) applyGlobal(service *Service, settings store.Settings) error {
	m.mu.Lock()
	oldListener := m.listener
	currentTarget := m.target
	currentErr := m.lastErr
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return net.ErrClosed
	}

	if !settings.IsSOCKSEnabled() {
		var closeErr error
		if oldListener != nil {
			closeErr = oldListener.Close()
			service.Log(LogInfo, "SOCKS5 代理已停止")
		}
		m.mu.Lock()
		m.listener = nil
		m.address = ""
		m.target = ""
		m.enabled = false
		m.lastErr = ""
		m.mu.Unlock()
		return closeErr
	}

	target := net.JoinHostPort(settings.ListenAddress, strconv.Itoa(settings.SOCKSPort))
	if oldListener != nil && currentTarget == target && currentErr == "" {
		m.mu.Lock()
		m.enabled = true
		m.mu.Unlock()
		return nil
	}

	var closeErr error
	if oldListener != nil {
		closeErr = oldListener.Close()
		service.Logf(LogInfo, "正在重启 SOCKS5 代理（旧监听已关闭）")
	}

	ln, listenErr := network.ListenSOCKS(target, service.DialSOCKSContext)
	if listenErr != nil {
		m.mu.Lock()
		m.listener = nil
		m.address = ""
		m.target = ""
		m.enabled = false
		m.lastErr = listenErr.Error()
		m.mu.Unlock()
		service.Logf(LogError, "SOCKS5 代理启动失败（%s）：%v", target, listenErr)
		return errors.Join(closeErr, listenErr)
	}

	bound := ln.Addr().String()
	m.mu.Lock()
	m.listener = ln
	m.address = bound
	m.target = target
	m.enabled = true
	m.lastErr = ""
	m.mu.Unlock()
	service.Logf(LogInfo, "SOCKS5 代理已启动：%s", bound)
	return closeErr
}

func (m *SOCKSManager) applyListeners(service *Service, settings store.Settings) error {
	configs := service.ProfileSOCKSConfigs(settings.SOCKSPort)
	desired := make(map[string]ProfileSOCKSConfig)
	order := make([]string, 0, len(configs))
	for _, cfg := range configs {
		if !cfg.Enabled {
			continue
		}
		desired[cfg.ProfileID] = cfg
		order = append(order, cfg.ProfileID)
	}

	m.mu.Lock()
	oldEntries := make(map[string]*profileSOCKSListener, len(m.profiles))
	for id, entry := range m.profiles {
		oldEntries[id] = entry
	}
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return net.ErrClosed
	}

	targetFor := func(cfg ProfileSOCKSConfig) string {
		if cfg.Port < 1 || cfg.Port > 65535 {
			return ""
		}
		return net.JoinHostPort(settings.ListenAddress, strconv.Itoa(cfg.Port))
	}
	kept := make(map[string]*profileSOCKSListener)
	for _, id := range order {
		cfg := desired[id]
		target := targetFor(cfg)
		existing := oldEntries[id]
		if target == "" || existing == nil || existing.listener == nil || existing.target != target || existing.lastErr != "" {
			continue
		}
		existing.name = cfg.Name
		if existing.name == "" {
			existing.name = id
		}
		kept[id] = existing
	}

	// Close every listener that is going away or moving before binding any
	// replacement so port swaps and auto-port shifts never collide with
	// listeners from the previous configuration.
	for id, entry := range oldEntries {
		if _, ok := kept[id]; ok || entry == nil {
			continue
		}
		if entry.listener != nil {
			_ = entry.listener.Close()
		}
		if cfg, stillDesired := desired[id]; stillDesired {
			name := cfg.Name
			if name == "" {
				name = id
			}
			service.Logf(LogInfo, "正在重启接入点「%s」独立 SOCKS5 代理（旧监听已关闭）", name)
		} else {
			service.Logf(LogInfo, "接入点「%s」独立 SOCKS5 代理已停止", entry.name)
		}
	}

	next := make(map[string]*profileSOCKSListener, len(desired))
	var errs []error
	// Moving profiles have released their old ports. Rebind the unified
	// listener now so its previous port is also free for any new profile.
	if err := m.applyGlobal(service, settings); err != nil {
		errs = append(errs, err)
	}
	for _, id := range order {
		if keep := kept[id]; keep != nil {
			next[id] = keep
			continue
		}
		cfg := desired[id]
		name := cfg.Name
		if name == "" {
			name = id
		}
		target := targetFor(cfg)
		if target == "" {
			msg := "没有可用的独立 SOCKS5 端口"
			next[id] = &profileSOCKSListener{name: name, lastErr: msg}
			service.Logf(LogError, "接入点「%s」独立 SOCKS5 代理启动失败：%s", name, msg)
			errs = append(errs, fmt.Errorf("接入点「%s」%s", name, msg))
			continue
		}
		profileID := id
		ln, listenErr := network.ListenSOCKS(target, func(ctx context.Context, networkName, address string) (net.Conn, error) {
			return service.dialProfileTunnel(ctx, profileID, networkName, address)
		})
		if listenErr != nil {
			next[id] = &profileSOCKSListener{name: name, target: target, lastErr: listenErr.Error()}
			service.Logf(LogError, "接入点「%s」独立 SOCKS5 代理启动失败（%s）：%v", name, target, listenErr)
			errs = append(errs, fmt.Errorf("接入点「%s」独立 SOCKS5 代理启动失败（%s）：%w", name, target, listenErr))
			continue
		}
		bound := ln.Addr().String()
		next[id] = &profileSOCKSListener{
			name:     name,
			listener: ln,
			address:  bound,
			target:   target,
		}
		service.Logf(LogInfo, "接入点「%s」独立 SOCKS5 代理已启动：%s", name, bound)
	}

	m.mu.Lock()
	m.profiles = next
	m.mu.Unlock()
	return errors.Join(errs...)
}

func (m *SOCKSManager) Address() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.address
}

func (m *SOCKSManager) Enabled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.enabled
}

func (m *SOCKSManager) Error() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastErr
}

// Profiles snapshots every dedicated profile SOCKS listener state.
func (m *SOCKSManager) Profiles() map[string]ProfileSOCKSStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]ProfileSOCKSStatus, len(m.profiles))
	for id, entry := range m.profiles {
		if entry == nil {
			continue
		}
		out[id] = ProfileSOCKSStatus{Address: entry.address, Error: entry.lastErr}
	}
	return out
}

func (m *SOCKSManager) ProfileAddress(profileID string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if entry := m.profiles[profileID]; entry != nil {
		return entry.address
	}
	return ""
}

func (m *SOCKSManager) ProfileError(profileID string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if entry := m.profiles[profileID]; entry != nil {
		return entry.lastErr
	}
	return ""
}

func (m *SOCKSManager) Close() error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.mu.Lock()
	m.closed = true
	oldListener := m.listener
	profiles := m.profiles
	service := m.service
	m.listener = nil
	m.address = ""
	m.target = ""
	m.enabled = false
	m.lastErr = ""
	m.profiles = make(map[string]*profileSOCKSListener)
	m.mu.Unlock()

	var errs []error
	if oldListener != nil {
		err := oldListener.Close()
		if err != nil {
			errs = append(errs, err)
		}
		if service != nil {
			service.Log(LogInfo, "SOCKS5 代理已停止")
		}
	}
	for _, entry := range profiles {
		if entry == nil {
			continue
		}
		if entry.listener != nil {
			if err := entry.listener.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		if service != nil {
			service.Logf(LogInfo, "接入点「%s」独立 SOCKS5 代理已停止", entry.name)
		}
	}
	return errors.Join(errs...)
}
