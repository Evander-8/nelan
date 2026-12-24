package app

import (
	"fmt"
	"net"

	"nelan/internal/store"
)

// LastNetworkMode is local to this installation. Nothing is restored by default.
func (s *Service) LastNetworkMode() store.NetworkMode {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.config.LastMode
}

func (s *Service) RememberNetworkMode(enable bool, proxy *ProxyMode, tunnel *TunMode) error {
	mode := store.ModeForget
	if enable {
		mode = activeMode(proxy, tunnel)
	}
	return s.saveMode(mode, false)
}

// RecordNetworkMode is called only after a successful user action, including
// from the tray. Quitting, failed switches and automatic cleanup don't count.
func (s *Service) RecordNetworkMode(proxy *ProxyMode, tunnel *TunMode) {
	if s.LastNetworkMode() == store.ModeForget {
		return
	}
	if err := s.saveMode(activeMode(proxy, tunnel), true); err != nil {
		s.logs.Addf(LogWarn, "记录网络模式失败：%v", err)
	}
}

// Do not hold the service mutex while querying modes. Starting a tunnel
// reads IPv4Routes under that same mutex.
func activeMode(proxy *ProxyMode, tunnel *TunMode) store.NetworkMode {
	if proxy != nil && proxy.Active() {
		return store.ModeProxy
	}
	if tunnel != nil {
		tunnel.mu.Lock()
		defer tunnel.mu.Unlock()
		// A partial plan is a one-off consent. Never restore it as a full one.
		if tunnel.tunnel != nil && tunnel.lastSubset == nil {
			return store.ModeTUN
		}
	}
	return store.ModeOff
}

func (s *Service) saveMode(mode store.NetworkMode, onlyIfEnabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	if s.config.LastMode == mode || onlyIfEnabled && s.config.LastMode == store.ModeForget {
		return nil
	}
	next := s.config
	next.LastMode = mode
	if err := store.Save(s.path, next); err != nil {
		return fmt.Errorf("保存网络模式失败：%w", err)
	}
	s.config = next
	return nil
}
