package app

import (
	"context"
	"errors"
	"net"

	"nelan/internal/network/routing"
)

// NetworkDomain limits outbound connections managed by nelan. It cannot
// attest to system-wide isolation and is never sent as a UEM capability.
type NetworkDomain uint8

const (
	DomainSplit NetworkDomain = iota
	DomainTunnel
	DomainLocal
)

var ErrDomainBlocked = errors.New("当前网络域禁止此连接")

func (s *Service) NetworkDomain() NetworkDomain {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.domain
}

func (s *Service) SetNetworkDomain(domain NetworkDomain) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	if domain > DomainLocal {
		return errors.New("无效的网络域")
	}
	if s.domain != domain {
		s.domain = domain
		s.rebuildLocked()
	}
	return nil
}

// Direct HTTP connections are tracked separately from tunnel statistics.
// Recheck both the original hostname and the resolved literal after dialing
// and on every policy or route change.
type directFlow struct {
	net.Conn
	service  *Service
	host, ip routing.Target
}

func (f *directFlow) Close() error {
	f.service.mu.Lock()
	delete(f.service.directFlows, f)
	f.service.mu.Unlock()
	return f.Conn.Close()
}

func (f *directFlow) CloseWrite() error {
	if c, ok := f.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return f.Close()
}

func (s *Service) directAllowedLocked(host, ip routing.Target) bool {
	if s.closed || s.domain == DomainTunnel {
		return false
	}
	for _, target := range []routing.Target{host, ip} {
		_, _, err := s.selectRouteLocked(routeRequest{target: target})
		if !errors.Is(err, routing.ErrUnmatched) {
			return false
		}
	}
	return true
}

func (s *Service) dialDirect(ctx context.Context, network string, host, ip routing.Target) (net.Conn, error) {
	s.mu.Lock()
	allowed := s.directAllowedLocked(host, ip)
	s.mu.Unlock()
	if !allowed {
		return nil, errRouteChanged
	}
	var dialer net.Dialer
	c, err := dialer.DialContext(ctx, network, ip.Address())
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.directAllowedLocked(host, ip) {
		_ = c.Close()
		return nil, errRouteChanged
	}
	f := &directFlow{Conn: c, service: s, host: host, ip: ip}
	s.directFlows[f] = struct{}{}
	return f, nil
}
