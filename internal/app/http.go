package app

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"

	"nelan/internal/network/routing"
)

// Only a miss in the routing snapshot permits direct HTTP traffic. An
// already selected tunnel can independently return routing.ErrUnmatched.
var errDirectAllowed = errors.New("系统代理未匹配路由，允许直连")

// DialHTTPContext forwards matched enabled apps through the tunnel (never
// silently falling back for disabled/offline apps) and dials unmatched traffic
// directly.
func (s *Service) DialHTTPContext(ctx context.Context, network, address string) (net.Conn, error) {
	return s.dialTunnelOrDirect(ctx, "系统代理", network, address)
}

// DialSOCKSContext strictly forwards matched enabled apps through the tunnel
// and rejects unmatched traffic with routing.ErrUnmatched.
func (s *Service) DialSOCKSContext(ctx context.Context, network, address string) (net.Conn, error) {
	return s.dialTunnelOnly(ctx, "SOCKS5", "", network, address)
}

// DialTUNContext strictly forwards matched enabled apps through the tunnel
// and rejects unmatched traffic with routing.ErrUnmatched.
func (s *Service) DialTUNContext(ctx context.Context, network, address string) (net.Conn, error) {
	return s.dialTunnelOnly(ctx, "TUN", "", network, address)
}

func (s *Service) dialTunnelOnly(ctx context.Context, source, profileID, network, address string) (net.Conn, error) {
	target, err := routing.ParseTarget(network, address)
	if err != nil {
		return nil, err
	}
	conn, err := s.dialTunnel(ctx, source, "", routeRequest{target: target, dedicated: profileID})
	if err == errDirectAllowed {
		s.logs.Addf(LogWarn, "[分流] %s -> 未匹配已拒绝 %s", source, target.Address())
		return nil, routing.ErrUnmatched
	}
	return conn, err
}

func formatAddresses(addresses []netip.Addr) string {
	texts := make([]string, len(addresses))
	for i, address := range addresses {
		texts[i] = address.String()
	}
	return strings.Join(texts, "、")
}

func (s *Service) dialTunnelOrDirect(ctx context.Context, source, network, address string) (net.Conn, error) {
	target, err := routing.ParseTarget(network, address)
	if err != nil {
		return nil, err
	}
	conn, err := s.dialTunnel(ctx, source, "", routeRequest{target: target})
	if err != errDirectAllowed {
		return conn, err
	}
	var direct net.Dialer
	if _, err := netip.ParseAddr(target.Host); err == nil {
		conn, err := direct.DialContext(ctx, network, target.Address())
		if err != nil {
			s.logs.Addf(LogWarn, "[分流] %s -> 直连失败 %s：%v", source, target.Address(), err)
			return nil, err
		}
		s.logs.Addf(LogInfo, "[分流] %s -> 直连 %s", source, target.Address())
		return conn, nil
	}
	if s.shouldBlockDirectDNS(target.Host) {
		s.logs.Addf(LogWarn, "[分流] %s -> 已拦截（内网域名禁止本机 DNS 解析） %s", source, target.Address())
		return nil, routing.ErrUnmatched
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", target.Host)
	if err != nil {
		s.logs.Addf(LogWarn, "[分流] %s -> 直连失败 %s：%v", source, target.Address(), err)
		return nil, err
	}
	var unmatched []string
	for _, ip := range addresses {
		literal := target
		literal.Host = ip.Unmap().String()
		conn, err := s.dialTunnel(ctx, source, target.Address(), routeRequest{target: literal})
		if err == nil {
			return conn, nil
		}
		if err != errDirectAllowed {
			return nil, err
		}
		unmatched = append(unmatched, literal.Address())
	}
	var dialError error
	for _, addr := range unmatched {
		conn, dialError = direct.DialContext(ctx, network, addr)
		if dialError == nil {
			s.logs.Addf(LogInfo, "[分流] %s -> 直连 %s", source, target.Address())
			return conn, nil
		}
	}
	if dialError == nil {
		dialError = routing.ErrUnmatched
	}
	s.logs.Addf(LogWarn, "[分流] %s -> 直连失败 %s：%v", source, target.Address(), dialError)
	return nil, dialError
}
