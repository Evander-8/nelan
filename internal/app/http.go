package app

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"

	"nelan/internal/routing"
	"nelan/internal/vpn"
)

// Only a miss in the routing snapshot permits direct HTTP traffic. An
// already selected tunnel can independently return routing.ErrUnmatched.
var errDirectAllowed = errors.New("系统代理未匹配路由，允许直连")

// routeMiss marks a routing snapshot miss (not a tunnel rejection), so only it
// may trigger internal-name resolution or the HTTP direct fallback.
type routeMiss struct{}

func (*routeMiss) Error() string        { return routing.ErrUnmatched.Error() }
func (*routeMiss) Unwrap() error        { return routing.ErrUnmatched }
func (*routeMiss) Is(target error) bool { return target == errDirectAllowed }

// DialHTTPContext forwards matched enabled apps through the tunnel (never
// silently falling back for disabled/offline apps) and dials unmatched traffic
// directly.
func (s *Service) DialHTTPContext(ctx context.Context, network, address string) (net.Conn, error) {
	return s.dialTunnelOrDirect(ctx, "系统代理", network, address)
}

// DialSOCKSContext strictly forwards matched enabled apps through the tunnel
// and rejects unmatched traffic with routing.ErrUnmatched.
func (s *Service) DialSOCKSContext(ctx context.Context, network, address string) (net.Conn, error) {
	return s.dialTunnelOnly(ctx, "SOCKS5", network, address)
}

// DialTUNContext strictly forwards matched enabled apps through the tunnel
// and rejects unmatched traffic with routing.ErrUnmatched.
func (s *Service) DialTUNContext(ctx context.Context, network, address string) (net.Conn, error) {
	return s.dialTunnelOnly(ctx, "TUN", network, address)
}

// dialTunnelResolved matches the target as given first. Gateways often publish
// a host only for some ports, or only the network it is in, so an unmatched
// name is matched again by the IPv4 addresses the gateway that may resolve it
// has, but only through that same gateway's resources.
func (s *Service) dialTunnelResolved(ctx context.Context, source, network, address string) (net.Conn, []netip.Addr, error) {
	conn, err := s.dialTunnel(ctx, source, "", network, address)
	if err == nil {
		return conn, nil, nil
	}
	var miss *routeMiss
	if !errors.As(err, &miss) {
		return nil, nil, err
	}
	target, parseErr := routing.ParseTarget(network, address)
	if parseErr != nil {
		return nil, nil, parseErr
	}
	if _, isIP := netip.ParseAddr(target.Host); isIP == nil {
		return nil, nil, err
	}
	results, lookupErr := s.lookupInternalByProfile(ctx, target.Host, "")
	if lookupErr != nil {
		if errors.Is(lookupErr, routing.ErrOffline) || errors.Is(lookupErr, vpn.ErrSessionExpired) {
			return nil, nil, lookupErr
		}
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
	}
	var all []netip.Addr
	for _, result := range results {
		for _, address := range result.addresses {
			ip := address.Unmap()
			if !ip.Is4() || slices.Contains(all, ip) {
				continue
			}
			all = append(all, ip)
			literal := target
			literal.Host = ip.String()
			conn, err := s.dialTunnelProfile(ctx, source, target.Address(), literal, result.profileID, false)
			if err == nil {
				return conn, nil, nil
			}
			if errors.Is(err, errProfileNoMatch) {
				continue
			}
			return nil, all, err
		}
	}
	if len(all) == 0 {
		return nil, nil, err
	}
	return nil, all, &routeMiss{}
}

func (s *Service) dialTunnelOnly(ctx context.Context, source, network, address string) (net.Conn, error) {
	conn, addresses, err := s.dialTunnelResolved(ctx, source, network, address)
	var miss *routeMiss
	if err != nil && errors.As(err, &miss) {
		dest := address
		if target, parseErr := routing.ParseTarget(network, address); parseErr == nil {
			dest = target.Address()
		}
		if len(addresses) > 0 {
			s.logs.Addf(LogWarn, "[分流] %s -> 未匹配已拒绝 %s（内网地址 %s 不在接入点的资源范围内）", source, dest, formatAddresses(addresses))
		} else {
			s.logs.Addf(LogWarn, "[分流] %s -> 未匹配已拒绝 %s", source, dest)
		}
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
	conn, _, err := s.dialTunnelResolved(ctx, source, network, address)
	if err == nil {
		return conn, nil
	}
	if !errors.Is(err, errDirectAllowed) {
		return nil, err
	}
	target, err := routing.ParseTarget(network, address)
	if err != nil {
		return nil, err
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
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", target.Host)
	if err != nil {
		s.logs.Addf(LogWarn, "[分流] %s -> 直连失败 %s：%v", source, target.Address(), err)
		return nil, err
	}
	var unmatched []string
	for _, ip := range addresses {
		literal := target
		literal.Host = ip.Unmap().String()
		conn, err := s.dialTunnel(ctx, source, target.Address(), network, literal.Address())
		if err == nil {
			return conn, nil
		}
		if !errors.Is(err, errDirectAllowed) {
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
