// Adapted from RipperTs/nelan commits 374c5b0 and 313c6a9 (author: ripper;
// co-authored by Claude Opus 5.6) so upper layers can query published hosts and
// gateway DNS addresses by scope without changing the gateway's request scope.

package vpn

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
)

var _ interface {
	PublishedHosts() map[string][]netip.Addr
	HasDNS() bool
	LookupInternal(context.Context, string) ([]netip.Addr, error)
} = (*Session)(nil)

// PublishedHosts returns the IPv4 addresses the gateway published for host names.
func (s *Session) PublishedHosts() map[string][]netip.Addr {
	hosts := make(map[string][]netip.Addr, len(s.hosts))
	for host, addresses := range s.hosts {
		if found := ipv4Addresses(addresses); len(found) > 0 {
			hosts[host] = found
		}
	}
	return hosts
}

// HasDNS reports whether the gateway resolves names besides PublishedHosts.
func (s *Session) HasDNS() bool { return s.resolver != nil }

// LookupInternal returns the IPv4 addresses host has inside the gateway's
// network: the published ones, or those its DNS servers answer with.
func (s *Session) LookupInternal(ctx context.Context, host string) ([]netip.Addr, error) {
	addresses := s.hosts[host]
	if len(addresses) == 0 {
		if s.resolver == nil {
			// Final, unlike a server that does not answer.
			return nil, &net.DNSError{Err: "接入点未提供 DNS 服务器", Name: host, IsNotFound: true}
		}
		if s.ec != nil && s.ec.isExpired() {
			return nil, ErrSessionExpired
		}
		var expired atomic.Bool
		var err error
		addresses, err = s.resolver.LookupIP(context.WithValue(ctx, dnsExpiredKey{}, &expired), "ip4", host+".")
		if expired.Load() {
			if s.ec != nil {
				s.ec.expired.Store(true)
			}
			return nil, ErrSessionExpired
		}
		if err != nil {
			return nil, err
		}
	}
	found := ipv4Addresses(addresses)
	if len(found) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return found, nil
}

func ipv4Addresses(addresses []net.IP) []netip.Addr {
	var found []netip.Addr
	for _, address := range addresses {
		if ip, ok := netip.AddrFromSlice(address); ok && ip.Unmap().Is4() {
			found = append(found, ip.Unmap())
		}
	}
	return found
}
