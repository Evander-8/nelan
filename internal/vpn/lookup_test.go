// Adapted from RipperTs/nelan commits 374c5b0 and 313c6a9 (author: ripper;
// co-authored by Claude Opus 5.6), with additional coverage for scoped
// published hosts, gateway DNS IPv4 lookups, expiry, and context deadlines.

package vpn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestLookupInternal(t *testing.T) {
	s := &Session{hosts: map[string][]net.IP{
		"oa.example.com":   {net.ParseIP("10.0.0.5"), net.ParseIP("fd00::1")},
		"v6.example.com":   {net.ParseIP("fd00::1")},
		"dual.example.com": {net.ParseIP("10.0.0.6"), net.ParseIP("10.0.0.7")},
	}}
	got, err := s.LookupInternal(t.Context(), "oa.example.com")
	if err != nil || !slices.Equal(got, []netip.Addr{netip.MustParseAddr("10.0.0.5")}) {
		t.Fatalf("published host = %v, %v", got, err)
	}
	got, err = s.LookupInternal(t.Context(), "dual.example.com")
	if err != nil || !slices.Equal(got, []netip.Addr{netip.MustParseAddr("10.0.0.6"), netip.MustParseAddr("10.0.0.7")}) {
		t.Fatalf("multi-address published host = %v, %v", got, err)
	}
	if _, err := s.LookupInternal(t.Context(), "v6.example.com"); err == nil {
		t.Fatal("expected an error for a host without IPv4 addresses")
	} else {
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			t.Fatalf("IPv6-only host err = %v, want IsNotFound", err)
		}
	}
	if _, err := s.LookupInternal(t.Context(), "jump.example.com"); err == nil {
		t.Fatal("expected an error without a DNS server")
	} else {
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			t.Fatalf("missing DNS err = %v, want IsNotFound", err)
		}
	}
	if s.HasDNS() {
		t.Fatal("session without resolver reports DNS")
	}
	published := s.PublishedHosts()
	want := map[string][]netip.Addr{
		"oa.example.com":   {netip.MustParseAddr("10.0.0.5")},
		"dual.example.com": {netip.MustParseAddr("10.0.0.6"), netip.MustParseAddr("10.0.0.7")},
	}
	if len(published) != len(want) {
		t.Fatalf("published hosts = %v, want %v", published, want)
	}
	for host, addresses := range want {
		if !slices.Equal(published[host], addresses) {
			t.Fatalf("published[%q] = %v, want %v", host, published[host], addresses)
		}
	}
	published["oa.example.com"][0] = netip.MustParseAddr("192.0.2.1")
	if !s.hosts["oa.example.com"][0].Equal(net.ParseIP("10.0.0.5")) {
		t.Fatal("PublishedHosts shares its slice with the session")
	}
}

func TestLookupInternalUsesGatewayDNSServer(t *testing.T) {
	server, asked := dnsResponder(t, 0)
	var dialer net.Dialer
	s := &Session{resolver: newGatewayResolver([]string{server}, dialer.DialContext)}
	if !s.HasDNS() {
		t.Fatal("session with resolver reports no DNS")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	got, err := s.LookupInternal(ctx, "jump.example.com")
	if err != nil || !slices.Equal(got, []netip.Addr{netip.MustParseAddr("10.0.0.5")}) {
		t.Fatalf("DNS lookup = %v, %v", got, err)
	}
	if asked.Load() == 0 {
		t.Fatal("gateway DNS server was not queried")
	}
}

func TestLookupInternalReportsExpiry(t *testing.T) {
	for _, tc := range []struct {
		name string
		ec   bool
	}{
		{name: "easyconnect", ec: true},
		{name: "atrust"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ec := &easyConnectClient{}
			var attempts atomic.Int64
			s := &Session{resolver: newGatewayResolver([]string{"gateway"}, func(context.Context, string, string) (net.Conn, error) {
				attempts.Add(1)
				return nil, ErrSessionExpired
			})}
			if tc.ec {
				s.ec = ec
				ec.expired.Store(false)
			}
			if _, err := s.LookupInternal(t.Context(), "jump.example.com"); !errors.Is(err, ErrSessionExpired) {
				t.Fatalf("err = %v, want ErrSessionExpired", err)
			}
			if tc.ec && !ec.expired.Load() {
				t.Fatal("the EasyConnect session was not marked expired")
			}
			if attempts.Load() != 1 {
				t.Fatalf("expired session dialed %d times", attempts.Load())
			}
		})
	}
	t.Run("already expired easyconnect", func(t *testing.T) {
		ec := &easyConnectClient{}
		ec.expired.Store(true)
		var attempts atomic.Int64
		s := &Session{
			ec: ec,
			resolver: newGatewayResolver([]string{"gateway"}, func(context.Context, string, string) (net.Conn, error) {
				attempts.Add(1)
				return nil, errors.New("should not dial")
			}),
		}
		if _, err := s.LookupInternal(t.Context(), "jump.example.com"); !errors.Is(err, ErrSessionExpired) {
			t.Fatalf("err = %v, want ErrSessionExpired", err)
		}
		if attempts.Load() != 0 {
			t.Fatalf("DNS dial attempts = %d, want 0", attempts.Load())
		}
	})
}

func TestLookupInternalHonorsContextDeadline(t *testing.T) {
	s := &Session{resolver: newGatewayResolver([]string{"slow"}, func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})}
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := s.LookupInternal(ctx, "jump.example.com"); err == nil {
		t.Fatal("expected lookup failure when context expires")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("lookup took %v after context deadline", elapsed)
	}
}
