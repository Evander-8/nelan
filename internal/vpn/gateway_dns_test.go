// Adapted from RipperTs/nelan commit 313c6a9 (author: ripper; co-authored by
// Claude Opus 5.6), with additional coverage for retry rotation, expiry,
// cancellation scope, and UDP/TCP wrapper semantics.

package vpn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mythologyli/zju-connect/client"
	"golang.org/x/net/dns/dnsmessage"

	"nelan/internal/network/routing"
)

// dnsResponder answers every A query with 10.0.0.5 after dropping some.
func dnsResponder(t *testing.T, drop int64) (string, *atomic.Int64) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	var asked atomic.Int64
	go func() {
		buf := make([]byte, 1500)
		for {
			n, clientAddr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if asked.Add(1) <= drop {
				continue
			}
			var message dnsmessage.Message
			if message.Unpack(buf[:n]) != nil {
				continue
			}
			message.Response, message.Additionals = true, nil
			message.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: message.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 1},
				Body:   &dnsmessage.AResource{A: [4]byte{10, 0, 0, 5}},
			}}
			if reply, err := message.Pack(); err == nil {
				_, _ = conn.WriteTo(reply, clientAddr)
			}
		}
	}()
	return conn.LocalAddr().String(), &asked
}

func TestGatewayResolverSurvivesLossAndDeadServers(t *testing.T) {
	const budget = 4 * time.Second // As internal/app allows for one lookup.
	var dialer net.Dialer
	lookup := func(resolver *net.Resolver) error {
		ctx, cancel := context.WithTimeout(t.Context(), budget)
		defer cancel()
		addresses, err := resolver.LookupIP(ctx, "ip4", "oa.example.com.")
		if err == nil && (len(addresses) != 1 || addresses[0].String() != "10.0.0.5") {
			t.Fatalf("addresses = %v", addresses)
		}
		return err
	}
	t.Run("lost packet", func(t *testing.T) {
		t.Parallel()
		server, _ := dnsResponder(t, 1)
		if err := lookup(newGatewayResolver([]string{server}, dialer.DialContext)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("dead server", func(t *testing.T) {
		t.Parallel()
		dead, asked := dnsResponder(t, 1<<40)
		alive, _ := dnsResponder(t, 0)
		resolver := newGatewayResolver([]string{dead, alive}, dialer.DialContext)
		for range 3 {
			if err := lookup(resolver); err != nil {
				t.Fatal(err)
			}
		}
		if got := asked.Load(); got != 1 {
			t.Fatalf("the dead server was asked %d times, want once", got)
		}
	})
	t.Run("dial hangs", func(t *testing.T) {
		t.Parallel()
		alive, _ := dnsResponder(t, 0)
		resolver := newGatewayResolver([]string{"dead", alive}, func(ctx context.Context, network, server string) (net.Conn, error) {
			if server == "dead" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return dialer.DialContext(ctx, network, server)
		})
		if err := lookup(resolver); err != nil {
			t.Fatal(err)
		}
	})
}

func TestGatewayResolverRotatesAfterDialFailure(t *testing.T) {
	alive, _ := dnsResponder(t, 0)
	var dialer net.Dialer
	var deadCalls atomic.Int64
	var mu sync.Mutex
	var called []string
	resolver := newGatewayResolver([]string{"first", "second", "third"}, func(ctx context.Context, network, server string) (net.Conn, error) {
		mu.Lock()
		called = append(called, server)
		mu.Unlock()
		if server != "third" {
			deadCalls.Add(1)
			return nil, errors.New("unreachable")
		}
		return dialer.DialContext(ctx, network, alive)
	})
	for range 2 {
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		addresses, err := resolver.LookupIP(ctx, "ip4", "oa.example.com.")
		cancel()
		if err != nil || len(addresses) != 1 || addresses[0].String() != "10.0.0.5" {
			t.Fatalf("addresses = %v, err = %v", addresses, err)
		}
	}
	if got := deadCalls.Load(); got != 2 {
		t.Fatalf("failed servers were tried %d times, want one attempt each", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(called, []string{"first", "second", "third", "third"}) {
		t.Fatalf("dial order = %v, want to keep using the third server", called)
	}
}

func TestGatewayResolverKeepsQueriesOnGatewayServers(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]int{}
	resolver := newGatewayResolver([]string{"gateway-a", "gateway-b"}, func(_ context.Context, _, server string) (net.Conn, error) {
		mu.Lock()
		seen[server]++
		mu.Unlock()
		return nil, errors.New("dial failed")
	})
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if _, err := resolver.LookupIP(ctx, "ip4", "oa.example.com."); err == nil {
		t.Fatal("expected lookup failure")
	}
	mu.Lock()
	defer mu.Unlock()
	if seen["gateway-a"] == 0 || seen["gateway-b"] == 0 || len(seen) != 2 {
		t.Fatalf("dialed servers = %v, want only gateway-a and gateway-b", seen)
	}
}

func TestGatewayResolverMarksExpiredSession(t *testing.T) {
	var attempts atomic.Int64
	var expired atomic.Bool
	resolver := newGatewayResolver([]string{"gateway-a", "gateway-b"}, func(context.Context, string, string) (net.Conn, error) {
		attempts.Add(1)
		return nil, ErrSessionExpired
	})
	ctx := context.WithValue(t.Context(), dnsExpiredKey{}, &expired)
	conn, err := resolver.Dial(ctx, "udp", "ignored:53")
	if conn != nil {
		_ = conn.Close()
		t.Fatal("unexpected connection after expired session")
	}
	if !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("Dial err = %v, want ErrSessionExpired", err)
	}
	if !expired.Load() {
		t.Fatal("session expiry was not recorded")
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("attempts = %d, want 1 without trying another server after expiry", got)
	}
}

type testDNSConn struct {
	deadline time.Time
	readErr  error
}

func (c *testDNSConn) Read([]byte) (int, error)    { return 0, c.readErr }
func (c *testDNSConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *testDNSConn) Close() error                { return nil }
func (c *testDNSConn) LocalAddr() net.Addr         { return &net.TCPAddr{} }
func (c *testDNSConn) RemoteAddr() net.Addr        { return &net.TCPAddr{} }
func (c *testDNSConn) SetDeadline(t time.Time) error {
	c.deadline = t
	return nil
}
func (c *testDNSConn) SetReadDeadline(time.Time) error  { return nil }
func (c *testDNSConn) SetWriteDeadline(time.Time) error { return nil }

type testDNSPacketConn struct {
	*testDNSConn
}

func (c *testDNSPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, nil, c.readErr
}
func (c *testDNSPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }

type testDNSTimeoutError struct{}

func (testDNSTimeoutError) Error() string   { return "timeout" }
func (testDNSTimeoutError) Timeout() bool   { return true }
func (testDNSTimeoutError) Temporary() bool { return true }

func TestLimitDNSConnPreservesStreamAndPacketSemantics(t *testing.T) {
	t.Run("single stream relies on retransmission", func(t *testing.T) {
		base := &testDNSConn{}
		got := limitDNSConn(base, false, func() { t.Fatal("stream timeout should not rotate a lone server") })
		if got != net.Conn(base) {
			t.Fatal("a lone stream was wrapped")
		}
		far := time.Now().Add(time.Hour)
		if err := got.SetDeadline(far); err != nil {
			t.Fatal(err)
		}
		if !base.deadline.Equal(far) {
			t.Fatalf("stream deadline = %v, want %v", base.deadline, far)
		}
	})
	t.Run("stream with other servers is bounded", func(t *testing.T) {
		base := &testDNSConn{readErr: testDNSTimeoutError{}}
		var skipped atomic.Int64
		got := limitDNSConn(base, true, func() { skipped.Add(1) })
		if got == net.Conn(base) {
			t.Fatal("stream was not wrapped with another server available")
		}
		far := time.Now().Add(time.Hour)
		if err := got.SetDeadline(far); err != nil {
			t.Fatal(err)
		}
		if !base.deadline.Before(far) || base.deadline.After(time.Now().Add(dnsAttemptTimeout)) {
			t.Fatalf("stream deadline = %v, want bounded by %v", base.deadline, dnsAttemptTimeout)
		}
		if _, err := got.Read(make([]byte, 1)); err == nil {
			t.Fatal("expected read timeout")
		}
		if got := skipped.Load(); got != 1 {
			t.Fatalf("unanswered calls = %d, want 1", got)
		}
	})
	t.Run("datagram stays a packet conn and rotates on timeout", func(t *testing.T) {
		base := &testDNSConn{readErr: testDNSTimeoutError{}}
		packet := &testDNSPacketConn{testDNSConn: base}
		var skipped atomic.Int64
		got := limitDNSConn(packet, false, func() { skipped.Add(1) })
		packetConn, ok := got.(net.PacketConn)
		if !ok {
			t.Fatal("datagram wrapper no longer implements net.PacketConn")
		}
		far := time.Now().Add(time.Hour)
		if err := got.SetDeadline(far); err != nil {
			t.Fatal(err)
		}
		if !base.deadline.Before(far) || base.deadline.After(time.Now().Add(dnsAttemptTimeout)) {
			t.Fatalf("datagram deadline = %v, want bounded by %v", base.deadline, dnsAttemptTimeout)
		}
		if _, err := got.Read(make([]byte, 1)); err == nil {
			t.Fatal("expected read timeout")
		}
		if _, _, err := packetConn.ReadFrom(make([]byte, 1)); err == nil {
			t.Fatal("expected packet read timeout")
		}
		if got := skipped.Load(); got != 2 {
			t.Fatalf("unanswered calls = %d, want 2", got)
		}
	})
}

func TestSessionDNSResolverRequiresReachableTCPResource(t *testing.T) {
	s := &Session{}
	if s.dnsResolver([]string{"10.0.0.53", "not-an-ip"}) != nil {
		t.Fatal("resolver created without a matching DNS resource")
	}
	s.resources = []resource{{
		Resource: routing.Resource{
			AppID:     "app-dns",
			First:     netip.MustParseAddr("10.0.0.53"),
			Last:      netip.MustParseAddr("10.0.0.53"),
			FirstPort: 53,
			LastPort:  53,
			Protocol:  "tcp",
		},
		selector: client.DomainResource{AppID: "app-dns", NodeGroupID: "g1"},
	}}
	if s.dnsResolver([]string{"10.0.0.54", "not-an-ip"}) != nil {
		t.Fatal("resolver created for an unreachable gateway DNS server")
	}
	if s.dnsResolver([]string{"10.0.0.54", "10.0.0.53", "not-an-ip"}) == nil {
		t.Fatal("reachable gateway DNS server was filtered out")
	}
}
