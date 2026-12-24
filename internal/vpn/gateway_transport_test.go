package vpn

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestEasyConnectControlTrafficUsesGatewayDialer(t *testing.T) {
	client := newEasyConnectHTTPClient((&net.Dialer{}).DialContext)
	defer client.CloseIdleConnections()
	tr := client.Transport.(*http.Transport)
	if tr.Proxy != nil || tr.DialContext == nil {
		t.Fatal("EasyConnect gateway requests must dial the gateway directly through the underlay")
	}
}

func TestClosedGatewayTransportRefusesLateDials(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	transport, err := newGatewayTransport("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := transport.Close(); err != nil {
		t.Fatal(err)
	}
	conn, err := transport.DialContext(t.Context(), "tcp", listener.Addr().String())
	if conn != nil {
		conn.Close()
	}
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("late dial after transport close = %v", err)
	}
}

func TestGatewaySystemDNSKeepsHTTPSAuthority(t *testing.T) {
	const host = "vpn.example.test"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.ServerName != host || !strings.HasPrefix(r.Host, host+":") {
			t.Errorf("gateway name lost: SNI=%q Host=%q", r.TLS.ServerName, r.Host)
		}
		_, _ = io.WriteString(w, `{"code":0,"data":{}}`)
	}))
	defer server.Close()
	target := server.Listener.Addr().String()
	ip, port, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := newGatewayTransport(ip)
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	lookup := func(_ context.Context, family, name string) ([]netip.Addr, error) {
		if family != "ip" || name != host {
			t.Errorf("unexpected lookup %s %s", family, name)
		}
		return []netip.Addr{netip.MustParseAddr(ip)}, nil
	}
	bound := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != target {
			return nil, errors.New("underlay must only receive the resolved IP and original port")
		}
		return transport.Dialer.DialContext(ctx, network, addr)
	}
	sess := newATrustPwdSession(net.JoinHostPort(host, port), func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialWithSystemDNS(ctx, network, addr, lookup, bound)
	}, nil)
	defer sess.httpClient.CloseIdleConnections()
	if _, err := sess.authConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestGatewaySystemDNSFallbackAndCancellation(t *testing.T) {
	lookup := func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.1")}, nil
	}
	for _, cancelFirst := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		calls := 0
		lastErr := errors.New("last dial")
		dial := func(attempt context.Context, network, addr string) (net.Conn, error) {
			calls++
			if network != "tcp" {
				t.Fatalf("network = %q", network)
			}
			if calls == 1 {
				deadline, ok := attempt.Deadline()
				if addr != "[2001:db8::1]:8443" || !ok || time.Until(deadline) > time.Second/2 {
					t.Fatalf("first attempt = %s, deadline = %v", addr, deadline)
				}
				if cancelFirst {
					cancel()
				}
				return nil, errors.New("unreachable")
			}
			if addr != "192.0.2.1:8443" {
				t.Fatalf("fallback address = %s", addr)
			}
			return nil, lastErr
		}
		_, err := dialWithSystemDNS(ctx, "tcp", "vpn.example.test:8443", lookup, dial)
		cancel()
		if cancelFirst {
			if !errors.Is(err, context.Canceled) || calls != 1 {
				t.Fatalf("canceled dial = %v after %d calls", err, calls)
			}
		} else if !errors.Is(err, lastErr) || calls != 2 {
			t.Fatalf("fallback dial = %v after %d calls", err, calls)
		}
	}
}

func TestGatewaySystemDNSLookupFailureAndLiteralBypass(t *testing.T) {
	dnsErr := errors.New("system DNS unavailable")
	dialErr := errors.New("literal dial")
	lookup := func(_ context.Context, family, host string) ([]netip.Addr, error) {
		if family != "ip4" || host != "vpn.example.test" {
			t.Fatalf("unexpected lookup %s %s", family, host)
		}
		return nil, dnsErr
	}
	dial := func(_ context.Context, _, _ string) (net.Conn, error) { return nil, dialErr }
	if _, err := dialWithSystemDNS(t.Context(), "tcp4", "vpn.example.test:443", lookup, dial); !errors.Is(err, dnsErr) {
		t.Fatalf("DNS failure = %v", err)
	}
	for _, addr := range []string{"localhost:443", "127.0.0.1:443", "192.0.2.1:443", "[2001:db8::1]:443"} {
		if _, err := dialWithSystemDNS(t.Context(), "tcp", addr, lookup, dial); !errors.Is(err, dialErr) {
			t.Errorf("dial %s = %v", addr, err)
		}
	}
}
