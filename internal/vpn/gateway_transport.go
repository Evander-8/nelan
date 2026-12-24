package vpn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"time"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/underlay"

	"nelan/internal/network/tun"
)

type gatewayTransport struct {
	*underlay.Dialer
	lifetime context.Context
	cancel   context.CancelFunc
}

func newGatewayTransport(host string) (*gatewayTransport, error) {
	autoDetect := tun.Supported() && !isLoopbackHost(host)
	transport, err := underlay.New(underlay.Options{AutoDetect: autoDetect})
	if err != nil {
		return nil, errors.New("无法初始化网关网络连接")
	}
	if tun.Supported() {
		transport.ExcludeIP(tun.InterfaceAddress().AsSlice())
	}
	lifetime, cancel := context.WithCancel(context.Background())
	return &gatewayTransport{Dialer: transport, lifetime: lifetime, cancel: cancel}, nil
}

func (d *gatewayTransport) Close() error {
	d.cancel()
	return d.Dialer.Close()
}

func isLoopbackHost(host string) bool {
	return strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()
}

func (d *gatewayTransport) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	// HTTP transports may detach in-flight dials from their initiating
	// request. They still belong to this probe or VPN session.
	if d.lifetime.Err() != nil {
		return nil, net.ErrClosed
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(d.lifetime, cancel)
	defer stop()
	if runtime.GOOS != "darwin" {
		return d.Dialer.DialContext(ctx, network, address)
	}
	// macOS may route DNS through a different interface (e.g. Tailscale).
	// Resolve before underlay binds the socket. Only the dial target changes,
	// so HTTP Host and TLS SNI still use the original gateway name.
	return dialWithSystemDNS(ctx, network, address, net.DefaultResolver.LookupNetIP, d.Dialer.DialContext)
}

func dialWithSystemDNS(ctx context.Context, network, address string,
	lookup func(context.Context, string, string) ([]netip.Addr, error),
	dial client.DialContextFunc,
) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if _, err := netip.ParseAddr(host); err == nil || host == "" || strings.EqualFold(host, "localhost") {
		return dial(ctx, network, address)
	}
	family := "ip"
	switch network {
	case "tcp4", "udp4":
		family = "ip4"
	case "tcp6", "udp6":
		family = "ip6"
	}
	ips, err := lookup(ctx, family, host)
	if err != nil {
		return nil, err
	}
	for i, ip := range ips {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		target := net.JoinHostPort(ip.Unmap().String(), port)
		remaining := len(ips) - i
		if remaining == 1 {
			return dial(ctx, network, target)
		}
		// A stalled first address must leave time for the other DNS answers,
		// even when the HTTP transport supplies no explicit dial deadline.
		budget := 3 * time.Second
		if deadline, ok := ctx.Deadline(); ok {
			budget = min(budget, time.Until(deadline)/time.Duration(remaining))
		}
		attempt, cancel := context.WithTimeout(ctx, budget)
		conn, err := dial(attempt, network, target)
		cancel()
		if err == nil {
			return conn, nil
		}
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}
