// Adapted from RipperTs/nelan commit 313c6a9 (author: ripper; co-authored by
// Claude Opus 5.6) to keep gateway DNS retries bounded and avoid public DNS
// fallback while preserving UDP and TCP resolver semantics.

package vpn

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"time"
)

// dnsAttemptTimeout bounds one query to one server. The system default of five
// seconds is longer than a whole internal lookup may take, which would leave no
// time to ask again after a lost packet.
const dnsAttemptTimeout = 1800 * time.Millisecond

// newGatewayResolver asks the gateway's DNS servers through dial. A server that
// does not answer in time makes the next query start with the one after it.
func newGatewayResolver(servers []string, dial func(ctx context.Context, network, server string) (net.Conn, error)) *net.Resolver {
	var preferred atomic.Uint32
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		// net.Resolver can retry a failed exchange for every server in the
		// system configuration, even when the tunnel is already gone.
		expired, _ := ctx.Value(dnsExpiredKey{}).(*atomic.Bool)
		err := errors.New("接入点的 DNS 服务器无法访问")
		if len(servers) == 0 {
			return nil, err
		}
		start := preferred.Load()
		for i := range servers {
			if expired != nil && expired.Load() {
				return nil, ErrSessionExpired
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			index := (int(start) + i) % len(servers)
			skip := func() { preferred.CompareAndSwap(uint32(index), uint32((index+1)%len(servers))) }
			conn, dialErr := dialDNSServer(ctx, len(servers) > 1, network, servers[index], dial)
			if dialErr == nil {
				return limitDNSConn(conn, len(servers) > 1, skip), nil
			}
			if errors.Is(dialErr, ErrSessionExpired) {
				markDNSExpired(ctx)
				return nil, dialErr
			}
			if ctx.Err() != nil {
				return nil, dialErr
			}
			skip()
			err = dialErr
		}
		return nil, err
	}}
}

// dialDNSServer keeps an unreachable server from using up the time of the others.
func dialDNSServer(ctx context.Context, limited bool, network, server string, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	if !limited {
		return dial(ctx, network, server)
	}
	// Not canceled after success: the connection may depend on the context,
	// which the resolver releases together with the query.
	limitedCtx, cancel := context.WithCancel(ctx)
	timer := time.AfterFunc(dnsAttemptTimeout, cancel)
	conn, err := dial(limitedCtx, network, server)
	stopped := timer.Stop()
	if err != nil {
		cancel()
		return nil, err
	}
	if !stopped {
		cancel()
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, context.DeadlineExceeded
	}
	return conn, nil
}

// limitDNSConn applies dnsAttemptTimeout to queries on conn. A stream repeats
// lost packets itself, so it is limited only when there is another server.
// The resolver tells datagrams from streams by net.PacketConn.
func limitDNSConn(conn net.Conn, others bool, unanswered func()) net.Conn {
	limited := &dnsConn{Conn: conn, unanswered: unanswered}
	if packets, ok := conn.(net.PacketConn); ok {
		return &dnsPacketConn{dnsConn: limited, packets: packets}
	}
	if !others {
		return conn
	}
	return limited
}

type dnsConn struct {
	net.Conn
	unanswered func()
}

func (c *dnsConn) SetDeadline(t time.Time) error {
	if limit := time.Now().Add(dnsAttemptTimeout); t.IsZero() || t.After(limit) {
		t = limit
	}
	return c.Conn.SetDeadline(t)
}

func (c *dnsConn) noteError(err error) {
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		c.unanswered()
	}
}

func (c *dnsConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.noteError(err)
	return n, err
}

type dnsPacketConn struct {
	*dnsConn
	packets net.PacketConn
}

func (c *dnsPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.packets.ReadFrom(p)
	c.noteError(err)
	return n, addr, err
}
func (c *dnsPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return c.packets.WriteTo(p, addr)
}
