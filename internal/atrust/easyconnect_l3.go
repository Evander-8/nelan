package atrust

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/metacubex/gvisor/pkg/buffer"
	"github.com/metacubex/gvisor/pkg/tcpip"
	"github.com/metacubex/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/metacubex/gvisor/pkg/tcpip/header"
	"github.com/metacubex/gvisor/pkg/tcpip/link/channel"
	"github.com/metacubex/gvisor/pkg/tcpip/network/ipv4"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	"github.com/metacubex/gvisor/pkg/tcpip/transport/tcp"
	"github.com/metacubex/gvisor/pkg/tcpip/transport/udp"
)

const (
	easyConnectL3NICID tcpip.NICID = 1
	easyConnectL3MTU   uint32      = 1400
)

// easyConnectL3Stack runs a self-contained, panic-free gVisor IPv4 stack over
// EasyConnect's raw L3 tunnel without using upstream's exiting stack/gvisor.
type easyConnectL3Stack struct {
	conn    io.ReadWriteCloser
	link    *channel.Endpoint
	stack   *stack.Stack
	ctx     context.Context
	cancel  context.CancelFunc
	loops   sync.WaitGroup
	expired atomic.Bool
	closed  atomic.Bool

	closeOnce sync.Once
	closeErr  error
}

func newEasyConnectL3Stack(conn io.ReadWriteCloser, clientIP net.IP) (*easyConnectL3Stack, error) {
	ip4 := clientIP.To4()
	if ip4 == nil {
		return nil, errors.New("EasyConnect 虚拟 IP 无效")
	}
	link := channel.New(128, easyConnectL3MTU, "")
	ipStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		HandleLocal:        true,
	})
	if tcpipErr := ipStack.CreateNIC(easyConnectL3NICID, link); tcpipErr != nil {
		ipStack.Close()
		link.Close()
		return nil, errors.New(tcpipErr.String())
	}
	protoAddr := tcpip.ProtocolAddress{
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4([4]byte(ip4)),
			PrefixLen: 32,
		},
		Protocol: ipv4.ProtocolNumber,
	}
	if tcpipErr := ipStack.AddProtocolAddress(easyConnectL3NICID, protoAddr, stack.AddressProperties{}); tcpipErr != nil {
		ipStack.Close()
		link.Close()
		return nil, errors.New(tcpipErr.String())
	}
	sack := tcpip.TCPSACKEnabled(true)
	_ = ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	cc := tcpip.CongestionControlOption("cubic")
	_ = ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &cc)
	ipStack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: easyConnectL3NICID})

	ctx, cancel := context.WithCancel(context.Background())
	l3 := &easyConnectL3Stack{
		conn:   conn,
		link:   link,
		stack:  ipStack,
		ctx:    ctx,
		cancel: cancel,
	}
	l3.loops.Go(l3.readLoop)
	l3.loops.Go(l3.writeLoop)
	return l3, nil
}

func (l *easyConnectL3Stack) fail() {
	if !l.closed.Load() {
		l.expired.Store(true)
	}
	l.cancel()
}

func (l *easyConnectL3Stack) readLoop() {
	defer l.fail()
	buf := make([]byte, 2048)
	for l.ctx.Err() == nil {
		n, err := l.conn.Read(buf)
		if err != nil {
			return
		}
		if n > 0 && buf[0]>>4 == 4 {
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(buf[:n]),
			})
			l.link.InjectInbound(ipv4.ProtocolNumber, pkt)
			pkt.DecRef()
		}
	}
}

func (l *easyConnectL3Stack) writeLoop() {
	defer l.fail()
	for {
		pkt := l.link.ReadContext(l.ctx)
		if pkt == nil {
			return
		}
		data := pkt.ToBuffer()
		flat := data.Flatten()
		data.Release()
		pkt.DecRef()
		if len(flat) == 0 {
			continue
		}
		if _, err := l.conn.Write(flat); err != nil {
			return
		}
	}
}

func (l *easyConnectL3Stack) isExpired() bool {
	return l != nil && l.expired.Load()
}

func (l *easyConnectL3Stack) dialTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
	if l == nil || l.closed.Load() || l.expired.Load() || l.ctx.Err() != nil {
		return nil, ErrSessionExpired
	}
	ip4 := addr.IP.To4()
	if ip4 == nil {
		return nil, errors.New("EasyConnect 暂仅支持 IPv4 目标")
	}
	dialCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(l.ctx, cancel)
	defer func() {
		stop()
		cancel()
	}()
	conn, err := gonet.DialContextTCP(dialCtx, l.stack, tcpip.FullAddress{
		NIC:  easyConnectL3NICID,
		Addr: tcpip.AddrFrom4([4]byte(ip4)),
		Port: uint16(addr.Port),
	}, ipv4.ProtocolNumber)
	if err != nil {
		if l.expired.Load() {
			return nil, ErrSessionExpired
		}
		return nil, err
	}
	return conn, nil
}

func (l *easyConnectL3Stack) dialUDP(ctx context.Context, addr *net.UDPAddr) (net.Conn, error) {
	if l == nil || l.closed.Load() || l.expired.Load() || l.ctx.Err() != nil {
		return nil, ErrSessionExpired
	}
	ip4 := addr.IP.To4()
	if ip4 == nil {
		return nil, errors.New("EasyConnect 暂仅支持 IPv4 目标")
	}
	conn, err := gonet.DialUDP(l.stack, nil, &tcpip.FullAddress{
		NIC:  easyConnectL3NICID,
		Addr: tcpip.AddrFrom4([4]byte(ip4)),
		Port: uint16(addr.Port),
	}, ipv4.ProtocolNumber)
	if err != nil {
		if l.expired.Load() {
			return nil, ErrSessionExpired
		}
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	return conn, nil
}

func (l *easyConnectL3Stack) Close() error {
	if l == nil {
		return nil
	}
	l.closeOnce.Do(func() {
		l.closed.Store(true)
		l.cancel()
		if l.conn != nil {
			l.closeErr = l.conn.Close()
		}
		l.loops.Wait()
		if l.stack != nil {
			l.stack.Close()
		}
		if l.link != nil {
			l.link.Close()
		}
	})
	return l.closeErr
}
