package tun

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"

	"github.com/metacubex/gvisor/pkg/buffer"
	"github.com/metacubex/gvisor/pkg/tcpip"
	"github.com/metacubex/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/metacubex/gvisor/pkg/tcpip/header"
	"github.com/metacubex/gvisor/pkg/tcpip/link/channel"
	"github.com/metacubex/gvisor/pkg/tcpip/network/ipv4"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	"github.com/metacubex/gvisor/pkg/tcpip/transport/tcp"
	"github.com/metacubex/gvisor/pkg/waiter"
	"github.com/mythologyli/sing-tun"
	"github.com/sagernet/sing/common/metadata"
)

type packetDevice struct{ tun.Tun }

func (d packetDevice) Read(p []byte) (int, error) {
	if windows, ok := d.Tun.(interface{ ReadFunc(func([]byte)) error }); ok {
		// ReadFunc keeps the Wintun session alive until the copy and the
		// driver's release both finish, even when Close runs concurrently.
		var n int
		err := windows.ReadFunc(func(packet []byte) { n = copy(p, packet) })
		return n, err
	}
	n, err := d.Tun.Read(p)
	if runtime.GOOS == "darwin" && n >= 4 {
		n = copy(p, p[4:n])
	}
	return n, err
}

type packetStack struct {
	link  *channel.Endpoint
	ip    *stack.Stack
	loops sync.WaitGroup
}

func newPacketStack(ctx context.Context, cancel context.CancelFunc, device io.ReadWriteCloser, handler *connHandler) (*packetStack, error) {
	link := channel.New(128, mtu, "")
	ip := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	setupErr := ip.CreateNIC(1, link)
	if setupErr == nil {
		setupErr = ip.SetSpoofing(1, true)
	}
	if setupErr == nil {
		setupErr = ip.SetPromiscuousMode(1, true)
	}
	if setupErr != nil {
		ip.Close()
		link.Close()
		return nil, errors.New(setupErr.String())
	}
	ip.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	forward := tcp.NewForwarder(ip, 0, 128, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		dst := metadata.SocksaddrFromNet(&net.TCPAddr{IP: net.IP(id.LocalAddress.AsSlice()), Port: int(id.LocalPort)})
		if !handler.routed(dst.Addr) || ctx.Err() != nil {
			r.Complete(true)
			return
		}
		queue := new(waiter.Queue)
		endpoint, err := r.CreateEndpoint(queue)
		r.Complete(err != nil)
		if err != nil {
			return
		}
		conn := gonet.NewTCPConn(queue, endpoint)
		go func() { _ = handler.NewConnection(ctx, conn, metadata.Metadata{Destination: dst}) }()
	})
	ip.SetTransportProtocolHandler(tcp.ProtocolNumber, forward.HandlePacket)
	result := &packetStack{link: link, ip: ip}
	result.loops.Go(func() {
		defer cancel()
		p := make([]byte, 65539)
		for ctx.Err() == nil {
			n, err := device.Read(p)
			if err != nil {
				return
			}
			if n > 0 && p[0]>>4 == 4 {
				input := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p[:n])})
				link.InjectInbound(ipv4.ProtocolNumber, input)
				input.DecRef()
			}
		}
	})
	result.loops.Go(func() {
		defer cancel()
		for {
			packet := link.ReadContext(ctx)
			if packet == nil {
				return
			}
			data := packet.ToBuffer()
			_, err := device.Write(data.Flatten())
			data.Release()
			packet.DecRef()
			if err != nil {
				return
			}
		}
	})
	return result, nil
}

func (s *packetStack) Close() {
	s.loops.Wait()
	s.ip.Close()
	s.link.Close()
}
