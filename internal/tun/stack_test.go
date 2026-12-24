package tun

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/gvisor/pkg/buffer"
	"github.com/metacubex/gvisor/pkg/tcpip"
	"github.com/metacubex/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/metacubex/gvisor/pkg/tcpip/header"
	"github.com/metacubex/gvisor/pkg/tcpip/link/channel"
	"github.com/metacubex/gvisor/pkg/tcpip/network/ipv4"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	"github.com/metacubex/gvisor/pkg/tcpip/transport/tcp"
	singtun "github.com/mythologyli/sing-tun"
)

type callbackDevice struct{ singtun.Tun }

func (callbackDevice) ReadPacket() ([]byte, func(), error) {
	return nil, nil, io.ErrClosedPipe
}

func (callbackDevice) ReadFunc(copyPacket func([]byte)) error {
	data := []byte("packet")
	copyPacket(data)
	clear(data) // the driver owns the buffer once the callback returns
	return nil
}

func TestPacketDeviceCopiesInsideReadCallback(t *testing.T) {
	var buf [32]byte
	n, err := (packetDevice{Tun: callbackDevice{}}).Read(buf[:])
	if err != nil || string(buf[:n]) != "packet" {
		t.Fatalf("packet was not copied within the protected read: %q, %v", buf[:n], err)
	}
}

func TestTunnelSignalsDeviceFailure(t *testing.T) {
	device, kernel := net.Pipe()
	defer kernel.Close()
	tunnel, err := newTunnel(t.Context(), device, "test", interfacePrefix, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	_ = kernel.Close()
	select {
	case <-tunnel.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("device failure did not stop the tunnel")
	}
}

func pipePackets(ctx context.Context, source *channel.Endpoint, target io.Writer) {
	for {
		packet := source.ReadContext(ctx)
		if packet == nil {
			return
		}
		data := packet.ToBuffer()
		_, err := target.Write(data.Flatten())
		data.Release()
		packet.DecRef()
		if err != nil {
			return
		}
	}
}

func TestGVisorIPv4TCPForwarding(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	target := netip.MustParseAddr("192.0.2.3")
	source := tcpip.AddrFrom4([4]byte{198, 18, 0, 1})
	device, kernel := net.Pipe()
	defer kernel.Close()
	clientLink := channel.New(64, mtu, "")
	defer clientLink.Close()
	client := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	defer client.Close()
	if err := client.CreateNIC(1, clientLink); err != nil {
		t.Fatal(err)
	}
	client.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	if err := client.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: source.WithPrefix()}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	requests := make(chan string, 1)
	tunnel, err := newTunnel(ctx, device, "test", interfacePrefix, []netip.Prefix{netip.PrefixFrom(target, 32)}, func(_ context.Context, _, address string) (net.Conn, error) {
		requests <- address
		return echoPipe(t), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	go pipePackets(ctx, clientLink, kernel)
	go func() {
		data := make([]byte, 65535)
		for {
			n, err := kernel.Read(data)
			if err != nil {
				return
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data[:n])})
			clientLink.InjectInbound(ipv4.ProtocolNumber, pkt)
			pkt.DecRef()
		}
	}()
	conn, err := gonet.DialContextTCP(ctx, client, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(target.As4()), Port: 443}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := io.WriteString(conn, "tunnel"); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 6)
	if _, err := io.ReadFull(conn, payload); err != nil || string(payload) != "tunnel" {
		t.Fatalf("payload %q, error %v", payload, err)
	}
	if address := <-requests; address != "192.0.2.3:443" {
		t.Fatalf("dialed %q", address)
	}
}
