// Package network holds nelan's local entry points. The first is a loopback
// SOCKS5 server that speaks TCP CONNECT with no authentication, per RFC 1928.
package network

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const DefaultSOCKSAddress = "127.0.0.1:1080"

// Dial opens the target connection. Every outbound connection goes through
// it, never through the listener package's own net.Dial.
type Dial func(ctx context.Context, network, address string) (net.Conn, error)

// SOCKS is a running loopback SOCKS5 listener.
type SOCKS struct {
	ln   net.Listener
	dial Dial
	// ctx is cancelled by Close, so an in-flight dial dies with the server.
	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
}

const (
	verSOCKS5  = 0x05
	authNone   = 0x00
	cmdConnect = 0x01

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repSucceeded        = 0x00
	repGeneralFailure   = 0x01
	repNetUnreachable   = 0x03
	repHostUnreachable  = 0x04
	repConnRefused      = 0x05
	repCmdNotSupported  = 0x07
	repAtypNotSupported = 0x08
	repNoAcceptable     = 0xFF
	repDrop             = 0xFE
)

// handshakeTimeout bounds greeting and request parsing. A client that stalls
// here is dropped instead of holding a goroutine and a slot forever.
var handshakeTimeout = 10 * time.Second

// ListenSOCKS binds a loopback SOCKS5 server. The address must be a loopback
// IP or "localhost"; anything else is refused before binding. dial receives
// the target as the client sent it: domains stay domains, IPs stay IPs.
func ListenSOCKS(address string, dial Dial) (*SOCKS, error) {
	if host, port, err := net.SplitHostPort(address); err == nil && strings.EqualFold(host, "localhost") {
		address = net.JoinHostPort("127.0.0.1", port)
	}
	if dial == nil {
		return nil, errors.New("SOCKS dialer is required")
	}
	if err := checkLoopback(address); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &SOCKS{ln: ln, dial: dial, ctx: ctx, cancel: cancel, conns: map[net.Conn]struct{}{}}
	go s.acceptLoop()
	return s, nil
}

// Addr reports the bound loopback address, including the port when the
// caller asked for 0.
func (s *SOCKS) Addr() net.Addr { return s.ln.Addr() }

// Close stops accepting and drops every live connection. Safe to call twice.
func (s *SOCKS) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	live := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		live = append(live, c)
	}
	s.conns = make(map[net.Conn]struct{})
	s.mu.Unlock()

	s.cancel()
	err := s.ln.Close()
	for _, c := range live {
		c.Close()
	}
	return err
}

func checkLoopback(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", address, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("SOCKS listener must bind a loopback address, got %q", host)
	}
	return nil
}

func (s *SOCKS) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		if !s.track(conn) {
			conn.Close()
			continue
		}
		go s.handle(conn)
	}
}

func (s *SOCKS) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *SOCKS) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *SOCKS) handle(client net.Conn) {
	defer func() {
		client.Close()
		s.untrack(client)
	}()

	if err := client.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return
	}
	target, rep := s.handshake(client)
	if rep != repSucceeded {
		if rep == repNoAcceptable {
			_, _ = client.Write([]byte{verSOCKS5, rep})
		} else if rep != repDrop {
			writeReply(client, rep, nil)
		}
		if rep != repDrop {
			if wc, ok := client.(writeCloser); ok {
				_ = wc.CloseWrite()
			}
			_ = client.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			var drain [64]byte
			_, _ = client.Read(drain[:])
		}
		return
	}
	if err := client.SetDeadline(time.Time{}); err != nil {
		target.Close()
		return
	}
	defer target.Close()
	if !s.track(target) {
		return
	}
	defer s.untrack(target)
	writeReply(client, repSucceeded, target.LocalAddr())
	Relay(client, target)
}

// handshake runs greeting, method selection and the CONNECT request, then
// dials the target. It returns the dialed connection and rep 0 on success,
// or the failure code to answer with.
func (s *SOCKS) handshake(client net.Conn) (net.Conn, byte) {
	var head [2]byte
	if _, err := io.ReadFull(client, head[:]); err != nil {
		return nil, repGeneralFailure
	}
	if head[0] != verSOCKS5 {
		return nil, repDrop
	}
	var methodsBuf [255]byte
	methods := methodsBuf[:head[1]]
	if _, err := io.ReadFull(client, methods); err != nil {
		return nil, repGeneralFailure
	}
	if !slices.Contains(methods, authNone) {
		return nil, repNoAcceptable
	}
	if _, err := client.Write([]byte{verSOCKS5, authNone}); err != nil {
		return nil, repGeneralFailure
	}

	var req [4]byte
	if _, err := io.ReadFull(client, req[:]); err != nil {
		return nil, repGeneralFailure
	}
	if req[0] != verSOCKS5 || req[1] != cmdConnect || req[2] != 0x00 {
		return nil, repCmdNotSupported
	}
	host, rep := readTarget(client, req[3])
	if rep != repSucceeded {
		return nil, rep
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(client, portBytes[:]); err != nil {
		return nil, repGeneralFailure
	}

	ctx, cancel := context.WithTimeout(s.ctx, handshakeTimeout)
	defer cancel()
	target, err := s.dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portBytes[:])))))
	if err != nil {
		return nil, replyCode(err)
	}
	return target, repSucceeded
}

// readTarget consumes one ATYP address block and returns the target exactly
// as the client sent it, so domains reach dial undistorted.
func readTarget(r io.Reader, atyp byte) (string, byte) {
	switch atyp {
	case atypIPv4:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", repGeneralFailure
		}
		return net.IP(b[:]).String(), repSucceeded
	case atypDomain:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return "", repGeneralFailure
		}
		var nameBuf [255]byte
		name := nameBuf[:n[0]]
		if _, err := io.ReadFull(r, name); err != nil {
			return "", repGeneralFailure
		}
		return string(name), repSucceeded
	case atypIPv6:
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", repGeneralFailure
		}
		return net.IP(b[:]).String(), repSucceeded
	default:
		return "", repAtypNotSupported
	}
}

// replyCode maps a dial failure onto the standard SOCKS reply. Anything
// unmapped is a general failure; the caller keeps the detail in its own logs.
func replyCode(err error) byte {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return repHostUnreachable
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return repConnRefused
	case errors.Is(err, syscall.ENETUNREACH):
		return repNetUnreachable
	case errors.Is(err, syscall.EHOSTUNREACH):
		return repHostUnreachable
	default:
		if rep, ok := platformReplyCode(err); ok {
			return rep
		}
		return repGeneralFailure
	}
}

// writeReply answers the request. On failure the bound address is the
// standard zero IPv4 endpoint. On success it carries the dialed connection's
// local address when that is encodable.
func writeReply(w io.Writer, rep byte, bind net.Addr) {
	var atyp byte = atypIPv4
	var buf [22]byte
	addrLen := 4
	port := 0
	if rep == repSucceeded {
		if tcp, ok := bind.(*net.TCPAddr); ok && tcp.IP != nil {
			port = tcp.Port
			if v4 := tcp.IP.To4(); v4 != nil {
				copy(buf[4:8], v4)
			} else if len(tcp.IP) == net.IPv6len {
				atyp, addrLen = byte(atypIPv6), net.IPv6len
				copy(buf[4:20], tcp.IP.To16())
			}
		}
	}
	buf[0], buf[1], buf[2], buf[3] = verSOCKS5, rep, 0x00, atyp
	buf[4+addrLen] = byte(port >> 8)
	buf[4+addrLen+1] = byte(port)
	_, _ = w.Write(buf[:4+addrLen+2])
}

// relay copies both directions until each side finishes, propagating
// half-closes so a target that only closes its write side still lets the
// client drain the response.
// Relay copies in both directions and propagates half-closes.
func Relay(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); copyHalf(b, a) }()
	go func() { defer wg.Done(); copyHalf(a, b) }()
	wg.Wait()
}

var relayBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 32*1024)
		return &buf
	},
}

type writeCloser interface{ CloseWrite() error }

func copyHalf(dst, src net.Conn) {
	bufp := relayBufPool.Get().(*[]byte)
	_, err := io.CopyBuffer(dst, src, *bufp)
	relayBufPool.Put(bufp)
	if err != nil {
		_ = dst.Close()
		_ = src.Close()
		return
	}
	if wc, ok := dst.(writeCloser); ok {
		_ = wc.CloseWrite()
	} else {
		_ = dst.Close()
	}
}
