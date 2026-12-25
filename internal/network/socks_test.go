package network

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var noopDial = func(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("dial must not be used")
}

// startTarget runs a TCP service on loopback and hands each accepted
// connection to handle.
func startTarget(t *testing.T, handle func(net.Conn)) net.Addr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handle(c)
		}
	}()
	return ln.Addr()
}

// dialToTarget routes whatever the client asked for to a real local service.
func dialToTarget(target net.Addr) Dial {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", target.String())
	}
}

func newClient(t *testing.T, addr net.Addr) *net.TCPConn {
	t.Helper()
	c, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c.(*net.TCPConn)
}

func greetNoAuth(t *testing.T, c net.Conn) {
	t.Helper()
	if _, err := c.Write([]byte{verSOCKS5, 1, authNone}); err != nil {
		t.Fatal(err)
	}
	var choice [2]byte
	if _, err := io.ReadFull(c, choice[:]); err != nil {
		t.Fatalf("reading greeting reply: %v", err)
	}
	if choice[0] != verSOCKS5 || choice[1] != authNone {
		t.Fatalf("greeting reply %v, want SOCKS5 with no auth", choice)
	}
}

func request(t *testing.T, c net.Conn, cmd, atyp byte, addrBlock []byte, port int) {
	t.Helper()
	req := []byte{verSOCKS5, cmd, 0x00, atyp}
	req = append(req, addrBlock...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
}

// readReply consumes a full reply and returns the response code.
func readReply(t *testing.T, c net.Conn) byte {
	t.Helper()
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		t.Fatalf("reading reply: %v", err)
	}
	var tail []byte
	switch head[3] {
	case atypIPv4:
		tail = make([]byte, 6)
	case atypIPv6:
		tail = make([]byte, 18)
	case atypDomain:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			t.Fatalf("reading bind length: %v", err)
		}
		tail = make([]byte, int(l[0])+2)
	default:
		t.Fatalf("unexpected bind address type %#x in reply", head[3])
	}
	if _, err := io.ReadFull(c, tail); err != nil {
		t.Fatalf("reading bind address: %v", err)
	}
	return head[1]
}

func domainBlock(name string) []byte {
	return append([]byte{byte(len(name))}, name...)
}

func targetPort(t *testing.T, addr net.Addr) int {
	t.Helper()
	tcp, ok := addr.(*net.TCPAddr)
	if !ok {
		t.Fatalf("target address %v is not TCP", addr)
	}
	return tcp.Port
}

// A domain request reaches dial with the domain intact and data flows both
// ways.
func TestConnectKeepsDomain(t *testing.T) {
	target := startTarget(t, func(c net.Conn) {
		buf := make([]byte, 512)
		if n, err := c.Read(buf); err == nil && n > 0 {
			c.Write(buf[:n])
		}
		c.Close()
	})

	var mu sync.Mutex
	var gotHost, gotPort string
	s, err := ListenSOCKS("127.0.0.1:0", func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, _ := net.SplitHostPort(address)
		mu.Lock()
		gotHost, gotPort = host, port
		mu.Unlock()
		return dialToTarget(target)(ctx, host, port)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	c := newClient(t, s.Addr())
	greetNoAuth(t, c)
	request(t, c, cmdConnect, atypDomain, domainBlock("target.local"), targetPort(t, target))
	if rep := readReply(t, c); rep != repSucceeded {
		t.Fatalf("reply code %#x, want success", rep)
	}
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Errorf("echoed %q, want %q", buf, "ping")
	}

	mu.Lock()
	defer mu.Unlock()
	if gotHost != "target.local" || gotPort != strconv.Itoa(targetPort(t, target)) {
		t.Errorf("dial received %q:%q, want the domain and its port intact", gotHost, gotPort)
	}
}

// IPv4 and IPv6 literal requests are accepted and passed to dial as IPs.
func TestConnectIPLiteral(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target string
		atyp   byte
		addr   []byte
		want   string
	}{
		{"ipv4", "127.0.0.1:0", atypIPv4, net.ParseIP("127.0.0.1").To4(), "127.0.0.1"},
		{"ipv6", "[::1]:0", atypIPv6, net.ParseIP("::1").To16(), "::1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var target net.Addr
			if strings.HasPrefix(tc.target, "[") {
				ln, err := net.Listen("tcp", tc.target)
				if err != nil {
					t.Skipf("no IPv6 loopback here: %v", err)
				}
				t.Cleanup(func() { ln.Close() })
				go func() {
					for {
						c, err := ln.Accept()
						if err != nil {
							return
						}
						go func(c net.Conn) {
							buf := make([]byte, 512)
							if n, err := c.Read(buf); err == nil && n > 0 {
								c.Write(buf[:n])
							}
							c.Close()
						}(c)
					}
				}()
				target = ln.Addr()
			} else {
				target = startTarget(t, func(c net.Conn) {
					buf := make([]byte, 512)
					if n, err := c.Read(buf); err == nil && n > 0 {
						c.Write(buf[:n])
					}
					c.Close()
				})
			}

			var gotHost string
			s, err := ListenSOCKS("127.0.0.1:0", func(ctx context.Context, network, address string) (net.Conn, error) {
				host, port, _ := net.SplitHostPort(address)
				gotHost = host
				return dialToTarget(target)(ctx, host, port)
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })

			c := newClient(t, s.Addr())
			greetNoAuth(t, c)
			request(t, c, cmdConnect, tc.atyp, tc.addr, targetPort(t, target))
			if rep := readReply(t, c); rep != repSucceeded {
				t.Fatalf("reply code %#x, want success", rep)
			}
			if _, err := c.Write([]byte("hi")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 2)
			if _, err := io.ReadFull(c, buf); err != nil {
				t.Fatal(err)
			}
			if string(buf) != "hi" {
				t.Errorf("echoed %q, want %q", buf, "hi")
			}
			if gotHost != tc.want {
				t.Errorf("dial received host %q, want %q", gotHost, tc.want)
			}
		})
	}
}

// A greeting offering only unacceptable methods gets 0xFF, not a silent drop.
func TestGreetingNoAcceptableMethod(t *testing.T) {
	s, err := ListenSOCKS("127.0.0.1:0", noopDial)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	c := newClient(t, s.Addr())
	if _, err := c.Write([]byte{verSOCKS5, 2, 0x01, 0x02}); err != nil {
		t.Fatal(err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil {
		t.Fatal(err)
	}
	if reply[0] != verSOCKS5 || reply[1] != repNoAcceptable {
		t.Errorf("greeting reply %v, want SOCKS5 / 0xFF", reply)
	}
}

// A non-SOCKS5 version gets the connection closed without a reply.
func TestGreetingWrongVersion(t *testing.T) {
	s, err := ListenSOCKS("127.0.0.1:0", noopDial)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	c := newClient(t, s.Addr())
	if _, err := c.Write([]byte{0x04, 1, authNone}); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Errorf("read after wrong version: %d bytes, %v", n, err)
	}
}

// Only TCP CONNECT is served; other commands get 0x07.
func TestUnsupportedCommand(t *testing.T) {
	s, err := ListenSOCKS("127.0.0.1:0", noopDial)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	c := newClient(t, s.Addr())
	greetNoAuth(t, c)
	request(t, c, 0x02, atypIPv4, net.ParseIP("127.0.0.1").To4(), 80)
	if rep := readReply(t, c); rep != repCmdNotSupported {
		t.Errorf("reply code %#x, want 0x07 command not supported", rep)
	}
}

// An unknown address type gets 0x08.
func TestBadAddressType(t *testing.T) {
	s, err := ListenSOCKS("127.0.0.1:0", noopDial)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	c := newClient(t, s.Addr())
	greetNoAuth(t, c)
	request(t, c, cmdConnect, 0x05, []byte{1, 2, 3, 4}, 80)
	if rep := readReply(t, c); rep != repAtypNotSupported {
		t.Errorf("reply code %#x, want 0x08 address type not supported", rep)
	}
}

// A refused target maps to 0x05, and dial really receives the host and port.
func TestDialRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	ln.Close()

	var gotHost, gotPort string
	s, err := ListenSOCKS("127.0.0.1:0", func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, _ := net.SplitHostPort(address)
		gotHost, gotPort = host, port
		return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	c := newClient(t, s.Addr())
	greetNoAuth(t, c)
	request(t, c, cmdConnect, atypIPv4, net.ParseIP("127.0.0.1").To4(), portOf(t, dead))
	if rep := readReply(t, c); rep != repConnRefused {
		t.Errorf("reply code %#x, want 0x05 connection refused", rep)
	}
	if gotHost != "127.0.0.1" || gotPort != strconv.Itoa(portOf(t, dead)) {
		t.Errorf("dial received %q:%q", gotHost, gotPort)
	}
}

// A stalled client is dropped once the handshake budget runs out.
func TestHandshakeTimeout(t *testing.T) {
	old := handshakeTimeout
	handshakeTimeout = 100 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = old })

	s, err := ListenSOCKS("127.0.0.1:0", noopDial)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	c := newClient(t, s.Addr())
	// Announce one method byte, then never send it.
	if _, err := c.Write([]byte{verSOCKS5, 1}); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Error("stalled handshake was not dropped")
	}
}

// A client half-close reaches the target, and the target's closing write
// reaches the client.
func TestHalfClose(t *testing.T) {
	target := startTarget(t, func(c net.Conn) {
		data, _ := io.ReadAll(c) // completes when the client half-closes
		c.Write(append([]byte("done:"), data...))
		c.Close()
	})

	s, err := ListenSOCKS("127.0.0.1:0", dialToTarget(target))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	c := newClient(t, s.Addr())
	greetNoAuth(t, c)
	request(t, c, cmdConnect, atypDomain, domainBlock("target.local"), targetPort(t, target))
	if rep := readReply(t, c); rep != repSucceeded {
		t.Fatalf("reply code %#x, want success", rep)
	}
	if _, err := c.Write([]byte("req")); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(c) // ends when the target closes
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "done:req" {
		t.Errorf("got %q, want %q", got, "done:req")
	}
}

// Close drops connections still in flight, and is safe to call twice.
func TestCloseDropsLiveConnections(t *testing.T) {
	target := startTarget(t, func(c net.Conn) {
		io.Copy(io.Discard, c) // holds the connection open
		c.Close()
	})

	s, err := ListenSOCKS("127.0.0.1:0", dialToTarget(target))
	if err != nil {
		t.Fatal(err)
	}

	if tcpAddr, ok := s.Addr().(*net.TCPAddr); !ok || !tcpAddr.IP.IsLoopback() {
		t.Errorf("Addr() = %v, want a loopback TCP address", s.Addr())
	}

	c := newClient(t, s.Addr())
	greetNoAuth(t, c)
	request(t, c, cmdConnect, atypDomain, domainBlock("target.local"), targetPort(t, target))
	if rep := readReply(t, c); rep != repSucceeded {
		t.Fatalf("reply code %#x, want success", rep)
	}

	if err := s.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Error("live connection survived Close")
	}
}

// Listen refuses anything that is not loopback, before binding.
func TestListenRejectsNonLoopback(t *testing.T) {
	for _, address := range []string{
		"",
		"1080",
		"0.0.0.0:0",
		"192.168.1.5:1080",
		"example.invalid:0",
	} {
		if s, err := ListenSOCKS(address, noopDial); err == nil {
			s.Close()
			t.Errorf("ListenSOCKS(%q) succeeded, want rejection", address)
		}
	}
	if err := checkLoopback("127.0.0.2:0"); err != nil {
		t.Errorf("checkLoopback(127.0.0.2:0): %v", err)
	}
	addrs := []string{"localhost:0", "[::1]:0"}
	if runtime.GOOS != "darwin" {
		addrs = append(addrs, "127.0.0.2:0")
	}
	for _, address := range addrs {
		s, err := ListenSOCKS(address, noopDial)
		if err != nil {
			t.Errorf("ListenSOCKS(%q): %v", address, err)
			continue
		}
		t.Cleanup(func() { s.Close() })
		tcpAddr, ok := s.Addr().(*net.TCPAddr)
		if !ok || !tcpAddr.IP.IsLoopback() {
			t.Errorf("Addr() for %q = %v, want loopback", address, s.Addr())
		}
	}
}

func portOf(t *testing.T, addr string) int {
	t.Helper()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestListenSOCKSAcceptsMixedCaseLocalhost(t *testing.T) {
	s, err := ListenSOCKS("LOCALHOST:0", noopDial)
	if err != nil {
		t.Fatalf("ListenSOCKS(LOCALHOST:0) failed: %v", err)
	}
	defer s.Close()
	host, _, err := net.SplitHostPort(s.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", s.Addr().String(), err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		t.Fatalf("expected loopback bind address, got %q", host)
	}
}
