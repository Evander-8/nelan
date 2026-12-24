package tun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common/metadata"
)

func TestCheckRoutes(t *testing.T) {
	tests := []struct {
		name    string
		routes  []netip.Prefix
		wantErr bool
	}{
		{name: "empty", routes: nil, wantErr: true},
		{
			name:    "ipv4",
			routes:  []netip.Prefix{netip.MustParsePrefix("10.1.2.0/24"), netip.MustParsePrefix("172.16.0.0/12")},
			wantErr: false,
		},
		{
			name:    "ipv6",
			routes:  []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")},
			wantErr: true,
		},
		{
			name:    "overlaps reserved subnet",
			routes:  []netip.Prefix{netip.MustParsePrefix("198.18.0.0/24")},
			wantErr: true,
		},
		{
			name:    "contained in reserved subnet",
			routes:  []netip.Prefix{netip.MustParsePrefix("198.18.0.2/32")},
			wantErr: true,
		},
		{
			name:    "default route",
			routes:  []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkRoutes(tt.routes)
			if tt.wantErr && err == nil {
				t.Fatal("expected error")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestStartRejectsNilDial(t *testing.T) {
	_, err := Start(context.Background(), []netip.Prefix{netip.MustParsePrefix("10.1.2.0/24")}, nil)
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestWrapCreateErrorTranslatesPermissionErrors(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{name: "os.ErrPermission", err: os.ErrPermission},
		{name: "EACCES", err: syscall.EACCES},
		{name: "EPERM", err: syscall.EPERM},
	}
	if runtime.GOOS == "windows" {
		cases = append(cases, struct {
			name string
			err  error
		}{name: "Win32 ERROR_ACCESS_DENIED", err: syscall.Errno(5)})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wrapped := wrapCreateError("nelan0", tc.err)
			if !errors.Is(wrapped, ErrPermission) {
				t.Fatalf("wrapCreateError(%v) = %v, want errors.Is(_, ErrPermission)", tc.err, wrapped)
			}
			if !strings.Contains(wrapped.Error(), "管理员权限") {
				t.Fatalf("expected Chinese admin guidance in %q", wrapped.Error())
			}
		})
	}

	other := errors.New("adapter busy")
	wrapped := wrapCreateError("nelan0", other)
	if errors.Is(wrapped, ErrPermission) {
		t.Fatalf("unexpected ErrPermission for %v", wrapped)
	}
	if !errors.Is(wrapped, other) || !strings.Contains(wrapped.Error(), "tun: create interface nelan0") {
		t.Fatalf("unexpected non-permission error: %v", wrapped)
	}
}

func TestWrapCreateErrorTranslatesAddressConflict(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{name: "os.ErrExist", err: os.ErrExist},
		{name: "EEXIST", err: syscall.EEXIST},
	}
	if runtime.GOOS == "windows" {
		cases = append(cases,
			struct {
				name string
				err  error
			}{name: "Win32 ERROR_OBJECT_ALREADY_EXISTS", err: syscall.Errno(5010)},
			struct {
				name string
				err  error
			}{name: "Win32 ERROR_ALREADY_EXISTS", err: syscall.Errno(183)},
		)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wrapped := wrapCreateError("nelan0", tc.err)
			if errors.Is(wrapped, ErrPermission) {
				t.Fatalf("unexpected ErrPermission for %v", wrapped)
			}
			if !errors.Is(wrapped, tc.err) {
				t.Fatalf("expected wrapped error to preserve %v", tc.err)
			}
			if !strings.Contains(wrapped.Error(), "198.18.0.1/30") || !strings.Contains(wrapped.Error(), "已被占用") {
				t.Fatalf("expected Chinese conflict guidance in %q", wrapped.Error())
			}
		})
	}
}

// echoPipe returns a conn that echoes everything written to it.
func echoPipe(t *testing.T) net.Conn {
	t.Helper()
	a, b := net.Pipe()
	go func() {
		for {
			buf := make([]byte, 64)
			n, err := b.Read(buf)
			if err != nil {
				return
			}
			if _, err := b.Write(buf[:n]); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { a.Close(); b.Close() })
	return a
}

func metadataFor(addr netip.Addr, port uint16) metadata.Metadata {
	return metadata.Metadata{Destination: metadata.SocksaddrFromNetIP(netip.AddrPortFrom(addr, port))}
}

func TestConnHandlerDialsDestination(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var dialed []string
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, network+" "+address)
		mu.Unlock()
		return echoPipe(t), nil
	}
	h := &connHandler{
		routes:          []netip.Prefix{netip.MustParsePrefix("10.1.2.0/24")},
		interfacePrefix: interfacePrefix,
		dial:            dial,
	}

	client, server := net.Pipe()
	defer client.Close()

	errc := make(chan error, 1)
	go func() {
		errc <- h.NewConnection(ctx, client, metadataFor(netip.MustParseAddr("10.1.2.3"), 443))
	}()

	if _, err := server.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	server.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := server.Read(buf)
	if err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("echo failed: %q %v", buf[:n], err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(dialed) != 1 || dialed[0] != "tcp 10.1.2.3:443" {
		t.Fatalf("dialed %v", dialed)
	}
}

func TestConnHandlerRejectsOutsideRoute(t *testing.T) {
	dialed := false
	dial := func(context.Context, string, string) (net.Conn, error) {
		dialed = true
		return nil, errors.New("must not dial")
	}
	h := &connHandler{
		routes:          []netip.Prefix{netip.MustParsePrefix("10.1.2.0/24")},
		interfacePrefix: interfacePrefix,
		dial:            dial,
	}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	err := h.NewConnection(context.Background(), client, metadataFor(netip.MustParseAddr("10.9.9.9"), 80))
	if err == nil {
		t.Fatal("expected error")
	}
	if dialed {
		t.Fatal("dial called for a destination outside the routes")
	}
}

func TestConnHandlerRejectsInterfaceAddress(t *testing.T) {
	dialed := false
	dial := func(context.Context, string, string) (net.Conn, error) {
		dialed = true
		return nil, errors.New("must not dial")
	}
	h := &connHandler{
		routes:          []netip.Prefix{netip.MustParsePrefix("198.18.0.0/24")},
		interfacePrefix: interfacePrefix,
		dial:            dial,
	}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	// The route covers the tun subnet, but the interface's own address must
	// never be dialed.
	err := h.NewConnection(context.Background(), client, metadataFor(netip.MustParseAddr("198.18.0.2"), 53))
	if err == nil {
		t.Fatal("expected error")
	}
	if dialed {
		t.Fatal("dial called for the interface address")
	}
}

func TestConnHandlerCancelClosesConnection(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	dial := func(context.Context, string, string) (net.Conn, error) {
		return echoPipe(t), nil
	}
	h := &connHandler{
		routes:          []netip.Prefix{netip.MustParsePrefix("10.1.2.0/24")},
		interfacePrefix: interfacePrefix,
		dial:            dial,
	}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	errc := make(chan error, 1)
	go func() {
		errc <- h.NewConnection(ctx, client, metadataFor(netip.MustParseAddr("10.1.2.3"), 443))
	}()
	cancel()
	select {
	case err := <-errc:
		if err != nil {
			t.Fatalf("NewConnection: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("NewConnection did not return after cancel")
	}
}
