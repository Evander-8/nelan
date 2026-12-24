package app_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"nelan/internal/app"
	"nelan/internal/network/routing"
	"nelan/internal/store"
	"nelan/internal/vpn"
)

type rejectingTunnel struct{ gateway }

func (rejectingTunnel) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, routing.ErrUnmatched
}

func TestHTTPMatchedTunnelRejectionNeverFallsBackToDirect(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	ip := netip.MustParseAddr("127.0.0.1")
	ip6 := netip.MustParseAddr("::1")
	svc, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(context.Context, vpn.Settings, func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return rejectingTunnel{gateway{resources: []routing.Resource{
			{AppID: "internal", First: ip, Last: ip, FirstPort: port, LastPort: port, Protocol: "tcp"},
			{AppID: "internal", First: ip6, Last: ip6, FirstPort: port, LastPort: port, Protocol: "tcp"},
		}}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	if err := svc.SaveProfile(store.Profile{ID: "A", Name: "A", Gateway: "vpn.example.org"}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Connect("A", ""); err != nil {
		t.Fatal(err)
	}
	waitForOnline(t, svc)
	for _, host := range []string{"127.0.0.1", "localhost"} {
		address := routing.Target{Host: host, Port: port}
		conn, err := svc.DialHTTPContext(t.Context(), "tcp", address.Address())
		if conn != nil {
			conn.Close()
		}
		if !errors.Is(err, routing.ErrUnmatched) {
			t.Errorf("%s: expected the tunnel rejection, got %v", host, err)
		}
	}
}

func TestHTTPDirectFallbackDoesNotBypassDisabledRoutes(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	address := netip.MustParseAddr("127.0.0.1")
	resource := routing.Resource{AppID: "only", First: address, Last: address, FirstPort: uint16(port), LastPort: uint16(port), Protocol: "tcp"}
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(context.Context, vpn.Settings, func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return gateway{label: "A", resources: []routing.Resource{resource}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := service.DialHTTPContext(ctx, "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if err := service.SaveProfile(store.Profile{ID: "A", Name: "A", Gateway: "vpn.example.org"}); err != nil {
		t.Fatal(err)
	}
	if err := service.Connect("A", ""); err != nil {
		t.Fatal(err)
	}
	for service.State().Profiles[0].Status != app.Online {
		select {
		case <-service.Changes():
		case <-ctx.Done():
			t.Fatal("未登录到模拟网关")
		}
	}
	if err := service.SetEnabled("A", "only", false); err != nil {
		t.Fatal(err)
	}
	if conn, err := service.DialHTTPContext(ctx, "tcp", listener.Addr().String()); !errors.Is(err, routing.ErrDisabled) {
		if conn != nil {
			conn.Close()
		}
		t.Fatalf("停用的应用走了直连：%v", err)
	}
}
