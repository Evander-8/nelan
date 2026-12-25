package app_test

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"nelan/internal/app"
	"nelan/internal/network/routing"
	"nelan/internal/store"
	"nelan/internal/vpn"
)

func TestNetworkDomainSwitch(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	svc, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(context.Context, vpn.Settings, func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return gateway{label: "T", resources: []routing.Resource{{AppID: "a", Domain: "app.test", FirstPort: 443, LastPort: 443, Protocol: "tcp"}}}, nil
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
	set := func(d app.NetworkDomain) {
		t.Helper()
		if err := svc.SetNetworkDomain(d); err != nil {
			t.Fatal(err)
		}
	}
	directAddr := listener.Addr().String()
	const tunnelAddr = "app.test:443"
	direct, err := svc.DialHTTPContext(t.Context(), "tcp", directAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	peer, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	tunnel, err := svc.DialSOCKSContext(t.Context(), "tcp", tunnelAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	before := svc.TestRoute(directAddr)
	set(app.DomainTunnel)
	if svc.RouteTestCurrent(before) || svc.TestRoute(directAddr).Verdict != app.RouteDomainBlocked {
		t.Fatal("stale direct verdict")
	}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("direct connection not closed: %v", err)
	}
	if _, err := svc.DialHTTPContext(t.Context(), "tcp", directAddr); !errors.Is(err, app.ErrDomainBlocked) {
		t.Fatalf("direct: %v", err)
	}
	tunnel.SetDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(tunnel, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	set(app.DomainLocal)
	if _, err := tunnel.Write([]byte("blocked")); err == nil {
		t.Fatal("tunnel still open")
	}
	if svc.TestRoute(tunnelAddr).Verdict != app.RouteDomainBlocked {
		t.Fatal("stale tunnel verdict")
	}
	for _, dial := range []func(context.Context, string, string) (net.Conn, error){svc.DialHTTPContext, svc.DialSOCKSContext, svc.DialTUNContext} {
		if _, err := dial(t.Context(), "tcp", tunnelAddr); !errors.Is(err, app.ErrDomainBlocked) {
			t.Fatalf("tunnel: %v", err)
		}
	}
	local, err := svc.DialHTTPContext(t.Context(), "tcp", directAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	if svc.SetNetworkDomain(99) == nil || svc.NetworkDomain() != app.DomainLocal {
		t.Fatal("invalid domain changed policy")
	}
	set(app.DomainSplit)
	if svc.TestRoute(tunnelAddr).Verdict != app.RouteMatched {
		t.Fatal("route not restored")
	}
}
