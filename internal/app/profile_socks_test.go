package app_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"nelan/internal/app"
	"nelan/internal/network/routing"
	"nelan/internal/store"
	"nelan/internal/vpn"
)

func TestResolveProfileSOCKSPorts(t *testing.T) {
	profiles := []store.Profile{
		{ID: "a", Name: "A", SOCKSEnabled: true},
		{ID: "b", Name: "B"},
		{ID: "c", Name: "C", SOCKSEnabled: true, SOCKSPort: 5000},
		{ID: "d", Name: "D", SOCKSEnabled: true},
	}
	got := app.ResolveProfileSOCKSPorts(profiles, 1080)
	want := []struct {
		id   string
		port int
		auto bool
		on   bool
	}{
		{"a", 1081, true, true},
		{"b", 1082, true, false},
		{"c", 5000, false, true},
		{"d", 1084, true, true},
	}
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d", len(got), len(want))
	}
	for i, w := range want {
		if got[i].ProfileID != w.id || got[i].Port != w.port || got[i].Auto != w.auto || got[i].Enabled != w.on {
			t.Fatalf("entry %d = %+v, want %+v", i, got[i], w)
		}
	}

	// The unified port is always reserved; autos advance past it.
	withUnified := app.ResolveProfileSOCKSPorts(profiles, 1081)
	if withUnified[0].Port != 1082 || withUnified[1].Port != 1083 || withUnified[2].Port != 5000 || withUnified[3].Port != 1084 {
		t.Fatalf("unexpected ports with unified=1081: %+v", withUnified)
	}

	// A stored port on a disabled profile still counts as assigned.
	disabledStored := app.ResolveProfileSOCKSPorts([]store.Profile{
		{ID: "a", SOCKSEnabled: true},
		{ID: "b", SOCKSEnabled: false, SOCKSPort: 1081},
	}, 1080)
	if disabledStored[0].Port != 1082 || disabledStored[1].Port != 1081 {
		t.Fatalf("stored disabled port should be reserved: %+v", disabledStored)
	}
	if got := app.SuggestProfileSOCKSPort(profiles, 1081); got != 1085 {
		t.Fatalf("SuggestProfileSOCKSPort = %d, want 1085", got)
	}
}

func TestProfileSOCKSValidation(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	base := store.Profile{Name: "A", Gateway: "vpn.example.org"}
	p1 := base
	p1.ID = "a"
	p1.SOCKSEnabled = true
	p1.SOCKSPort = 1080
	if err := service.SaveProfile(p1); err == nil {
		t.Fatal("expected error when dedicated port equals unified port")
	}
	p1.SOCKSPort = 70000
	if err := service.SaveProfile(p1); err == nil {
		t.Fatal("expected error for out-of-range dedicated port")
	}
	p1.SOCKSPort = 2000
	if err := service.SaveProfile(p1); err != nil {
		t.Fatal(err)
	}

	p2 := base
	p2.ID = "b"
	p2.Name = "B"
	p2.SOCKSEnabled = true
	p2.SOCKSPort = 2000
	if err := service.SaveProfile(p2); err == nil {
		t.Fatal("expected duplicate manual port to be rejected")
	}
	p2.SOCKSEnabled = false
	if err := service.SaveProfile(p2); err == nil {
		t.Fatal("expected duplicate assigned port to be rejected even while disabled")
	}
	// Zero means auto-assign at save time: profile index 1 receives 1082.
	p2.SOCKSPort = 0
	if err := service.SaveProfile(p2); err != nil {
		t.Fatal(err)
	}
	stored := service.State().Profiles
	if len(stored) != 2 || stored[0].SOCKSPort != 2000 || stored[1].SOCKSPort != 1082 {
		t.Fatalf("expected auto-assigned port to persist on save: %+v", stored)
	}

	if err := service.UpdateSettings(store.Settings{
		ListenAddress:              "127.0.0.1",
		SOCKSPort:                  2000,
		HealthCheckIntervalSeconds: 60,
	}); err == nil {
		t.Fatal("expected unified port colliding with dedicated manual port to be rejected")
	}
}

func TestProfileSOCKSManagerIsolatesOverlappingResources(t *testing.T) {
	ip := netip.MustParseAddr("10.0.0.5")
	resource := routing.Resource{AppID: "shared", AppName: "共享应用", First: ip, Last: ip, FirstPort: 443, LastPort: 443, Protocol: "tcp"}
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return gateway{label: settings.Username, resources: []routing.Resource{resource}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	globalPort := reserveFreePort(t)
	if err := service.UpdateSettings(store.Settings{
		ListenAddress:              "127.0.0.1",
		SOCKSPort:                  globalPort,
		SOCKSEnabled:               store.BoolPtr(false),
		HealthCheckIntervalSeconds: 60,
	}); err != nil {
		t.Fatal(err)
	}

	portA := reserveFreePort(t)
	portB := reserveFreePort(t)
	for _, profile := range []store.Profile{
		{ID: "a", Name: "A", Username: "A", Gateway: "vpn.example.org", SOCKSEnabled: true, SOCKSPort: portA},
		{ID: "b", Name: "B", Username: "B", Gateway: "vpn.example.org", SOCKSEnabled: true, SOCKSPort: portB},
		{ID: "c", Name: "C", Username: "C", Gateway: "vpn.example.org"},
	} {
		if err := service.SaveProfile(profile); err != nil {
			t.Fatal(err)
		}
	}

	mgr := app.NewSOCKSManager(service)
	defer mgr.Close()
	if err := mgr.Apply(service.Settings()); err != nil {
		t.Fatal(err)
	}
	// The unified listener is disabled, but dedicated profile listeners still run.
	if mgr.Enabled() || mgr.Address() != "" {
		t.Fatalf("unified listener should be disabled, enabled=%t addr=%q", mgr.Enabled(), mgr.Address())
	}
	statuses := mgr.Profiles()
	if len(statuses) != 2 {
		t.Fatalf("profiles status = %+v, want 2 listeners (default-off C excluded)", statuses)
	}
	wantA := "127.0.0.1:" + strconv.Itoa(portA)
	wantB := "127.0.0.1:" + strconv.Itoa(portB)
	if statuses["a"].Address != wantA || statuses["b"].Address != wantB || statuses["a"].Error != "" || statuses["b"].Error != "" {
		t.Fatalf("unexpected profile statuses: %+v", statuses)
	}
	if _, ok := statuses["c"]; ok {
		t.Fatalf("default-off profile C should not have a dedicated listener: %+v", statuses)
	}

	for _, id := range []string{"a", "b"} {
		if err := service.Connect(id, ""); err != nil {
			t.Fatal(err)
		}
	}
	waitForAllProfilesOnline(t, service, 2)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dialProfile := func(port int) (net.Conn, byte) {
		t.Helper()
		dialer, err := proxy.SOCKS5("tcp", "127.0.0.1:"+strconv.Itoa(port), nil, proxy.Direct)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := dialer.(proxy.ContextDialer).DialContext(ctx, "tcp", ip.String()+":443")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		if _, err := io.WriteString(conn, "ping"); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		var got [2]byte
		if _, err := io.ReadFull(conn, got[:1]); err != nil {
			t.Fatal(err)
		}
		return conn, got[0]
	}
	flowA, labelA := dialProfile(portA)
	flowB, labelB := dialProfile(portB)
	if labelA != 'A' || labelB != 'B' {
		t.Fatalf("dedicated ports isolated incorrectly: A=%q B=%q", labelA, labelB)
	}
	var got [1]byte
	if conn, label := dialProfile(portA); conn == nil || label != 'A' {
		t.Fatalf("A port label = %q", label)
	}
	if conn, label := dialProfile(portB); conn == nil || label != 'B' {
		t.Fatalf("B port label = %q", label)
	}

	// Disconnecting B closes its pinned flow and rejects new connections on B's
	// port while A remains usable.
	if err := service.Disconnect("b", false); err != nil {
		t.Fatal(err)
	}
	_ = flowB.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := flowB.Read(got[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("B flow after disconnect: n=%d err=%v, want EOF", got[0], err)
	}
	if conn := tryDialProfile(t, portB, ip.String()+":443"); conn != nil {
		conn.Close()
		t.Fatal("dialing B dedicated port after disconnect should fail")
	}
	flowA2, labelA2 := dialProfile(portA)
	if flowA2 == nil || labelA2 != 'A' {
		t.Fatalf("A flow after B disconnect label=%q", labelA2)
	}

	// Disabling the matched app closes A's pinned flow and rejects further dials.
	if err := service.SetEnabled("a", "shared", false); err != nil {
		t.Fatal(err)
	}
	_ = flowA.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := flowA.Read(got[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("A flow after app disable: n=%d err=%v, want EOF", got[0], err)
	}
	if conn := tryDialProfile(t, portA, ip.String()+":443"); conn != nil {
		conn.Close()
		t.Fatal("dialing A dedicated port with disabled app should fail")
	}
}

func TestProfileSOCKSManagerLifecycle(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	if err := service.UpdateSettings(store.Settings{
		ListenAddress:              "127.0.0.1",
		SOCKSPort:                  reserveFreePort(t),
		SOCKSEnabled:               store.BoolPtr(false),
		HealthCheckIntervalSeconds: 60,
	}); err != nil {
		t.Fatal(err)
	}
	portA := reserveFreePort(t)
	portB := reserveFreePort(t)
	if err := service.SaveProfile(store.Profile{ID: "a", Name: "A", Gateway: "vpn.example.org", SOCKSEnabled: true, SOCKSPort: portA}); err != nil {
		t.Fatal(err)
	}
	if err := service.SaveProfile(store.Profile{ID: "b", Name: "B", Gateway: "vpn.example.org", SOCKSEnabled: true, SOCKSPort: portB}); err != nil {
		t.Fatal(err)
	}

	mgr := app.NewSOCKSManager(service)
	defer mgr.Close()
	if err := mgr.Apply(service.Settings()); err != nil {
		t.Fatal(err)
	}
	if mgr.ProfileAddress("a") != "127.0.0.1:"+strconv.Itoa(portA) || mgr.ProfileAddress("b") != "127.0.0.1:"+strconv.Itoa(portB) {
		t.Fatalf("unexpected addresses: a=%q b=%q", mgr.ProfileAddress("a"), mgr.ProfileAddress("b"))
	}

	// Disabling A closes its listener and keeps B untouched.
	if err := service.SaveProfile(store.Profile{ID: "a", Name: "A", Gateway: "vpn.example.org", SOCKSEnabled: false, SOCKSPort: portA}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Apply(service.Settings()); err != nil {
		t.Fatal(err)
	}
	if mgr.ProfileAddress("a") != "" {
		t.Fatalf("A listener should be stopped, got %q", mgr.ProfileAddress("a"))
	}
	checkPortFree(t, "127.0.0.1:"+strconv.Itoa(portA))
	if mgr.ProfileAddress("b") != "127.0.0.1:"+strconv.Itoa(portB) {
		t.Fatalf("B listener should remain active, got %q", mgr.ProfileAddress("b"))
	}

	// Closing stops the remaining dedicated listener.
	if err := mgr.Close(); err != nil {
		t.Fatal(err)
	}
	checkPortFree(t, "127.0.0.1:"+strconv.Itoa(portB))
}

func TestSOCKSManagerSwapsUnifiedAndDedicatedPortsInOneApply(t *testing.T) {
	svc, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	settings := svc.Settings()
	settings.SOCKSPort = reserveFreePort(t)
	if err := svc.UpdateSettings(settings); err != nil {
		t.Fatal(err)
	}
	mgr := app.NewSOCKSManager(svc)
	defer mgr.Close()
	if err := mgr.Apply(settings); err != nil {
		t.Fatal(err)
	}
	p := store.Profile{ID: "a", Name: "office", Gateway: "vpn.example.org", SOCKSEnabled: true, SOCKSPort: reserveFreePort(t)}
	if err := svc.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Apply(settings); err != nil {
		t.Fatal(err)
	}
	unified, dedicated := mgr.Address(), mgr.ProfileAddress(p.ID)
	// Several configuration changes can reach the listener manager together.
	p.SOCKSPort, settings.SOCKSPort = settings.SOCKSPort, p.SOCKSPort
	if err := svc.UpdateSettings(store.Settings{
		ListenAddress: settings.ListenAddress, SOCKSPort: reserveFreePort(t),
		HealthCheckIntervalSeconds: settings.HealthCheckIntervalSeconds,
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	if err := svc.UpdateSettings(settings); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Apply(settings); err != nil {
		t.Fatal(err)
	}
	if mgr.Address() != dedicated || mgr.ProfileAddress(p.ID) != unified {
		t.Fatalf("unified = %s, dedicated = %s", mgr.Address(), mgr.ProfileAddress(p.ID))
	}
}

func waitForAllProfilesOnline(t *testing.T, service *app.Service, count int) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		online := 0
		for _, p := range service.State().Profiles {
			if p.Status == app.Online {
				online++
			}
		}
		if online == count {
			return
		}
		select {
		case <-service.Changes():
		case <-deadline:
			t.Fatalf("expected %d online profiles, state=%+v", count, service.State().Profiles)
		}
	}
}

func tryDialProfile(t *testing.T, port int, address string) net.Conn {
	t.Helper()
	dialer, err := proxy.SOCKS5("tcp", "127.0.0.1:"+strconv.Itoa(port), nil, proxy.Direct)
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := dialer.(proxy.ContextDialer).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil
	}
	return conn
}

func checkPortFree(t *testing.T, address string) {
	t.Helper()
	ln, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatalf("expected %s to be free: %v", address, err)
	}
	ln.Close()
}
