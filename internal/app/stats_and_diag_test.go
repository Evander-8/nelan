package app_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"nelan/internal/app"
	"nelan/internal/network/routing"
	"nelan/internal/store"
	"nelan/internal/vpn"
)

type echoGateway struct {
	resources []routing.Resource
}

func (g echoGateway) Resources() []routing.Resource { return g.resources }
func (g echoGateway) Close() error                  { return nil }
func (g echoGateway) DialContext(context.Context, string, string) (net.Conn, error) {
	c, peer := net.Pipe()
	go func() {
		defer peer.Close()
		_, _ = io.Copy(peer, peer)
	}()
	return c, nil
}

func TestFormatBytes(t *testing.T) {
	cases := []struct {
		in   int64
		want string
	}{
		{-5, "0 B"},
		{0, "0 B"},
		{840, "840 B"},
		{1024, "1.0 KB"},
		{12700, "12.4 KB"},
		{90387251, "86.2 MB"},
		{1342177280, "1.25 GB"},
		{2 * 1024 * 1024 * 1024 * 1024, "2.00 TB"},
	}
	for _, tc := range cases {
		if got := app.FormatBytes(tc.in); got != tc.want {
			t.Fatalf("FormatBytes(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestTrafficStatsCountersAndActiveFlows(t *testing.T) {
	res := routing.Resource{
		AppID:     "app-echo",
		AppName:   "Echo",
		Domain:    "echo.corp.test",
		FirstPort: 443,
		LastPort:  443,
		Protocol:  "tcp",
	}
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(context.Context, vpn.Settings, func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return echoGateway{resources: []routing.Resource{res}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	if err := service.SaveProfile(store.Profile{ID: "p1", Name: "Corp", Gateway: "vpn.example.org"}); err != nil {
		t.Fatal(err)
	}
	if err := service.Connect("p1", ""); err != nil {
		t.Fatal(err)
	}
	waitForOnline(t, service)

	initial := service.Stats()
	if initial != (app.TrafficStats{}) {
		t.Fatalf("initial stats = %+v, want zero", initial)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Concurrent flows read/write concurrently without lock contention.
	const numFlows = 4
	payload := []byte("hello-nelan-telemetry")
	conns := make([]net.Conn, 0, numFlows)
	for range numFlows {
		c, err := service.DialContext(ctx, "tcp", "echo.corp.test:443")
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}

	mid := service.Stats()
	if mid.ActiveFlows != numFlows || mid.TotalConnections != numFlows {
		t.Fatalf("mid stats = %+v, want ActiveFlows=%d TotalConnections=%d", mid, numFlows, numFlows)
	}
	if stateStats := service.State().Stats; stateStats != mid {
		t.Fatalf("State().Stats = %+v, want %+v", stateStats, mid)
	}

	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Add(1)
		go func(conn net.Conn) {
			defer wg.Done()
			if _, err := conn.Write(payload); err != nil {
				t.Errorf("write failed: %v", err)
				return
			}
			buf := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, buf); err != nil {
				t.Errorf("read failed: %v", err)
			}
		}(c)
	}
	wg.Wait()

	afterIO := service.Stats()
	wantBytes := int64(numFlows * len(payload))
	if afterIO.TxBytes != wantBytes || afterIO.RxBytes != wantBytes {
		t.Fatalf("afterIO bytes = (rx=%d, tx=%d), want (%d, %d)", afterIO.RxBytes, afterIO.TxBytes, wantBytes, wantBytes)
	}

	// Double-close one flow must only decrement ActiveFlows once.
	if err := conns[0].Close(); err != nil {
		t.Fatal(err)
	}
	_ = conns[0].Close()
	if st := service.Stats(); st.ActiveFlows != numFlows-1 || st.TotalConnections != numFlows {
		t.Fatalf("after closing 1 flow: %+v", st)
	}

	// Disabling the app evicts remaining flows via rebuildLocked and drops ActiveFlows to 0.
	if err := service.SetEnabled("p1", "app-echo", false); err != nil {
		t.Fatal(err)
	}
	if st := service.Stats(); st.ActiveFlows != 0 || st.TotalConnections != numFlows {
		t.Fatalf("after disabling app: %+v, want ActiveFlows=0 TotalConnections=%d", st, numFlows)
	}
	// Closing evicted conns afterwards must keep ActiveFlows at 0.
	for _, c := range conns[1:] {
		_ = c.Close()
	}
	if st := service.Stats(); st.ActiveFlows != 0 {
		t.Fatalf("ActiveFlows after closing evicted conns = %d, want 0", st.ActiveFlows)
	}
}

func TestRouteDiagnostics(t *testing.T) {
	ipSSH := netip.MustParseAddr("10.20.0.10")
	ipOff := netip.MustParseAddr("10.30.0.5")
	ipV6 := netip.MustParseAddr("2001:db8::1")

	resA := []routing.Resource{
		{AppID: "gitlab", AppName: "GitLab", Domain: "gitlab.corp.example.com", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		{AppID: "web80", AppName: "Internal Web", Domain: "intranet.corp.example.com", FirstPort: 80, LastPort: 80, Protocol: "tcp"},
		{AppID: "ssh", AppName: "Jump SSH", First: ipSSH, Last: ipSSH, FirstPort: 22, LastPort: 22, Protocol: "tcp"},
		{AppID: "v6app", AppName: "IPv6 App", First: ipV6, Last: ipV6, FirstPort: 443, LastPort: 8443, Protocol: "tcp"},
		{AppID: "shared", AppName: "Shared A", Domain: "shared.corp.example.com", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		{AppID: "disabled-app", AppName: "Legacy ERP", Domain: "erp.corp.example.com", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
	}
	resB := []routing.Resource{
		{AppID: "shared-b", AppName: "Shared B", Domain: "shared.corp.example.com", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
	}
	resOffline := []routing.Resource{
		{AppID: "off-app", AppName: "Offline DB", First: ipOff, Last: ipOff, FirstPort: 5432, LastPort: 5432, Protocol: "tcp"},
	}

	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		switch settings.Username {
		case "A":
			return echoGateway{resources: resA}, nil
		case "B":
			return echoGateway{resources: resB}, nil
		default:
			return echoGateway{resources: resOffline}, nil
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	for _, p := range []store.Profile{
		{ID: "A", Name: "研发网关", Gateway: "vpn-a.example.org", Username: "A"},
		{ID: "B", Name: "办公网关", Gateway: "vpn-b.example.org", Username: "B"},
		{ID: "C", Name: "备用网关", Gateway: "vpn-c.example.org", Username: "C"},
	} {
		if err := service.SaveProfile(p); err != nil {
			t.Fatal(err)
		}
	}

	// Connect C first then disconnect so C has cached resources while Offline.
	if err := service.Connect("C", ""); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(3 * time.Second)
	for {
		if service.State().Profiles[2].Status == app.Online {
			break
		}
		select {
		case <-service.Changes():
		case <-deadline:
			t.Fatal("profile C did not come online")
		}
	}
	if err := service.Disconnect("C", false); err != nil {
		t.Fatal(err)
	}

	// Connect A and B online.
	if err := service.Connect("A", ""); err != nil {
		t.Fatal(err)
	}
	if err := service.Connect("B", ""); err != nil {
		t.Fatal(err)
	}
	deadline = time.After(3 * time.Second)
	for {
		st := service.State()
		if st.Profiles[0].Status == app.Online && st.Profiles[1].Status == app.Online {
			break
		}
		select {
		case <-service.Changes():
		case <-deadline:
			t.Fatal("profiles A and B did not come online")
		}
	}
	if err := service.SetEnabled("A", "disabled-app", false); err != nil {
		t.Fatal(err)
	}

	// 1. Bare domain -> defaults to 443, matched
	r := service.TestRoute("  gitlab.corp.example.com  ")
	if r.Verdict != app.RouteMatched || r.Normalized != "gitlab.corp.example.com:443" ||
		r.ProfileID != "A" || r.ProfileName != "研发网关" || r.AppID != "gitlab" || r.AppName != "GitLab" ||
		r.RuleSummary != "gitlab.corp.example.com · 443 tcp" {
		t.Fatalf("unexpected bare domain result: %+v", r)
	}

	// 2. https:// URL with path & query -> defaults to 443
	r = service.TestRoute("https://gitlab.corp.example.com/group/repo?tab=readme")
	if r.Verdict != app.RouteMatched || r.Normalized != "gitlab.corp.example.com:443" || r.ProfileID != "A" {
		t.Fatalf("unexpected https URL result: %+v", r)
	}

	// 3. http:// URL -> defaults to 80
	r = service.TestRoute("http://intranet.corp.example.com/login")
	if r.Verdict != app.RouteMatched || r.Normalized != "intranet.corp.example.com:80" || r.AppID != "web80" {
		t.Fatalf("unexpected http URL result: %+v", r)
	}

	// 4. Explicit IPv4:port -> uses exact port
	r = service.TestRoute("10.20.0.10:22")
	if r.Verdict != app.RouteMatched || r.Normalized != "10.20.0.10:22" || r.RuleSummary != "10.20.0.10 · 22 tcp" {
		t.Fatalf("unexpected IPv4:port result: %+v", r)
	}

	// 5. Bare IPv4 -> defaults to 443 (does not match port 22 rule -> unmatched)
	r = service.TestRoute("10.20.0.10")
	if r.Verdict != app.RouteUnmatched || r.Normalized != "10.20.0.10:443" {
		t.Fatalf("unexpected bare IPv4 result: %+v", r)
	}

	// 6. Explicit [IPv6]:port and bare IPv6
	r = service.TestRoute("[2001:db8::1]:8080")
	if r.Verdict != app.RouteMatched || r.Normalized != "[2001:db8::1]:8080" || r.AppID != "v6app" {
		t.Fatalf("unexpected [IPv6]:port result: %+v", r)
	}
	r = service.TestRoute("2001:db8::1")
	if r.Verdict != app.RouteMatched || r.Normalized != "[2001:db8::1]:443" || r.AppID != "v6app" {
		t.Fatalf("unexpected bare IPv6 result: %+v", r)
	}

	// 7. Bracketed IPv6 without port -> RouteInvalid
	r = service.TestRoute("[::1]")
	if r.Verdict != app.RouteInvalid {
		t.Fatalf("expected [::1] to be RouteInvalid, got %+v", r)
	}

	// 8. Invalid inputs
	for _, bad := range []string{"", "   ", "https://", "bad host:443", "example.com:99999", "example.com:0", "example.com:"} {
		if got := service.TestRoute(bad); got.Verdict != app.RouteInvalid {
			t.Fatalf("TestRoute(%q) = %s, want RouteInvalid", bad, got.Verdict)
		}
	}

	// 9. Disabled
	r = service.TestRoute("erp.corp.example.com")
	if r.Verdict != app.RouteDisabled || r.ProfileID != "A" || r.AppID != "disabled-app" || len(r.Candidates) != 1 || !r.Candidates[0].Disabled {
		t.Fatalf("unexpected RouteDisabled result: %+v", r)
	}

	// 10. Offline
	r = service.TestRoute("10.30.0.5:5432")
	if r.Verdict != app.RouteOffline || r.ProfileID != "C" || r.ProfileName != "备用网关" || r.AppID != "off-app" || len(r.Candidates) != 1 || r.Candidates[0].Online {
		t.Fatalf("unexpected RouteOffline result: %+v", r)
	}

	// 11. Conflict (must NOT mutate service.State().Conflict!)
	r = service.TestRoute("https://shared.corp.example.com")
	if r.Verdict != app.RouteConflict || len(r.Candidates) != 2 {
		t.Fatalf("unexpected RouteConflict result: %+v", r)
	}
	if service.State().Conflict != nil {
		t.Fatalf("TestRoute mutated Service.Conflict: %+v", service.State().Conflict)
	}

	// 12. Unmatched message
	res := service.TestRoute("public.example.net")
	if res.Verdict != app.RouteUnmatched || res.Message != "未匹配任何接入点应用，系统代理下将直连，SOCKS5 下将被拒绝" {
		t.Fatalf("unexpected unmatched result = %+v", res)
	}
}

func TestSetChoiceDeleteChoiceAndExportConfigJSON(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	secrets := newMemorySecrets()
	shared := routing.Resource{AppID: "shared", AppName: "Shared", Domain: "shared.test", FirstPort: 443, LastPort: 443, Protocol: "tcp"}

	service, err := app.Open(cfgPath, secrets, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return echoGateway{resources: []routing.Resource{shared}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	if err := service.SaveProfileWithPassword(store.Profile{
		ID: "A", Name: "Alpha", Gateway: "vpn-a.example.org", Method: "auth/psw", Username: "alice", Remember: true,
	}, "super-secret-password-999"); err != nil {
		t.Fatal(err)
	}
	if err := service.SaveProfile(store.Profile{
		ID: "B", Name: "Beta", Gateway: "vpn-b.example.org", Method: "auth/sms", Username: "bob",
	}); err != nil {
		t.Fatal(err)
	}
	if err := service.Connect("A", ""); err != nil {
		t.Fatal(err)
	}
	if err := service.Connect("B", ""); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(3 * time.Second)
	for {
		st := service.State()
		if st.Profiles[0].Status == app.Online && st.Profiles[1].Status == app.Online {
			break
		}
		select {
		case <-service.Changes():
		case <-deadline:
			t.Fatal("profiles did not come online")
		}
	}

	// Confirm TestRoute sees conflict before any live dial.
	diag := service.TestRoute("shared.test")
	if diag.Verdict != app.RouteConflict {
		t.Fatalf("expected RouteConflict, got %+v", diag)
	}
	if service.State().Conflict != nil {
		t.Fatal("expected s.conflict to still be nil")
	}

	// Invalid SetChoice cases.
	if err := service.SetChoice(diag.Target, "missing-profile"); err == nil {
		t.Fatal("expected error for missing profile in SetChoice")
	}
	if err := service.SetChoice(routing.Target{}, "A"); err == nil {
		t.Fatal("expected error for invalid target in SetChoice")
	}

	// SetChoice pins directly from TestRoute target without prior s.conflict.
	if err := service.SetChoice(diag.Target, "B"); err != nil {
		t.Fatal(err)
	}
	st := service.State()
	if len(st.Choices) != 1 || st.Choices[0].Target != diag.Target || st.Choices[0].ProfileID != "B" {
		t.Fatalf("State().Choices = %+v, want [shared.test:443 -> B]", st.Choices)
	}
	// Mutating returned State().Choices slice must not affect internal config.
	st.Choices[0].ProfileID = "TAMPERED"
	if got := service.State().Choices[0].ProfileID; got != "B" {
		t.Fatalf("State().Choices was aliased: got %q", got)
	}

	// Route now resolves to B.
	if after := service.TestRoute("shared.test"); after.Verdict != app.RouteMatched || after.ProfileID != "B" {
		t.Fatalf("after SetChoice, TestRoute = %+v, want matched B", after)
	}

	// ExportConfigJSON returns valid pretty JSON with zero secrets.
	exported, err := service.ExportConfigJSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(exported), "super-secret-password-999") {
		t.Fatal("ExportConfigJSON leaked password secret!")
	}
	var roundTrip store.Config
	if err := json.Unmarshal(exported, &roundTrip); err != nil {
		t.Fatalf("ExportConfigJSON produced invalid JSON: %v\n%s", err, exported)
	}
	if roundTrip.Version != 1 || len(roundTrip.Profiles) != 2 || len(roundTrip.Choices) != 1 || roundTrip.Choices[0].ProfileID != "B" {
		t.Fatalf("ExportConfigJSON round-trip mismatch: %+v", roundTrip)
	}

	// DeleteChoice persists removal and restores conflict verdict.
	if err := service.DeleteChoice(diag.Target); err != nil {
		t.Fatal(err)
	}
	// Idempotent second delete.
	if err := service.DeleteChoice(diag.Target); err != nil {
		t.Fatal(err)
	}
	if len(service.State().Choices) != 0 {
		t.Fatalf("expected empty Choices after DeleteChoice, got %+v", service.State().Choices)
	}
	persisted, err := store.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(persisted.Choices) != 0 {
		t.Fatalf("expected persisted Choices empty, got %+v", persisted.Choices)
	}
	if afterDel := service.TestRoute("shared.test"); afterDel.Verdict != app.RouteConflict {
		t.Fatalf("expected RouteConflict after DeleteChoice, got %+v", afterDel)
	}
}
