package app_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"nelan/internal/app"
	"nelan/internal/network/routing"
	"nelan/internal/store"
	"nelan/internal/vpn"
)

type dnsTestState struct {
	mu        sync.Mutex
	lookups   []string
	dialed    []string
	answers   map[string][]netip.Addr
	lookupErr error
	delay     <-chan struct{}
	started   chan struct{}
	once      sync.Once
}

func (s *dnsTestState) addLookup(host string) {
	s.mu.Lock()
	s.lookups = append(s.lookups, host)
	s.mu.Unlock()
}

func (s *dnsTestState) lookupCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.lookups)
}

func (s *dnsTestState) lookupHosts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.lookups)
}

func (s *dnsTestState) addDialed(address string) {
	s.mu.Lock()
	s.dialed = append(s.dialed, address)
	s.mu.Unlock()
}

func (s *dnsTestState) dialedAddresses() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.dialed)
}

type dnsTestGateway struct {
	label     string
	resources []routing.Resource
	published map[string][]netip.Addr
	hasDNS    bool
	state     *dnsTestState
}

func (g dnsTestGateway) Resources() []routing.Resource           { return g.resources }
func (g dnsTestGateway) Close() error                            { return nil }
func (g dnsTestGateway) PublishedHosts() map[string][]netip.Addr { return g.published }
func (g dnsTestGateway) HasDNS() bool                            { return g.hasDNS }
func (g dnsTestGateway) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	g.state.addDialed(address)
	conn, peer := net.Pipe()
	go func() {
		defer peer.Close()
		if g.label != "" {
			_, _ = io.WriteString(peer, g.label)
		}
		_, _ = io.Copy(io.Discard, peer)
	}()
	return conn, nil
}

func (g dnsTestGateway) LookupInternal(ctx context.Context, host string) ([]netip.Addr, error) {
	g.state.addLookup(host)
	g.state.mu.Lock()
	answers := g.state.answers
	err := g.state.lookupErr
	delay := g.state.delay
	started := g.state.started
	g.state.mu.Unlock()
	if started != nil {
		g.state.once.Do(func() { close(started) })
	}
	if delay != nil {
		select {
		case <-delay:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err != nil {
		return nil, err
	}
	if addresses := answers[host]; len(addresses) > 0 {
		return slices.Clone(addresses), nil
	}
	if addresses := g.published[host]; len(addresses) > 0 {
		return slices.Clone(addresses), nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func openDNSService(t *testing.T, gateways map[string]dnsTestGateway, profiles []store.Profile) *app.Service {
	t.Helper()
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return gateways[settings.Username], nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	for _, profile := range profiles {
		if err := service.SaveProfile(profile); err != nil {
			t.Fatal(err)
		}
	}
	for _, profile := range profiles {
		if err := service.Connect(profile.ID, ""); err != nil {
			t.Fatal(err)
		}
		waitForProfileOnline(t, service, profile.ID)
	}
	return service
}

func TestInternalDNSResolutionScopeAndCache(t *testing.T) {
	ipRange := netip.MustParseAddr("10.1.0.0")
	ipRangeLast := netip.MustParseAddr("10.1.0.255")
	state := &dnsTestState{answers: map[string][]netip.Addr{
		"oa.corp.example.com":      {netip.MustParseAddr("10.1.0.5")},
		"api.svc.example.com":      {netip.MustParseAddr("10.1.0.6")},
		"deep.sub.svc.example.com": {netip.MustParseAddr("10.1.0.7")},
		"portal.example.org":       {netip.MustParseAddr("10.1.0.8")},
		"other.example.com":        {netip.MustParseAddr("10.1.0.9")},
		"unrelated.example.net":    {netip.MustParseAddr("10.1.0.10")},
		"vpn.example.org":          {netip.MustParseAddr("10.1.0.11")},
		"legacy.corp.example.com":  {netip.MustParseAddr("10.1.0.12")},
	}}
	gateway := dnsTestGateway{
		label:  "A",
		hasDNS: true,
		state:  state,
		resources: []routing.Resource{
			{AppID: "oa", AppName: "OA", Domain: "oa.corp.example.com", FirstPort: 80, LastPort: 80, Protocol: "tcp"},
			{AppID: "svc", AppName: "SVC", Domain: "*.svc.example.com", FirstPort: 80, LastPort: 80, Protocol: "tcp"},
			{AppID: "legacy", AppName: "Legacy", Domain: "legacy.corp.example.com", FirstPort: 80, LastPort: 80, Protocol: "tcp"},
			{AppID: "net", AppName: "Net", First: ipRange, Last: ipRangeLast, FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		},
	}
	service := openDNSService(t, map[string]dnsTestGateway{"A": gateway}, []store.Profile{
		{ID: "A", Name: "办公网", Gateway: "https://vpn.example.org", Username: "A"},
	})
	if err := service.SetEnabled("A", "legacy", false); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()

	dial := func(address, want string) {
		t.Helper()
		conn, err := service.DialSOCKSContext(ctx, "tcp", address)
		if err != nil {
			t.Fatalf("dial %s: %v", address, err)
		}
		conn.Close()
		dialed := state.dialedAddresses()
		if len(dialed) == 0 || dialed[len(dialed)-1] != want {
			t.Fatalf("dial %s reached %v, want %s", address, dialed, want)
		}
	}

	// Original matching names never reach the gateway DNS.
	dial("oa.corp.example.com:80", "oa.corp.example.com:80")
	if state.lookupCount() != 0 {
		t.Fatalf("matched name was looked up: %v", state.lookupHosts())
	}
	dial("oa.corp.example.com:443", "10.1.0.5:443")
	dial("OA.corp.example.com.:443", "10.1.0.5:443")
	if state.lookupCount() != 1 {
		t.Fatalf("normalized repeated lookup count = %d, want 1 (%v)", state.lookupCount(), state.lookupHosts())
	}
	dial("api.svc.example.com:443", "10.1.0.6:443")
	dial("deep.sub.svc.example.com:443", "10.1.0.7:443")
	// Gateway's own registrable domain is allowed when it has DNS.
	dial("portal.example.org:443", "10.1.0.8:443")

	before := state.lookupCount()
	for _, name := range []string{
		"other.example.com:443",
		"unrelated.example.net:443",
		"vpn.example.org:443",
		"legacy.corp.example.com:443",
		"foo.local:443",
		"com.cn:443",
		"192.0.2.1:443",
		"bad..example.com:443",
	} {
		if conn, err := service.DialSOCKSContext(ctx, "tcp", name); !errors.Is(err, routing.ErrUnmatched) {
			if conn != nil {
				conn.Close()
			}
			t.Fatalf("dial %s: err = %v, want ErrUnmatched", name, err)
		}
	}
	if state.lookupCount() != before {
		t.Fatalf("excluded names reached gateway DNS: before=%d after=%d hosts=%v", before, state.lookupCount(), state.lookupHosts())
	}

}

func TestSharedDNSAnswersRespectProfileResourcesAndChoices(t *testing.T) {
	ip := netip.MustParseAddr("10.9.0.10")
	other := netip.MustParseAddr("10.9.0.11")
	for _, tc := range []struct {
		name         string
		second       netip.Addr
		firstMatches bool
	}{
		{"only second matches", ip, false},
		{"same IP", ip, true},
		{"split DNS", other, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gateways := make(map[string]dnsTestGateway)
			var profiles []store.Profile
			const host = "shared.example.org"
			for _, id := range []string{"A", "B"} {
				answer, rule := tc.second, tc.second
				if id == "A" {
					answer, rule = ip, ip
					if !tc.firstMatches {
						rule = other
					}
				}
				gateways[id] = dnsTestGateway{
					hasDNS: true, state: &dnsTestState{answers: map[string][]netip.Addr{host: {answer}}},
					resources: []routing.Resource{{AppID: id, First: rule, Last: rule, FirstPort: 443, LastPort: 443, Protocol: "tcp"}},
				}
				profiles = append(profiles, store.Profile{ID: id, Name: id, Username: id, Gateway: "vpn-" + id + ".example.org"})
			}
			service := openDNSService(t, gateways, profiles)
			ctx := t.Context()
			diagnose := func() app.RouteTestResult { return service.ResolveRoute(ctx, service.TestRoute(host)) }
			if tc.firstMatches {
				result := diagnose()
				if result.Verdict != app.RouteConflict || len(result.Candidates) != 2 || result.Target.Host != host || service.State().Conflict != nil {
					t.Fatalf("diagnostic should report both DNS sources without changing live state: %+v", result)
				}
				conn, err := service.DialHTTPContext(ctx, "tcp", host+":443")
				if conn != nil {
					conn.Close()
				}
				var conflict *routing.Conflict
				if !errors.As(err, &conflict) || conflict.Target != result.Target || !slices.Equal(conflict.Candidates, []string{"A", "B"}) {
					t.Fatalf("live DNS conflict = %+v, err = %v", conflict, err)
				}
				if err := service.Choose(conflict.Target, "B"); err != nil {
					t.Fatal(err)
				}
			}
			result := diagnose()
			if result.Verdict != app.RouteMatched || result.ProfileID != "B" || !strings.Contains(result.Message, tc.second.String()) {
				t.Fatalf("diagnostic = %+v, want B", result)
			}
			conn, err := service.DialSOCKSContext(ctx, "tcp", host+":443")
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if got := gateways["B"].state.dialedAddresses(); !slices.Equal(got, []string{tc.second.String() + ":443"}) || len(gateways["A"].state.dialedAddresses()) != 0 {
				t.Fatalf("incorrect DNS attribution A=%v B=%v", gateways["A"].state.dialedAddresses(), got)
			}
			if err := service.SetChoice(result.Target, "A"); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Write([]byte("old flow")); err == nil {
				t.Fatal("old flow survived a change of ownership")
			}
		})
	}
}

func TestDNSResultsCannotOutliveRouteChanges(t *testing.T) {
	ip := netip.MustParseAddr("10.2.3.4")
	started, release := make(chan struct{}), make(chan struct{})
	state := &dnsTestState{started: started, delay: release, answers: map[string][]netip.Addr{"stale.example.org": {ip}}}
	gateway := dnsTestGateway{hasDNS: true, state: state, resources: []routing.Resource{{AppID: "net", First: ip, Last: ip, FirstPort: 443, LastPort: 443, Protocol: "tcp"}}}
	service := openDNSService(t, map[string]dnsTestGateway{"A": gateway}, []store.Profile{{ID: "A", Name: "A", Gateway: "vpn.example.org", Username: "A"}})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	errs := make(chan error, 1)
	go func() {
		conn, err := service.DialSOCKSContext(ctx, "tcp", "stale.example.org:443")
		if conn != nil {
			conn.Close()
		}
		errs <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := service.Disconnect("A", false); err != nil {
		t.Fatal(err)
	}
	if err := service.Connect("A", ""); err != nil {
		t.Fatal(err)
	}
	waitForProfileOnline(t, service, "A")
	close(release)
	if err := <-errs; err == nil || len(state.dialedAddresses()) != 0 {
		t.Fatalf("stale answer used by new session: %v, %v", err, state.dialedAddresses())
	}
}

func TestResolvedIPChoicesAndDisabledRulesApplyToHTTP(t *testing.T) {
	ip := netip.MustParseAddr("10.2.3.4")
	host := "inside.example.org"
	state := &dnsTestState{answers: map[string][]netip.Addr{host: {ip}}}
	resources := []routing.Resource{{AppID: "net", First: ip, Last: ip, FirstPort: 443, LastPort: 443, Protocol: "tcp"}}
	service := openDNSService(t, map[string]dnsTestGateway{
		"A": {hasDNS: true, state: state, resources: resources},
		"B": {hasDNS: true, state: &dnsTestState{}, resources: resources},
	}, []store.Profile{
		{ID: "A", Name: "A", Gateway: "vpn.example.org", Username: "A"},
		{ID: "B", Name: "B", Gateway: "vpn.example.edu", Username: "B"},
	})
	ctx := t.Context()
	expect := func(want error, verdict app.RouteVerdict) {
		t.Helper()
		conn, err := service.DialHTTPContext(ctx, "tcp", host+":443")
		if conn != nil {
			conn.Close()
		}
		result := service.ResolveRoute(ctx, service.TestRoute(host))
		if !errors.Is(err, want) || result.Verdict != verdict || len(state.dialedAddresses()) != 0 {
			t.Fatalf("dial=%v, diagnostic=%+v, want %v and %v", err, result, want, verdict)
		}
	}
	if err := service.SetEnabled("A", "net", false); err != nil {
		t.Fatal(err)
	}
	expect(routing.ErrDisabled, app.RouteDisabled)
	if err := service.SetEnabled("A", "net", true); err != nil {
		t.Fatal(err)
	}
	literal := routing.Target{Network: "tcp", Host: ip.String(), Port: 443}
	if err := service.SetChoice(literal, "B"); err != nil {
		t.Fatal(err)
	}
	expect(routing.ErrOffline, app.RouteOffline)
	if err := service.DeleteChoice(literal); err != nil {
		t.Fatal(err)
	}
	target := service.TestRoute(host).Target
	if err := service.SetChoice(target, "A"); err != nil {
		t.Fatal(err)
	}
	conn, err := service.DialHTTPContext(ctx, "tcp", target.Address())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := service.DeleteChoice(target); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("old flow")); err == nil {
		t.Fatal("flow survived removal of its DNS owner")
	}
}

func TestDNSScopeRespectsDisabledHostsInsideGatewayZone(t *testing.T) {
	ip := netip.MustParseAddr("10.10.0.1")
	state := &dnsTestState{answers: map[string][]netip.Addr{"blocked.example.org": {ip}, "private.apps.example.org": {ip}}}
	gateway := dnsTestGateway{hasDNS: true, state: state, resources: []routing.Resource{
		{AppID: "off", Domain: "blocked.example.org", FirstPort: 80, LastPort: 80, Protocol: "tcp"},
		{AppID: "off", Domain: "*.apps.example.org", FirstPort: 80, LastPort: 80, Protocol: "tcp"},
		{AppID: "net", First: ip, Last: ip, FirstPort: 443, LastPort: 443, Protocol: "tcp"},
	}}
	service := openDNSService(t, map[string]dnsTestGateway{"A": gateway}, []store.Profile{{ID: "A", Name: "A", Gateway: "vpn.example.org", Username: "A"}})
	if err := service.SetEnabled("A", "off", false); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"blocked.example.org", "private.apps.example.org"} {
		conn, err := service.DialSOCKSContext(t.Context(), "tcp", host+":443")
		if conn != nil {
			conn.Close()
		}
		if !errors.Is(err, routing.ErrUnmatched) || state.lookupCount() != 0 {
			t.Fatalf("%s: err=%v, lookups=%v", host, err, state.lookupHosts())
		}
	}
}

func TestInternalDNSPublishedHostsWithoutDNS(t *testing.T) {
	ipRange := netip.MustParseAddr("10.2.0.0")
	ipRangeLast := netip.MustParseAddr("10.2.0.255")
	state := &dnsTestState{answers: map[string][]netip.Addr{}}
	gateway := dnsTestGateway{
		label:  "A",
		hasDNS: false,
		state:  state,
		resources: []routing.Resource{
			{AppID: "net", AppName: "Net", First: ipRange, Last: ipRangeLast, FirstPort: 443, LastPort: 443, Protocol: "tcp"},
			{AppID: "pub", AppName: "Pub", Domain: "pub.internal.example.com", FirstPort: 80, LastPort: 80, Protocol: "tcp"},
			{AppID: "off", AppName: "Off", Domain: "off.example.com", FirstPort: 80, LastPort: 80, Protocol: "tcp"},
		},
		published: map[string][]netip.Addr{
			"auto.example.com":         {netip.MustParseAddr("10.2.0.5")},
			"pub.internal.example.com": {netip.MustParseAddr("10.2.0.6")},
			"off.example.com":          {netip.MustParseAddr("172.16.0.7")},
		},
	}
	service := openDNSService(t, map[string]dnsTestGateway{"A": gateway}, []store.Profile{
		{ID: "A", Name: "办公网", Gateway: "https://vpn.example.org", Username: "A"},
	})
	if err := service.SetEnabled("A", "off", false); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	for address, want := range map[string]string{
		"auto.example.com:443":         "10.2.0.5:443",
		"pub.internal.example.com:443": "10.2.0.6:443",
	} {
		conn, err := service.DialSOCKSContext(ctx, "tcp", address)
		if err != nil {
			t.Fatalf("dial %s: %v", address, err)
		}
		conn.Close()
		dialed := state.dialedAddresses()
		if len(dialed) == 0 || dialed[len(dialed)-1] != want {
			t.Fatalf("dial %s reached %v, want %s", address, dialed, want)
		}
	}
	before := state.lookupCount()
	if conn, err := service.DialSOCKSContext(ctx, "tcp", "off.example.com:443"); !errors.Is(err, routing.ErrUnmatched) {
		if conn != nil {
			conn.Close()
		}
		t.Fatalf("disabled published host: err = %v", err)
	}
	if state.lookupCount() != before {
		t.Fatalf("disabled published host reached gateway DNS: %v", state.lookupHosts())
	}
}

func TestUnifiedEntryAttributesResolvedAddressToResolvingProfile(t *testing.T) {
	stateA := &dnsTestState{answers: map[string][]netip.Addr{
		"jump.example.org":  {netip.MustParseAddr("10.9.0.5")},
		"jump2.example.org": {netip.MustParseAddr("10.10.0.5")},
	}}
	stateB := &dnsTestState{answers: map[string][]netip.Addr{}}
	gatewayA := dnsTestGateway{
		label:  "A",
		hasDNS: true,
		state:  stateA,
		resources: []routing.Resource{
			{AppID: "a-oa", AppName: "A OA", Domain: "oa.corp-a.example.com", FirstPort: 80, LastPort: 80, Protocol: "tcp"},
			{AppID: "a-net", AppName: "A Net", First: netip.MustParseAddr("10.10.0.0"), Last: netip.MustParseAddr("10.10.0.255"), FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		},
	}
	gatewayB := dnsTestGateway{
		label:  "B",
		hasDNS: true,
		state:  stateB,
		resources: []routing.Resource{
			{AppID: "b-net", AppName: "B Net", First: netip.MustParseAddr("10.9.0.0"), Last: netip.MustParseAddr("10.10.0.255"), FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		},
	}
	service := openDNSService(t, map[string]dnsTestGateway{"A": gatewayA, "B": gatewayB}, []store.Profile{
		{ID: "A", Name: "A网", Gateway: "https://vpn-a.example.org", Username: "A"},
		{ID: "B", Name: "B网", Gateway: "https://vpn-b.example.org", Username: "B"},
	})
	ctx := t.Context()

	// A's DNS answer only matches B's IP resource: it must not go through B.
	if conn, err := service.DialSOCKSContext(ctx, "tcp", "jump.example.org:443"); !errors.Is(err, routing.ErrUnmatched) {
		if conn != nil {
			conn.Close()
		}
		t.Fatalf("cross-profile address: err = %v, want ErrUnmatched", err)
	}
	if len(stateB.dialedAddresses()) != 0 {
		t.Fatalf("A's resolved address was sent to B's tunnel: %v", stateB.dialedAddresses())
	}
	diag := service.ResolveRoute(ctx, service.TestRoute("https://jump.example.org"))
	if diag.Verdict != app.RouteUnmatched || !strings.Contains(diag.Message, "10.9.0.5") {
		t.Fatalf("ResolveRoute(cross-profile) = %+v", diag)
	}

	// When the resolving profile itself matches, it wins even if B also has
	// the same IP resource and unified selection would conflict.
	conn, err := service.DialSOCKSContext(ctx, "tcp", "jump2.example.org:443")
	if err != nil {
		t.Fatalf("dial jump2: %v", err)
	}
	conn.Close()
	if got := stateA.dialedAddresses(); len(got) == 0 || got[len(got)-1] != "10.10.0.5:443" {
		t.Fatalf("A dialed %v, want 10.10.0.5:443", got)
	}
	if len(stateB.dialedAddresses()) != 0 {
		t.Fatalf("jump2 was sent to B: %v", stateB.dialedAddresses())
	}
	diag = service.ResolveRoute(ctx, service.TestRoute("https://jump2.example.org"))
	if diag.Verdict != app.RouteMatched || diag.ProfileID != "A" || !strings.Contains(diag.Message, "10.10.0.5") || !strings.Contains(diag.RuleSummary, "10.10.0.0") {
		t.Fatalf("ResolveRoute = %+v", diag)
	}
}

func TestDedicatedSOCKSOnlyUsesOwnGatewayDNSAndProfile(t *testing.T) {
	stateA := &dnsTestState{answers: map[string][]netip.Addr{
		"shared.example.org": {netip.MustParseAddr("10.20.0.5")},
		"cross.example.org":  {netip.MustParseAddr("10.30.0.5")},
	}}
	stateB := &dnsTestState{answers: map[string][]netip.Addr{
		"shared.example.org": {netip.MustParseAddr("10.30.0.5")},
	}}
	gatewayA := dnsTestGateway{
		label:  "A",
		hasDNS: true,
		state:  stateA,
		resources: []routing.Resource{
			{AppID: "a-net", AppName: "A Net", First: netip.MustParseAddr("10.20.0.5"), Last: netip.MustParseAddr("10.20.0.5"), FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		},
	}
	gatewayB := dnsTestGateway{
		label:  "B",
		hasDNS: true,
		state:  stateB,
		resources: []routing.Resource{
			{AppID: "b-net", AppName: "B Net", First: netip.MustParseAddr("10.30.0.5"), Last: netip.MustParseAddr("10.30.0.5"), FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		},
	}
	portA := reserveFreePort(t)
	portB := reserveFreePort(t)
	service := openDNSService(t, map[string]dnsTestGateway{"A": gatewayA, "B": gatewayB}, []store.Profile{
		{ID: "A", Name: "A网", Gateway: "https://vpn-a.example.org", Username: "A", SOCKSEnabled: true, SOCKSPort: portA},
		{ID: "B", Name: "B网", Gateway: "https://vpn-b.example.org", Username: "B", SOCKSEnabled: true, SOCKSPort: portB},
	})
	settings := service.Settings()
	settings.SOCKSEnabled = store.BoolPtr(false)
	if err := service.UpdateSettings(settings); err != nil {
		t.Fatal(err)
	}
	mgr := app.NewSOCKSManager(service)
	defer mgr.Close()
	if err := mgr.Apply(settings); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dialProfile := func(port int, address string) (net.Conn, error) {
		dialer, err := proxy.SOCKS5("tcp", "127.0.0.1:"+strconv.Itoa(port), nil, proxy.Direct)
		if err != nil {
			return nil, err
		}
		return dialer.(proxy.ContextDialer).DialContext(ctx, "tcp", address)
	}
	conn, err := dialProfile(portA, "shared.example.org:443")
	if err != nil {
		t.Fatalf("dedicated A dial: %v", err)
	}
	conn.Close()
	if got := stateA.dialedAddresses(); len(got) == 0 || got[len(got)-1] != "10.20.0.5:443" {
		t.Fatalf("A dialed %v, want A's address", got)
	}
	if len(stateB.lookupHosts()) != 0 || len(stateB.dialedAddresses()) != 0 {
		t.Fatalf("dedicated A contacted B: lookups=%v dialed=%v", stateB.lookupHosts(), stateB.dialedAddresses())
	}
	if conn, err := dialProfile(portA, "cross.example.org:443"); err == nil {
		conn.Close()
		t.Fatal("dedicated A routed A's resolved address through B")
	}
	if got := stateA.lookupHosts(); !slices.Contains(got, "cross.example.org") {
		t.Fatalf("A lookups = %v, want cross.example.org", got)
	}
	if len(stateB.lookupHosts()) != 0 || len(stateB.dialedAddresses()) != 0 {
		t.Fatalf("dedicated A cross lookup contacted B: lookups=%v dialed=%v", stateB.lookupHosts(), stateB.dialedAddresses())
	}
}

func TestHTTPResolvedTunnelRejectionNeverFallsBackToDirect(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	rejecting := rejectingResolvedGateway{
		state: &dnsTestState{answers: map[string][]netip.Addr{
			"reject.example.org": {netip.MustParseAddr("127.0.0.1")},
		}},
		resources: []routing.Resource{
			{AppID: "net", AppName: "Net", First: netip.MustParseAddr("127.0.0.1"), Last: netip.MustParseAddr("127.0.0.1"), FirstPort: port, LastPort: port, Protocol: "tcp"},
		},
	}
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(context.Context, vpn.Settings, func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return rejecting, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	if err := service.SaveProfile(store.Profile{ID: "A", Name: "A网", Gateway: "https://vpn.example.org", Username: "A"}); err != nil {
		t.Fatal(err)
	}
	if err := service.Connect("A", ""); err != nil {
		t.Fatal(err)
	}
	waitForProfileOnline(t, service, "A")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if conn, err := service.DialHTTPContext(ctx, "tcp", "reject.example.org:"+strconv.Itoa(int(port))); !errors.Is(err, routing.ErrUnmatched) {
		if conn != nil {
			conn.Close()
		}
		t.Fatalf("resolved matched tunnel rejection fell back: err = %v", err)
	}
	if got := rejecting.state.lookupHosts(); !slices.Equal(got, []string{"reject.example.org"}) {
		t.Fatalf("lookups = %v", got)
	}
}

type rejectingResolvedGateway struct {
	dnsTestGateway
	resources []routing.Resource
	state     *dnsTestState
}

func (g rejectingResolvedGateway) Resources() []routing.Resource { return g.resources }
func (g rejectingResolvedGateway) PublishedHosts() map[string][]netip.Addr {
	return nil
}
func (g rejectingResolvedGateway) HasDNS() bool { return true }
func (g rejectingResolvedGateway) LookupInternal(ctx context.Context, host string) ([]netip.Addr, error) {
	g.state.addLookup(host)
	if addresses := g.state.answers[host]; len(addresses) > 0 {
		return slices.Clone(addresses), nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}
func (g rejectingResolvedGateway) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, routing.ErrUnmatched
}

func TestInternalDNSConcurrentReuseCancellationAndFailureCache(t *testing.T) {
	ipRange := netip.MustParseAddr("10.40.0.0")
	ipRangeLast := netip.MustParseAddr("10.40.0.255")
	started := make(chan struct{})
	release := make(chan struct{})
	state := &dnsTestState{
		answers: map[string][]netip.Addr{"slow.example.org": {netip.MustParseAddr("10.40.0.5")}},
		started: started,
		delay:   release,
	}
	gateway := dnsTestGateway{
		hasDNS: true,
		state:  state,
		resources: []routing.Resource{
			{AppID: "net", First: ipRange, Last: ipRangeLast, FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		},
	}
	service := openDNSService(t, map[string]dnsTestGateway{"A": gateway}, []store.Profile{
		{ID: "A", Name: "A网", Gateway: "https://vpn.example.org", Username: "A"},
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	const callers = 4
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := service.DialSOCKSContext(ctx, "tcp", "slow.example.org:443")
			if err != nil {
				errs <- err
				return
			}
			conn.Close()
		}()
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("lookup did not start")
	}
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if got := state.lookupCount(); got != 1 {
		t.Fatalf("concurrent lookups = %d, want 1", got)
	}

	// A canceled waiter returns promptly and does not poison the cache.
	blockStarted := make(chan struct{})
	blockRelease := make(chan struct{})
	blockedState := &dnsTestState{
		answers: map[string][]netip.Addr{"blocked.example.org": {netip.MustParseAddr("10.40.0.5")}},
		started: blockStarted,
		delay:   blockRelease,
	}
	blockedGateway := dnsTestGateway{
		hasDNS: true,
		state:  blockedState,
		resources: []routing.Resource{
			{AppID: "net", First: ipRange, Last: ipRangeLast, FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		},
	}
	blockedService := openDNSService(t, map[string]dnsTestGateway{"A": blockedGateway}, []store.Profile{
		{ID: "A", Name: "A网", Gateway: "https://vpn.example.org", Username: "A"},
	})
	cancelCtx, cancelLookup := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancelLookup()
	start := time.Now()
	if _, err := blockedService.DialSOCKSContext(cancelCtx, "tcp", "blocked.example.org:443"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("canceled lookup err = %v, want DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("canceled lookup took %v", elapsed)
	}
	select {
	case <-blockStarted:
	case <-time.After(time.Second):
		t.Fatal("blocked lookup did not start")
	}
	close(blockRelease)

	failure := errors.New("DNS unavailable")
	state2 := &dnsTestState{lookupErr: failure}
	gateway2 := dnsTestGateway{
		hasDNS: true,
		state:  state2,
		resources: []routing.Resource{
			{AppID: "net", First: ipRange, Last: ipRangeLast, FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		},
	}
	service2 := openDNSService(t, map[string]dnsTestGateway{"A": gateway2}, []store.Profile{
		{ID: "A", Name: "A网", Gateway: "https://vpn.example.org", Username: "A"},
	})
	if _, err := service2.DialHTTPContext(ctx, "tcp", "fail.example.org:443"); !errors.Is(err, failure) {
		t.Fatalf("expected original lookup failure, got %v", err)
	}
	if _, err := service2.DialHTTPContext(ctx, "tcp", "fail.example.org:443"); !errors.Is(err, failure) {
		t.Fatalf("expected cached lookup failure, got %v", err)
	}
	if got := state2.lookupCount(); got != 1 {
		t.Fatalf("failed lookup was retried before its cache expired: %d", got)
	}
}

func TestInternalDNSSessionExpiredIsReported(t *testing.T) {
	ipRange := netip.MustParseAddr("10.50.0.0")
	ipRangeLast := netip.MustParseAddr("10.50.0.255")
	state := &dnsTestState{answers: map[string][]netip.Addr{}, lookupErr: vpn.ErrSessionExpired}
	gateway := dnsTestGateway{
		hasDNS: true,
		state:  state,
		resources: []routing.Resource{
			{AppID: "net", First: ipRange, Last: ipRangeLast, FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		},
	}
	service := openDNSService(t, map[string]dnsTestGateway{"A": gateway}, []store.Profile{
		{ID: "A", Name: "A网", Gateway: "https://vpn.example.org", Username: "A"},
	})
	settings := service.Settings()
	settings.AutoReconnect = store.BoolPtr(false)
	if err := service.UpdateSettings(settings); err != nil {
		t.Fatal(err)
	}
	if _, err := service.DialHTTPContext(t.Context(), "tcp", "expired.example.org:443"); !errors.Is(err, vpn.ErrSessionExpired) {
		t.Fatalf("err = %v, want ErrSessionExpired", err)
	}
}
