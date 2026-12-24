package platform

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
)

func TestAdminPreflightBeforePromptAndRecheck(t *testing.T) {
	ctx := t.Context()
	prefixes := testPrefixes()
	existing := Route{Prefix: prefixes[0], Interface: "en0"}
	r, system, journal := newFakeRoutes(t, []Route{existing})
	var conflict *RouteConflictError
	if _, err := r.prepareAdminPlan(ctx, prefixes); !errors.As(err, &conflict) || !slices.Equal(conflict.Remaining, prefixes[1:]) {
		t.Fatalf("conflict = %v", err)
	}
	system.routes = nil
	plan, err := r.prepareAdminPlan(ctx, prefixes)
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	if err := writeAdminMessage(&wire, plan); err != nil {
		t.Fatal(err)
	}
	if got, err := readAdminPlan(&wire); err != nil || !slices.Equal(got, prefixes) {
		t.Fatalf("received %v, %v", got, err)
	}
	system.routes = []Route{existing}
	if err := r.Install(ctx, "utun4", prefixes); !errors.As(err, &conflict) {
		t.Fatalf("late conflict = %v", err)
	}
	if _, err := os.Stat(journal); !errors.Is(err, os.ErrNotExist) || len(system.installs) != 0 {
		t.Fatal("wrote journal or changed conflicting routes")
	}
}

func TestAdminOnlyChangesOwnedRoutes(t *testing.T) {
	ctx := t.Context()
	prefixes := testPrefixes()
	r, system, journal := newFakeRoutes(t, nil)
	parent, helper := net.Pipe()
	server := make(chan error, 1)
	go func() {
		defer helper.Close()
		server <- serveAdminRoutes(helper, system, "utun5", prefixes)
	}()
	defer parent.Close()
	a := newAdminRoutes(system, parent, "utun5", prefixes)
	r.backend = a
	for _, bad := range []Route{
		{Interface: "en0", Prefix: prefixes[0]},
		{Interface: "utun5", Prefix: netip.MustParsePrefix("0.0.0.0/0")},
		{Interface: "utun5", Prefix: prefixes[0], Gateway: netip.MustParseAddr("192.0.2.1")},
	} {
		if a.Install(ctx, bad) == nil || a.Remove(ctx, bad) == nil {
			t.Fatalf("accepted unauthorized route %v", bad)
		}
	}
	other := Route{Prefix: prefixes[0], Interface: "utun5"}
	system.routes = []Route{other}
	if a.Install(ctx, other) == nil || a.Remove(ctx, other) != nil || !slices.Equal(system.routes, []Route{other}) {
		t.Fatal("helper changed a preexisting route")
	}
	system.routes = nil
	system.onInstall = func(entry Route) {
		j, found, err := readRoutesJournal(journal)
		if err != nil || !found || !slices.Contains(j.Written, entry) {
			t.Errorf("no journal for %v", entry)
		}
	}
	if err := r.Install(ctx, "utun5", prefixes); err != nil {
		t.Fatal(err)
	}
	system.routes[0].Interface = "en0"
	if err := r.Remove(ctx); err != nil {
		t.Fatal(err)
	}
	parent.Close()
	if err := <-server; err != nil {
		t.Fatal(err)
	}
	if len(system.routes) != 1 || system.routes[0].Interface != "en0" || len(system.removes) != 1 {
		t.Fatalf("remaining routes %v, removes %v", system.routes, system.removes)
	}
}

func TestAdminRejectsInvalidPlansAndCommands(t *testing.T) {
	for _, plan := range []string{"[]", "null", "oops", `["::/64"]`, `["0.0.0.0/0"]`, `["192.0.2.19/24"]`} {
		var wire bytes.Buffer
		if err := writeAdminMessage(&wire, []byte(plan)); err != nil {
			t.Fatal(err)
		}
		if _, err := readAdminPlan(&wire); err == nil {
			t.Errorf("accepted %s", plan)
		}
	}
	if _, err := readAdminPlan(bytes.NewReader([]byte{255, 255, 255, 255})); err == nil {
		t.Fatal("accepted oversized input")
	}
	for _, request := range [][]byte{{3, 0, 0, 0, 0}, {1, 255, 255, 255, 255}, {1, 0}} {
		if serveAdminRoutes(bytes.NewBuffer(request), nil, "utun5", testPrefixes()) == nil {
			t.Errorf("accepted %v", request)
		}
	}
}

func TestAdminClosedConnectionAndCanceledRequest(t *testing.T) {
	parent, helper := net.Pipe()
	defer parent.Close()
	helper.Close()
	a := newAdminRoutes(nil, parent, "utun5", testPrefixes())
	entry := Route{Interface: "utun5", Prefix: testPrefixes()[0]}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := a.Install(ctx, entry); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel = %v", err)
	}
	if err := a.Install(t.Context(), entry); err == nil {
		t.Fatal("ignored closed channel")
	}
}
