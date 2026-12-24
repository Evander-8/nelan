package platform

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"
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
	plan, err := r.prepareAdminPlan(ctx, append([]netip.Prefix{netip.MustParsePrefix("10.9.8.7/8")}, prefixes...))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(plan.prefixes, prefixes) {
		t.Fatalf("noncanonical helper index: %v", plan.prefixes)
	}
	var wire bytes.Buffer
	if err := writeAdminMessage(&wire, plan.wire); err != nil {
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

func TestAdminPreflightCanRecoverAfterPreviousHelperExits(t *testing.T) {
	ctx := t.Context()
	prefixes := testPrefixes()
	r, system, journal := newFakeRoutes(t, nil)
	if err := r.Install(ctx, "utun3", prefixes); err != nil {
		t.Fatal(err)
	}
	system.failRemove = map[string]error{prefixes[0].String(): errUTUNCleanupPending}
	reopened, err := openRoutes(journal, system)
	if err != nil || reopened == nil {
		t.Fatalf("TUN unavailable for the rest of this run: %v", err)
	}
	if _, err := reopened.prepareAdminPlan(ctx, prefixes); !errors.Is(err, errUTUNCleanupPending) {
		t.Fatalf("started new helper before cleanup: %v", err)
	}
	if _, err := os.Stat(journal); err != nil || len(system.routes) != len(prefixes) {
		t.Fatal("lost journal or modified live routes before cleanup")
	}
	// The original utun closed. Another process now owns one of the prefixes.
	other := Route{Prefix: prefixes[0], Interface: "en0"}
	system.routes = []Route{other}
	var conflict *RouteConflictError
	if _, err := reopened.prepareAdminPlan(ctx, prefixes); !errors.As(err, &conflict) || !slices.Equal(conflict.Remaining, prefixes[1:]) {
		t.Fatalf("new route conflict = %v", err)
	}
	journalGone(t, journal)
	if _, err := reopened.prepareAdminPlan(ctx, conflict.Remaining); err != nil || !slices.Equal(system.routes, []Route{other}) {
		t.Fatalf("preflight after cleanup = %v, routes = %v", err, system.routes)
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

type delayedAdminInstall struct{ *fakeRoutesBackend }

func (b delayedAdminInstall) Install(ctx context.Context, route Route) error {
	if err := b.fakeRoutesBackend.Install(ctx, route); err != nil {
		return err
	}
	return context.DeadlineExceeded
}

func TestAdminInstallTimeoutKeepsOwnershipForRollback(t *testing.T) {
	system := delayedAdminInstall{&fakeRoutesBackend{}}
	entry := Route{Prefix: testPrefixes()[0], Interface: "utun5"}
	written := make(map[netip.Prefix]bool)
	if err := applyAdminRoute(t.Context(), system, written, addRoute, entry); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("install = %v", err)
	}
	if err := applyAdminRoute(t.Context(), system, written, addRoute, entry); err != nil || len(system.installs) != 1 {
		t.Fatalf("retry = %v, %d writes", err, len(system.installs))
	}
	if err := applyAdminRoute(t.Context(), system, written, delRoute, entry); err != nil || len(system.routes) != 0 {
		t.Fatalf("rollback = %v, remaining = %v", err, system.routes)
	}
}

func TestAdminCleanupOnParentExit(t *testing.T) {
	for _, brokenReply := range []bool{false, true} {
		prefixes := testPrefixes()
		backend := &fakeRoutesBackend{}
		parent, helper := net.Pipe()
		defer parent.Close()
		done := make(chan error, 1)
		go func() {
			defer helper.Close()
			done <- serveAdminRoutes(helper, backend, "utun4", prefixes)
		}()
		if _, err := parent.Write([]byte{addRoute, 0, 0, 0, 0}); err != nil {
			t.Fatal(err)
		}
		if !brokenReply {
			if _, err := readAdminMessage(parent, maxReplySize); err != nil {
				t.Fatal(err)
			}
			backend.routes[0].Interface = "en0"
			if _, err := parent.Write([]byte{addRoute, 0, 0, 0, 1}); err != nil {
				t.Fatal(err)
			}
			if _, err := readAdminMessage(parent, maxReplySize); err != nil {
				t.Fatal(err)
			}
		}
		parent.Close()
		err := <-done
		if brokenReply && !errors.Is(err, io.ErrClosedPipe) || !brokenReply && err != nil {
			t.Fatalf("unexpected exit error: %v", err)
		}
		if len(backend.removes) != 1 || backend.removes[0].Interface != "utun4" {
			t.Fatalf("cleanup = %v", backend.removes)
		}
		if brokenReply && len(backend.routes) != 0 || !brokenReply && (len(backend.routes) != 1 || backend.routes[0].Interface != "en0") {
			t.Fatalf("unexpected remaining routes: %v", backend.routes)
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

func TestAdminLossWhileIdleRestoresLocalBackend(t *testing.T) {
	r, system, _ := newFakeRoutes(t, nil)
	parent, helper := net.Pipe()
	defer parent.Close()
	a := newAdminRoutes(system, parent, "utun5", testPrefixes())
	r.backend = a
	helper.Close()
	select {
	case <-a.done:
	case <-time.After(time.Second):
		t.Fatal("helper exit was not detected until the next write")
	}
	r.detachAdmin(a)
	if r.backend != system {
		t.Fatal("lost the local backend after helper exit")
	}
	// A delayed close from a previous session must not detach a new one.
	next, peer := net.Pipe()
	defer peer.Close()
	b := newAdminRoutes(system, next, "utun6", testPrefixes())
	r.backend = b
	defer r.detachAdmin(b)
	r.detachAdmin(a)
	if r.backend != b {
		t.Fatal("stale close detached the current session")
	}
}

func TestAdminCancellationClosesBlockedIO(t *testing.T) {
	for _, acceptWrite := range []bool{false, true} {
		parent, helper := net.Pipe()
		defer helper.Close()
		a := newAdminRoutes(nil, parent, "utun5", testPrefixes())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		entered := make(chan struct{})
		result := make(chan error, 1)
		go func() {
			close(entered)
			result <- a.Install(ctx, Route{Interface: "utun5", Prefix: testPrefixes()[0]})
		}()
		<-entered
		if acceptWrite {
			if _, err := io.ReadFull(helper, make([]byte, 5)); err != nil {
				t.Fatal(err)
			}
		}
		cancel()
		select {
		case err := <-result:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("cancellation = %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("stalled route update did not honor cancellation")
		}
		parent.Close()
		<-a.done
	}
}
