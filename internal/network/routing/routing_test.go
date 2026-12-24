package routing

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
)

// naiveSelect is the exact pre-optimization O(P*R) reference implementation.
func naiveSelect(profiles []Profile, choices map[Target]string, target Target) (string, error) {
	var online []string
	var offline, disabled bool
	var chosenDisabled bool
	choice := choices[target]
	for _, profile := range profiles {
		for _, resource := range profile.Resources {
			if !resource.Matches(target) {
				continue
			}
			if profile.Disabled[resource.AppID] {
				disabled = true
				chosenDisabled = chosenDisabled || profile.ID == choice
				continue
			}
			if profile.ID == choice {
				if profile.Online {
					return choice, nil
				}
				return "", ErrOffline
			}
			if profile.Online {
				online = append(online, profile.ID)
			} else {
				offline = true
			}
			break
		}
	}
	if choice != "" {
		if chosenDisabled {
			return "", ErrDisabled
		}
		return "", ErrOffline
	}
	switch len(online) {
	case 0:
		if offline {
			return "", ErrOffline
		}
		if disabled {
			return "", ErrDisabled
		}
		return "", ErrUnmatched
	case 1:
		return online[0], nil
	default:
		return "", &Conflict{Target: target, Candidates: online}
	}
}

func assertSelectParity(t *testing.T, name string, profiles []Profile, choices map[Target]string, targets []Target) {
	t.Helper()
	snap := NewSnapshot(profiles, choices)
	for _, target := range targets {
		wantID, wantErr := naiveSelect(profiles, choices, target)
		gotID, gotErr := snap.Select(target)
		if gotID != wantID {
			t.Fatalf("%s (%+v): got ID %q, want %q (errs: got=%v want=%v)", name, target, gotID, wantID, gotErr, wantErr)
		}
		var wantConflict, gotConflict *Conflict
		if errors.As(wantErr, &wantConflict) {
			if !errors.As(gotErr, &gotConflict) {
				t.Fatalf("%s (%+v): got err %v, want Conflict(%v)", name, target, gotErr, wantConflict.Candidates)
			}
			if gotConflict.Target != wantConflict.Target || !slices.Equal(gotConflict.Candidates, wantConflict.Candidates) {
				t.Fatalf("%s (%+v): got conflict %+v, want %+v", name, target, gotConflict, wantConflict)
			}
			continue
		}
		if !errors.Is(gotErr, wantErr) {
			t.Fatalf("%s (%+v): got err %v, want %v", name, target, gotErr, wantErr)
		}
	}
}

func TestSelectParityEdgeCases(t *testing.T) {
	ip := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	tcp := func(host string, port uint16) Target { return Target{Host: host, Port: port, Network: "tcp"} }
	udp := func(host string, port uint16) Target { return Target{Host: host, Port: port, Network: "udp"} }

	// 1. Empty snapshot
	assertSelectParity(t, "empty-no-choice", nil, nil, []Target{
		tcp("example.com", 443),
		tcp("192.0.2.1", 80),
	})
	assertSelectParity(t, "empty-with-choice", nil, map[Target]string{
		tcp("example.com", 443): "p1",
	}, []Target{
		tcp("example.com", 443),
		tcp("other.com", 443),
	})

	// 2. Exact domains, wildcards, catch-all, normalization, and trailing dot rules
	domainProfiles := []Profile{
		{
			ID:     "p1",
			Online: true,
			Disabled: map[string]bool{
				"dis_exact": true,
				"dis_wild":  true,
			},
			Resources: []Resource{
				{AppID: "exact", Domain: "API.Internal.Test.", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
				{AppID: "dis_exact", Domain: "blocked.test", FirstPort: 1, LastPort: 65535, Protocol: "all"},
				{AppID: "wild", Domain: "*.Corp.Test", FirstPort: 80, LastPort: 443, Protocol: "tcp"},
				{AppID: "dis_wild", Domain: "*.disabled.test", FirstPort: 1, LastPort: 65535, Protocol: "all"},
				{AppID: "empty_wild", Domain: "*.", FirstPort: 1, LastPort: 65535, Protocol: "all"},
				{AppID: "dot_only", Domain: ".", FirstPort: 1, LastPort: 65535, Protocol: "all"},
			},
		},
		{
			ID:     "p2",
			Online: true,
			Resources: []Resource{
				{AppID: "shared_wild", Domain: "*.corp.test", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
				{AppID: "sub_wild", Domain: "*.sub.corp.test", FirstPort: 8080, LastPort: 8080, Protocol: "udp"},
				{AppID: "multi_same_p2", Domain: "a.b.sub.corp.test", FirstPort: 8080, LastPort: 8080, Protocol: "udp"},
				{AppID: "shared_blocked", Domain: "blocked.test", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
			},
		},
		{
			ID:     "p3",
			Online: false,
			Resources: []Resource{
				{AppID: "off_exact", Domain: "offline.test", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
				{AppID: "off_shared_dis", Domain: "blocked.test", FirstPort: 80, LastPort: 80, Protocol: "tcp"},
			},
		},
	}

	assertSelectParity(t, "domains-no-choices", domainProfiles, nil, []Target{
		tcp("api.internal.test", 443),      // exact match p1 (uppercase/trailing dot normalized in snapshot)
		tcp("api.internal.test", 80),       // port mismatch
		udp("api.internal.test", 443),      // proto mismatch
		tcp("blocked.test", 443),           // disabled in p1, enabled in p2 -> p2
		tcp("blocked.test", 80),            // disabled in p1, enabled offline in p3 -> ErrOffline
		tcp("blocked.test", 8080),          // disabled in p1 only -> ErrDisabled
		tcp("corp.test", 443),              // bare domain must NOT match *.corp.test
		tcp("a.corp.test", 443),            // conflict: p1 + p2
		tcp("a.corp.test", 80),             // p1 only (p2 is 443..443)
		tcp("x.y.corp.test", 443),          // multi-level subdomain conflict: p1 + p2
		udp("x.sub.corp.test", 8080),       // p2 only
		udp("a.b.sub.corp.test", 8080),     // matches both sub_wild and multi_same_p2 in p2 -> deduplicated to p2 (no self-conflict!)
		tcp("x.disabled.test", 443),        // disabled wildcard -> ErrDisabled
		tcp("disabled.test", 443),          // bare domain doesn't match *.disabled.test -> ErrUnmatched
		tcp("offline.test", 443),           // offline -> ErrOffline
		tcp("192.0.2.1", 443),              // IP must not match domain rules
		tcp("unknown.test", 443),           // unmatched
		tcp("", 443),                       // empty host matches dot_only
		tcp("anything.empty", 443),         // must not match "*."
	})

	// 3. Choices + disabled + offline + conflict resolution
	assertSelectParity(t, "domains-with-choices", domainProfiles, map[Target]string{
		tcp("a.corp.test", 443):     "p2",      // resolves conflict to p2
		tcp("blocked.test", 443):    "p1",      // chosen profile has only disabled match -> ErrDisabled
		tcp("blocked.test", 8080):   "p2",      // chosen profile has no match at all -> ErrOffline
		tcp("offline.test", 443):    "p3",      // chosen profile is offline -> ErrOffline
		tcp("api.internal.test", 1): "missing", // chosen profile not in snapshot -> ErrOffline
	}, []Target{
		tcp("a.corp.test", 443),
		tcp("blocked.test", 443),
		tcp("blocked.test", 8080),
		tcp("offline.test", 443),
		tcp("api.internal.test", 1),
	})

	// 4. Catch-all "*" + disabled + enabled in same profile
	catchAllProfiles := []Profile{
		{
			ID:     "c1",
			Online: true,
			Disabled: map[string]bool{
				"d1": true,
			},
			Resources: []Resource{
				{AppID: "d1", Domain: "special.test", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
				{AppID: "e1", Domain: "*", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
			},
		},
		{
			ID:     "c2",
			Online: true,
			Resources: []Resource{
				{AppID: "e2", Domain: "*", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
			},
		},
	}
	assertSelectParity(t, "catch-all", catchAllProfiles, map[Target]string{
		tcp("special.test", 443): "c1", // c1 has disabled d1 BEFORE enabled e1 -> c1 wins!
	}, []Target{
		tcp("special.test", 443),
		tcp("other.test", 443),
		tcp("10.0.0.1", 443), // IP target must NOT match "*" domain rule!
		udp("other.test", 443),
	})

	// 5. IPv4 exact, overlapping ranges, mapped IPv6, boundaries, and IPv6 ranges
	ipProfiles := []Profile{
		{
			ID:     "ip1",
			Online: true,
			Disabled: map[string]bool{
				"dis_ip": true,
			},
			Resources: []Resource{
				{AppID: "single", First: ip("10.0.0.1"), Last: ip("10.0.0.1"), FirstPort: 1, LastPort: 65535, Protocol: "all"},
				{AppID: "range_wide", First: ip("10.0.0.0"), Last: ip("10.0.255.255"), FirstPort: 80, LastPort: 80, Protocol: "tcp"},
				{AppID: "range_mid", First: ip("10.0.5.0"), Last: ip("10.0.5.255"), FirstPort: 443, LastPort: 443, Protocol: "tcp"},
				{AppID: "dis_ip", First: ip("192.168.1.10"), Last: ip("192.168.1.20"), FirstPort: 1, LastPort: 65535, Protocol: "all"},
				{AppID: "mapped_v4", First: ip("::ffff:172.16.0.1"), Last: ip("::ffff:172.16.0.10"), FirstPort: 22, LastPort: 22, Protocol: "tcp"},
				{AppID: "v6_range", First: ip("2001:db8::1"), Last: ip("2001:db8::ff"), FirstPort: 443, LastPort: 443, Protocol: "all"},
				{AppID: "invalid_order", First: ip("10.1.0.10"), Last: ip("10.1.0.1"), FirstPort: 1, LastPort: 65535, Protocol: "all"},
				{AppID: "invalid_port", First: ip("10.1.0.1"), Last: ip("10.1.0.10"), FirstPort: 500, LastPort: 100, Protocol: "all"},
				{AppID: "mixed_family", First: ip("10.2.0.1"), Last: ip("2001:db8::1"), FirstPort: 1, LastPort: 65535, Protocol: "all"},
			},
		},
		{
			ID:     "ip2",
			Online: true,
			Resources: []Resource{
				{AppID: "overlap", First: ip("10.0.5.100"), Last: ip("10.0.5.100"), FirstPort: 443, LastPort: 443, Protocol: "tcp"},
				{AppID: "range2", First: ip("10.0.1.0"), Last: ip("10.0.10.255"), FirstPort: 80, LastPort: 80, Protocol: "tcp"},
				{AppID: "v6_overlap", First: ip("2001:db8::10"), Last: ip("2001:db8::20"), FirstPort: 443, LastPort: 443, Protocol: "udp"},
			},
		},
		{
			ID:     "ip3",
			Online: false,
			Resources: []Resource{
				{AppID: "off_range", First: ip("192.168.1.15"), Last: ip("192.168.1.25"), FirstPort: 443, LastPort: 443, Protocol: "tcp"},
			},
		},
	}
	assertSelectParity(t, "ips-and-ranges", ipProfiles, map[Target]string{
		tcp("10.0.5.100", 443): "ip1",
	}, []Target{
		tcp("10.0.0.0", 80),
		tcp("10.0.0.1", 80),
		udp("10.0.0.1", 9999),
		tcp("10.0.5.1", 80),        // conflict ip1 (range_wide) + ip2 (range2)
		tcp("10.0.5.1", 443),       // ip1 (range_mid) only
		tcp("10.0.5.100", 443),     // resolved by choice -> ip1
		tcp("10.0.5.101", 443),     // ip1 only
		tcp("10.0.255.255", 80),    // boundary end of range_wide
		tcp("10.1.0.0", 80),        // outside
		tcp("10.1.0.5", 200),       // invalid_order / invalid_port must not match
		tcp("10.2.0.1", 80),        // mixed_family must not match
		tcp("192.168.1.10", 443),   // disabled in ip1 only
		tcp("192.168.1.15", 443),   // disabled in ip1, offline enabled in ip3 -> ErrOffline
		tcp("192.168.1.25", 443),   // offline in ip3
		tcp("172.16.0.5", 22),      // mapped_v4 unmapped
		tcp("::ffff:172.16.0.5", 22),
		tcp("2001:db8::1", 443),
		tcp("2001:db8::15", 443),   // ip1 only (ip2 is udp)
		udp("2001:db8::15", 443),   // conflict ip1 + ip2
		tcp("2001:db8::100", 443),  // outside v6 range
		tcp("not-an-ip.10.0.0.1", 80),
	})

	// 6. More than 64 profiles (tests extraOnline / bitset overflow path)
	manyProfiles := make([]Profile, 75)
	for i := range manyProfiles {
		manyProfiles[i] = Profile{
			ID:     fmt.Sprintf("p%02d", i),
			Online: i == 3 || i == 68 || i == 72,
			Resources: []Resource{
				{AppID: "a", Domain: "shared-many.test", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
				{AppID: "only70", Domain: "only70.test", FirstPort: 80, LastPort: 80, Protocol: "tcp"},
				{AppID: "dis71", Domain: "dis71.test", FirstPort: 80, LastPort: 80, Protocol: "tcp"},
			},
			Disabled: map[string]bool{"dis71": i == 71},
		}
		if i == 72 {
			manyProfiles[i].Resources = append(manyProfiles[i].Resources, Resource{
				AppID: "unique72", Domain: "unique72.test", FirstPort: 443, LastPort: 443, Protocol: "tcp",
			})
		}
	}
	assertSelectParity(t, "over-64-profiles", manyProfiles, map[Target]string{
		tcp("shared-many.test", 443): "p68",
	}, []Target{
		tcp("shared-many.test", 443),
		tcp("only70.test", 80),
		tcp("dis71.test", 80),
		tcp("unique72.test", 443),
		tcp("miss.test", 443),
	})
	// Without choice -> conflict of p03, p68, p72 in order
	assertSelectParity(t, "over-64-profiles-conflict", manyProfiles, nil, []Target{
		tcp("shared-many.test", 443),
	})

	// 7. Duplicate profile IDs (pathological edge case)
	dupProfiles := []Profile{
		{ID: "dup", Online: false, Disabled: map[string]bool{"d": true}, Resources: []Resource{
			{AppID: "d", Domain: "dup.test", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		}},
		{ID: "dup", Online: true, Resources: []Resource{
			{AppID: "e", Domain: "dup.test", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		}},
	}
	assertSelectParity(t, "duplicate-profile-ids", dupProfiles, map[Target]string{
		tcp("dup.test", 443): "dup",
	}, []Target{
		tcp("dup.test", 443),
	})
}
