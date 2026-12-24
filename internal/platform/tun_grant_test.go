package platform

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestTUNGrantMatchesOnlyApprovedRouteSet(t *testing.T) {
	approved := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.4/32")}
	grant, err := tunGrant(approved)
	if err != nil || !validTUNGrant(grant) {
		t.Fatalf("invalid grant %q: %v", grant, err)
	}
	reversed := slices.Clone(approved)
	slices.Reverse(reversed)
	if checkTUNGrant(grant, reversed) != nil || !slices.IsSortedFunc(approved, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) }) {
		t.Fatal("reordering changed the grant or mutated the input")
	}
	for _, changed := range [][]netip.Prefix{
		nil, approved[:1], {approved[0], approved[0]},
		{approved[0], netip.MustParsePrefix("198.51.100.0/24")},
		{approved[0], netip.MustParsePrefix("198.51.100.5/32")},
	} {
		if checkTUNGrant(grant, changed) == nil {
			t.Fatalf("expanded or changed grant to %v", changed)
		}
	}
	for _, invalid := range []string{"", grant[:63], strings.Repeat("Z", 64), "<string>" + grant} {
		if validTUNGrant(invalid) {
			t.Fatalf("accepted malformed grant %q", invalid)
		}
	}
}

func TestTUNGrantBounds(t *testing.T) {
	for _, invalid := range []string{"::/64", "0.0.0.0/0", "192.0.2.1/24", "240.0.0.0/5"} {
		if _, err := tunGrant([]netip.Prefix{netip.MustParsePrefix(invalid)}); err == nil {
			t.Errorf("reusable grant accepted %s", invalid)
		}
	}
	prefixes := []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 6)}
	if _, err := tunGrant(prefixes); err != nil {
		t.Fatal(err)
	}
	if _, err := tunGrant(append(prefixes, netip.MustParsePrefix("192.0.2.1/32"))); err == nil {
		t.Fatal("combined networks exceeded the grant limit")
	}
}
