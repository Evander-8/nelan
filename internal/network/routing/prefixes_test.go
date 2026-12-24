package routing

import (
	"net/netip"
	"slices"
	"testing"
)

func TestIPv4RoutesFollowApplicationSwitches(t *testing.T) {
	snapshot := NewSnapshot([]Profile{{
		ID: "work", Online: true, Disabled: map[string]bool{"disabled": true}, Resources: []Resource{
			{AppID: "a", Protocol: "tcp", First: netip.MustParseAddr("192.0.2.1"), Last: netip.MustParseAddr("192.0.2.2")},
			{AppID: "b", Protocol: "all", First: netip.MustParseAddr("192.0.2.3"), Last: netip.MustParseAddr("192.0.2.7")},
			{AppID: "disabled", Protocol: "all", First: netip.MustParseAddr("192.0.2.8"), Last: netip.MustParseAddr("192.0.2.10")},
			{AppID: "udp", Protocol: "udp", First: netip.MustParseAddr("198.51.100.0"), Last: netip.MustParseAddr("198.51.100.255")},
			{AppID: "invalid", Protocol: "tcp", First: netip.MustParseAddr("203.0.113.1"), Last: netip.MustParseAddr("203.0.113.2"), FirstPort: 443, LastPort: 80},
		},
	}, {ID: "offline", Resources: []Resource{
		{AppID: "a", Protocol: "tcp", First: netip.MustParseAddr("203.0.113.0"), Last: netip.MustParseAddr("203.0.113.255")},
	}}}, nil)
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("192.0.2.2/31"), netip.MustParsePrefix("192.0.2.4/30")}
	if got := snapshot.IPv4Routes(); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
