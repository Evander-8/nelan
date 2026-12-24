package routing

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
)

func build500RuleProfiles() []Profile {
	profiles := make([]Profile, 4)
	for p := range profiles {
		profiles[p] = Profile{
			ID:     fmt.Sprintf("gateway-%d", p),
			Online: true,
		}
	}
	// Distribute 500 rules across the 4 profiles:
	// - 150 exact domains
	// - 100 wildcard domains
	// - 125 single-host IPv4 rules
	// - 125 IPv4 CIDR/range rules
	for i := range 150 {
		p := i % 4
		profiles[p].Resources = append(profiles[p].Resources, Resource{
			AppID:     fmt.Sprintf("exact-%d", i),
			Domain:    fmt.Sprintf("svc-%d.internal.corp.example.com", i),
			FirstPort: 1,
			LastPort:  65535,
			Protocol:  "all",
		})
	}
	for i := range 100 {
		p := i % 4
		profiles[p].Resources = append(profiles[p].Resources, Resource{
			AppID:     fmt.Sprintf("wild-%d", i),
			Domain:    fmt.Sprintf("*.dept%d.corp.example.com", i),
			FirstPort: 1,
			LastPort:  65535,
			Protocol:  "tcp",
		})
	}
	for i := range 125 {
		p := i % 4
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], 0x0A100000+uint32(i*4+1)) // 10.16.x.y
		ip := netip.AddrFrom4(b)
		profiles[p].Resources = append(profiles[p].Resources, Resource{
			AppID:     fmt.Sprintf("ip4-exact-%d", i),
			First:     ip,
			Last:      ip,
			FirstPort: 1,
			LastPort:  65535,
			Protocol:  "all",
		})
	}
	for i := range 125 {
		p := i % 4
		var fb, lb [4]byte
		base := 0xAC100000 + uint32(i*256) // 172.16.i.0 - 172.16.i.255
		binary.BigEndian.PutUint32(fb[:], base)
		binary.BigEndian.PutUint32(lb[:], base+255)
		profiles[p].Resources = append(profiles[p].Resources, Resource{
			AppID:     fmt.Sprintf("ip4-range-%d", i),
			First:     netip.AddrFrom4(fb),
			Last:      netip.AddrFrom4(lb),
			FirstPort: 1,
			LastPort:  65535,
			Protocol:  "all",
		})
	}
	return profiles
}

func benchmarkSelectPair(b *testing.B, target Target) {
	profiles := build500RuleProfiles()
	snap := NewSnapshot(profiles, nil)

	wantID, wantErr := naiveSelect(profiles, nil, target)
	gotID, gotErr := snap.Select(target)
	if gotID != wantID || (gotErr == nil) != (wantErr == nil) {
		b.Fatalf("parity mismatch: got (%q, %v), want (%q, %v)", gotID, gotErr, wantID, wantErr)
	}

	b.Run("Naive", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _ = naiveSelect(profiles, nil, target)
		}
	})
	b.Run("Indexed", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _ = snap.Select(target)
		}
	})
}

func BenchmarkSelect500RulesExactDomain(b *testing.B) {
	benchmarkSelectPair(b, Target{Host: "svc-147.internal.corp.example.com", Port: 443, Network: "tcp"})
}

func BenchmarkSelect500RulesWildcard(b *testing.B) {
	benchmarkSelectPair(b, Target{Host: "api.v2.dept97.corp.example.com", Port: 443, Network: "tcp"})
}

func BenchmarkSelect500RulesIPv4Exact(b *testing.B) {
	// 10.16.1.241 -> i=124 (last exact IPv4 rule)
	var ip4 [4]byte
	binary.BigEndian.PutUint32(ip4[:], 0x0A100000+uint32(124*4+1))
	benchmarkSelectPair(b, Target{Host: netip.AddrFrom4(ip4).String(), Port: 443, Network: "tcp"})
}

func BenchmarkSelect500RulesIPv4Range(b *testing.B) {
	benchmarkSelectPair(b, Target{Host: "172.16.120.42", Port: 443, Network: "tcp"})
}

func BenchmarkSelect500RulesMiss(b *testing.B) {
	benchmarkSelectPair(b, Target{Host: "public.unmatched.example.org", Port: 443, Network: "tcp"})
}
