package routing

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
	"slices"
)

// IPv4Routes returns the smallest CIDR cover of the enabled IPv4 TCP resources.
func (s *Snapshot) IPv4Routes() []netip.Prefix {
	type interval struct{ first, last uint64 }
	var ranges []interval
	for _, profile := range s.profiles {
		if !profile.Online {
			continue
		}
		for _, resource := range profile.Resources {
			if profile.Disabled[resource.AppID] || resource.Domain != "" || resource.FirstPort > resource.LastPort ||
				(resource.Protocol != "tcp" && resource.Protocol != "all") {
				continue
			}
			first, last := resource.First.Unmap(), resource.Last.Unmap()
			if !first.Is4() || !last.Is4() || first.Compare(last) > 0 {
				continue
			}
			firstBytes, lastBytes := first.As4(), last.As4()
			ranges = append(ranges, interval{uint64(binary.BigEndian.Uint32(firstBytes[:])), uint64(binary.BigEndian.Uint32(lastBytes[:]))})
		}
	}
	slices.SortFunc(ranges, func(a, b interval) int {
		switch {
		case a.first < b.first:
			return -1
		case a.first > b.first:
			return 1
		default:
			return 0
		}
	})
	var prefixes []netip.Prefix
	for i := 0; i < len(ranges); {
		current := ranges[i]
		i++
		for i < len(ranges) && ranges[i].first <= current.last+1 {
			current.last = max(current.last, ranges[i].last)
			i++
		}
		for address := current.first; address <= current.last; {
			trailing := bits.TrailingZeros32(uint32(address))
			width := min(trailing, bits.Len64(current.last-address+1)-1)
			var ip [4]byte
			binary.BigEndian.PutUint32(ip[:], uint32(address))
			prefixes = append(prefixes, netip.PrefixFrom(netip.AddrFrom4(ip), 32-width))
			address += 1 << width
		}
	}
	return prefixes
}
