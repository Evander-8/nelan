package routing

import (
	"encoding/binary"
	"errors"
	"maps"
	"math/bits"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

var (
	ErrUnmatched = errors.New("目标未匹配任何接入点")
	ErrDisabled  = errors.New("目标应用已停用")
	ErrOffline   = errors.New("目标接入点未连接")
)

type Resource struct {
	AppID               string
	AppName             string
	First, Last         netip.Addr
	Domain              string
	FirstPort, LastPort uint16
	Protocol            string
}

type Target struct {
	Host    string
	Port    uint16
	Network string
}

func ParseTarget(network, address string) (Target, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return Target{}, errors.New("目标地址无效")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return Target{}, errors.New("目标端口无效")
	}
	host = normalize(host)
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		host = ip.Unmap().String()
	} else if host == "" || strings.ContainsAny(host, ":/%?#@[]\\ \t\r\n\x00") {
		return Target{}, errors.New("目标主机名无效")
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
		network = "tcp"
	case "udp", "udp4", "udp6":
		network = "udp"
	default:
		return Target{}, errors.New("目标协议不受支持")
	}
	return Target{Host: host, Port: uint16(port), Network: network}, nil
}

func (target Target) Address() string {
	return net.JoinHostPort(target.Host, strconv.Itoa(int(target.Port)))
}

func normalize(host string) string { return strings.TrimSuffix(strings.ToLower(host), ".") }

func (r Resource) Matches(target Target) bool {
	if (r.Protocol != "all" && r.Protocol != target.Network) || target.Port < r.FirstPort || target.Port > r.LastPort {
		return false
	}
	ip, err := netip.ParseAddr(target.Host)
	if r.Domain != "" {
		if err == nil {
			return false
		}
		domain := normalize(r.Domain)
		if domain == "*" {
			return true
		}
		if suffix, wildcard := strings.CutPrefix(domain, "*."); wildcard {
			return suffix != "" && strings.HasSuffix(target.Host, "."+suffix)
		}
		return domain == target.Host
	}
	if err != nil || !r.First.IsValid() || !r.Last.IsValid() {
		return false
	}
	ip, first, last := ip.Unmap(), r.First.Unmap(), r.Last.Unmap()
	return first.BitLen() == ip.BitLen() && last.BitLen() == ip.BitLen() && first.Compare(ip) <= 0 && last.Compare(ip) >= 0
}

type Profile struct {
	ID        string
	Online    bool
	Resources []Resource
	Disabled  map[string]bool
}

const (
	protoTCP   uint8 = 1 << 0
	protoUDP   uint8 = 1 << 1
	protoOther uint8 = 1 << 2
	protoAll   uint8 = protoTCP | protoUDP | protoOther
)

type compiledRule struct {
	profileIdx int
	firstPort  uint16
	lastPort   uint16
	protoMask  uint8
	disabled   bool
}

type compiledIPv4Range struct {
	first uint32
	last  uint32
	rule  compiledRule
}

type compiledIPv6Range struct {
	firstHi, firstLo uint64
	lastHi, lastLo   uint64
	rule             compiledRule
}

type compiledCustomResource struct {
	profileIdx int
	disabled   bool
	resource   Resource
}

type Snapshot struct {
	profiles         []Profile
	choices          map[Target]string
	onlineMask       uint64
	extraOnline      []uint64
	profileIdx       map[string]int
	uniqueIDs        bool
	exactDomains     map[string][]compiledRule
	wildcardSuffixes map[string][]compiledRule
	catchAllDomains  []compiledRule
	exactIPv4        map[uint32][]compiledRule
	rangeIPv4        []compiledIPv4Range
	prefixMaxLast    []uint32
	ipv6Rules        []compiledIPv6Range
	customProtoRules []compiledCustomResource
}

type Conflict struct {
	Target     Target
	Candidates []string
}

func (*Conflict) Error() string { return "目标匹配多个接入点，请选择归属" }

func NewSnapshot(profiles []Profile, choices map[Target]string) *Snapshot {
	profiles = slices.Clone(profiles)
	for i := range profiles {
		profiles[i].Resources = slices.Clone(profiles[i].Resources)
		profiles[i].Disabled = maps.Clone(profiles[i].Disabled)
	}
	s := &Snapshot{
		profiles:   profiles,
		choices:    maps.Clone(choices),
		profileIdx: make(map[string]int, len(profiles)),
		uniqueIDs:  true,
	}
	if len(profiles) > 64 {
		s.extraOnline = make([]uint64, (len(profiles)-64+63)/64)
	}
	for i, profile := range profiles {
		if _, exists := s.profileIdx[profile.ID]; exists {
			s.uniqueIDs = false
		} else {
			s.profileIdx[profile.ID] = i
		}
		if profile.Online {
			if i < 64 {
				s.onlineMask |= uint64(1) << i
			} else {
				s.extraOnline[(i-64)>>6] |= uint64(1) << (uint(i-64) & 63)
			}
		}
		for _, r := range profile.Resources {
			disabled := profile.Disabled[r.AppID]
			var protoMask uint8
			switch r.Protocol {
			case "tcp":
				protoMask = protoTCP
			case "udp":
				protoMask = protoUDP
			case "all":
				protoMask = protoAll
			default:
				s.customProtoRules = append(s.customProtoRules, compiledCustomResource{
					profileIdx: i,
					disabled:   disabled,
					resource:   r,
				})
				continue
			}
			if r.FirstPort > r.LastPort {
				continue
			}
			rule := compiledRule{
				profileIdx: i,
				firstPort:  r.FirstPort,
				lastPort:   r.LastPort,
				protoMask:  protoMask,
				disabled:   disabled,
			}
			if r.Domain != "" {
				domain := normalize(r.Domain)
				if domain == "*" {
					s.catchAllDomains = append(s.catchAllDomains, rule)
					continue
				}
				if suffix, wildcard := strings.CutPrefix(domain, "*."); wildcard {
					if suffix == "" {
						continue
					}
					if s.wildcardSuffixes == nil {
						s.wildcardSuffixes = make(map[string][]compiledRule)
					}
					s.wildcardSuffixes[suffix] = append(s.wildcardSuffixes[suffix], rule)
					continue
				}
				if s.exactDomains == nil {
					s.exactDomains = make(map[string][]compiledRule)
				}
				s.exactDomains[domain] = append(s.exactDomains[domain], rule)
				continue
			}
			if !r.First.IsValid() || !r.Last.IsValid() {
				continue
			}
			first, last := r.First.Unmap(), r.Last.Unmap()
			if first.BitLen() != last.BitLen() || first.Compare(last) > 0 {
				continue
			}
			if first.Is4() {
				fb, lb := first.As4(), last.As4()
				f32 := binary.BigEndian.Uint32(fb[:])
				l32 := binary.BigEndian.Uint32(lb[:])
				if f32 == l32 {
					if s.exactIPv4 == nil {
						s.exactIPv4 = make(map[uint32][]compiledRule)
					}
					s.exactIPv4[f32] = append(s.exactIPv4[f32], rule)
				} else {
					s.rangeIPv4 = append(s.rangeIPv4, compiledIPv4Range{first: f32, last: l32, rule: rule})
				}
				continue
			}
			fb, lb := first.As16(), last.As16()
			s.ipv6Rules = append(s.ipv6Rules, compiledIPv6Range{
				firstHi: binary.BigEndian.Uint64(fb[:8]),
				firstLo: binary.BigEndian.Uint64(fb[8:]),
				lastHi:  binary.BigEndian.Uint64(lb[:8]),
				lastLo:  binary.BigEndian.Uint64(lb[8:]),
				rule:    rule,
			})
		}
	}
	if len(s.rangeIPv4) > 0 {
		slices.SortFunc(s.rangeIPv4, func(a, b compiledIPv4Range) int {
			if a.first < b.first {
				return -1
			}
			if a.first > b.first {
				return 1
			}
			if a.last < b.last {
				return -1
			}
			if a.last > b.last {
				return 1
			}
			return 0
		})
		s.prefixMaxLast = make([]uint32, len(s.rangeIPv4))
		maxLast := s.rangeIPv4[0].last
		s.prefixMaxLast[0] = maxLast
		for i := 1; i < len(s.rangeIPv4); i++ {
			if s.rangeIPv4[i].last > maxLast {
				maxLast = s.rangeIPv4[i].last
			}
			s.prefixMaxLast[i] = maxLast
		}
	}
	return s
}

type matchAccumulator struct {
	enabled  uint64
	disabled uint64
	extraEn  []uint64
	extraDis []uint64
}

func (m *matchAccumulator) add(profileIdx int, disabled bool) {
	if profileIdx < 64 {
		bit := uint64(1) << profileIdx
		if disabled {
			m.disabled |= bit
		} else {
			m.enabled |= bit
		}
		return
	}
	word := (profileIdx - 64) >> 6
	bit := uint64(1) << (uint(profileIdx-64) & 63)
	if disabled {
		m.extraDis[word] |= bit
	} else {
		m.extraEn[word] |= bit
	}
}

func (m *matchAccumulator) hasEnabled(profileIdx int) bool {
	if profileIdx < 64 {
		return (m.enabled & (uint64(1) << profileIdx)) != 0
	}
	return (m.extraEn[(profileIdx-64)>>6] & (uint64(1) << (uint(profileIdx-64) & 63))) != 0
}

func (m *matchAccumulator) hasDisabled(profileIdx int) bool {
	if profileIdx < 64 {
		return (m.disabled & (uint64(1) << profileIdx)) != 0
	}
	return (m.extraDis[(profileIdx-64)>>6] & (uint64(1) << (uint(profileIdx-64) & 63))) != 0
}

func applyRules(rules []compiledRule, port uint16, protoBit uint8, m *matchAccumulator) {
	for i := range rules {
		r := rules[i]
		if port < r.firstPort || port > r.lastPort || (r.protoMask&protoBit) == 0 {
			continue
		}
		m.add(r.profileIdx, r.disabled)
	}
}

// parseIPv4 parses a strict dotted-quad IPv4 literal without allocating.
func parseIPv4(s string) (uint32, bool) {
	if len(s) < 7 || len(s) > 15 {
		return 0, false
	}
	var out uint32
	for octet := range 4 {
		if len(s) == 0 {
			return 0, false
		}
		c := s[0]
		if c < '0' || c > '9' {
			return 0, false
		}
		if c == '0' {
			// Leading zeros are invalid in netip.ParseAddr.
			if octet < 3 {
				if len(s) < 2 || s[1] != '.' {
					return 0, false
				}
				s = s[2:]
			} else {
				if len(s) != 1 {
					return 0, false
				}
				s = ""
			}
			out <<= 8
			continue
		}
		val := uint32(c - '0')
		i := 1
		for i < len(s) && i < 3 && s[i] >= '0' && s[i] <= '9' {
			val = val*10 + uint32(s[i]-'0')
			i++
		}
		if val > 255 {
			return 0, false
		}
		if octet < 3 {
			if i >= len(s) || s[i] != '.' {
				return 0, false
			}
			s = s[i+1:]
		} else if i != len(s) {
			return 0, false
		}
		out = (out << 8) | val
	}
	return out, true
}

func compare128(aHi, aLo, bHi, bLo uint64) int {
	if aHi < bHi {
		return -1
	}
	if aHi > bHi {
		return 1
	}
	if aLo < bLo {
		return -1
	}
	if aLo > bLo {
		return 1
	}
	return 0
}

func (s *Snapshot) Select(target Target) (string, error) {
	var choice string
	if len(s.choices) > 0 {
		choice = s.choices[target]
	}
	if len(s.profiles) == 0 {
		if choice != "" {
			return "", ErrOffline
		}
		return "", ErrUnmatched
	}

	var protoBit uint8
	switch target.Network {
	case "tcp":
		protoBit = protoTCP
	case "udp":
		protoBit = protoUDP
	default:
		protoBit = protoOther
	}

	var m matchAccumulator
	if len(s.extraOnline) > 0 {
		buf := make([]uint64, 2*len(s.extraOnline))
		m.extraEn = buf[:len(s.extraOnline)]
		m.extraDis = buf[len(s.extraOnline):]
	}

	host := target.Host
	port := target.Port
	var isIP bool
	var isIPv4 bool
	var addr4 uint32
	var addr6Hi, addr6Lo uint64

	if strings.IndexByte(host, ':') >= 0 {
		if ip, err := netip.ParseAddr(host); err == nil {
			isIP = true
			ip = ip.Unmap()
			if ip.Is4() {
				isIPv4 = true
				b := ip.As4()
				addr4 = binary.BigEndian.Uint32(b[:])
			} else {
				b := ip.As16()
				addr6Hi = binary.BigEndian.Uint64(b[:8])
				addr6Lo = binary.BigEndian.Uint64(b[8:])
			}
		}
	} else if v4, ok := parseIPv4(host); ok {
		isIP = true
		isIPv4 = true
		addr4 = v4
	}

	if isIP {
		if isIPv4 {
			if len(s.exactIPv4) > 0 {
				if rules := s.exactIPv4[addr4]; len(rules) > 0 {
					applyRules(rules, port, protoBit, &m)
				}
			}
			if n := len(s.rangeIPv4); n > 0 && addr4 >= s.rangeIPv4[0].first && addr4 <= s.prefixMaxLast[n-1] {
				lo, hi := 0, n
				for lo < hi {
					mid := int(uint(lo+hi) >> 1)
					if s.rangeIPv4[mid].first <= addr4 {
						lo = mid + 1
					} else {
						hi = mid
					}
				}
				for i := lo - 1; i >= 0; i-- {
					if s.prefixMaxLast[i] < addr4 {
						break
					}
					r := &s.rangeIPv4[i]
					if addr4 <= r.last {
						rule := r.rule
						if port >= rule.firstPort && port <= rule.lastPort && (rule.protoMask&protoBit) != 0 {
							m.add(rule.profileIdx, rule.disabled)
						}
					}
				}
			}
		} else {
			for i := range s.ipv6Rules {
				r := &s.ipv6Rules[i]
				if port < r.rule.firstPort || port > r.rule.lastPort || (r.rule.protoMask&protoBit) == 0 {
					continue
				}
				if compare128(addr6Hi, addr6Lo, r.firstHi, r.firstLo) >= 0 && compare128(addr6Hi, addr6Lo, r.lastHi, r.lastLo) <= 0 {
					m.add(r.rule.profileIdx, r.rule.disabled)
				}
			}
		}
	} else {
		if len(s.exactDomains) > 0 {
			if rules := s.exactDomains[host]; len(rules) > 0 {
				applyRules(rules, port, protoBit, &m)
			}
		}
		if len(s.wildcardSuffixes) > 0 {
			for i := 0; i < len(host); i++ {
				if host[i] == '.' && i+1 < len(host) {
					if rules := s.wildcardSuffixes[host[i+1:]]; len(rules) > 0 {
						applyRules(rules, port, protoBit, &m)
					}
				}
			}
		}
		if len(s.catchAllDomains) > 0 {
			applyRules(s.catchAllDomains, port, protoBit, &m)
		}
	}

	if len(s.customProtoRules) > 0 {
		for i := range s.customProtoRules {
			cr := &s.customProtoRules[i]
			if cr.resource.Matches(target) {
				m.add(cr.profileIdx, cr.disabled)
			}
		}
	}

	if choice != "" {
		if s.uniqueIDs {
			if idx, ok := s.profileIdx[choice]; ok {
				if m.hasEnabled(idx) {
					if s.profiles[idx].Online {
						return choice, nil
					}
					return "", ErrOffline
				}
				if m.hasDisabled(idx) {
					return "", ErrDisabled
				}
			}
			return "", ErrOffline
		}
		chosenDisabled := false
		for i := range s.profiles {
			if s.profiles[i].ID != choice {
				continue
			}
			if m.hasEnabled(i) {
				if s.profiles[i].Online {
					return choice, nil
				}
				return "", ErrOffline
			}
			if m.hasDisabled(i) {
				chosenDisabled = true
			}
		}
		if chosenDisabled {
			return "", ErrDisabled
		}
		return "", ErrOffline
	}

	if len(s.extraOnline) == 0 {
		onlineBits := m.enabled & s.onlineMask
		switch bits.OnesCount64(onlineBits) {
		case 0:
			if m.enabled != 0 {
				return "", ErrOffline
			}
			if m.disabled != 0 {
				return "", ErrDisabled
			}
			return "", ErrUnmatched
		case 1:
			return s.profiles[bits.TrailingZeros64(onlineBits)].ID, nil
		default:
			candidates := make([]string, 0, bits.OnesCount64(onlineBits))
			for bitsLeft := onlineBits; bitsLeft != 0; bitsLeft &= bitsLeft - 1 {
				candidates = append(candidates, s.profiles[bits.TrailingZeros64(bitsLeft)].ID)
			}
			return "", &Conflict{Target: target, Candidates: candidates}
		}
	}

	totalOnline := bits.OnesCount64(m.enabled & s.onlineMask)
	anyEnabled := m.enabled != 0
	anyDisabled := m.disabled != 0
	for w := range s.extraOnline {
		totalOnline += bits.OnesCount64(m.extraEn[w] & s.extraOnline[w])
		anyEnabled = anyEnabled || m.extraEn[w] != 0
		anyDisabled = anyDisabled || m.extraDis[w] != 0
	}
	switch totalOnline {
	case 0:
		if anyEnabled {
			return "", ErrOffline
		}
		if anyDisabled {
			return "", ErrDisabled
		}
		return "", ErrUnmatched
	case 1:
		if onlineBits := m.enabled & s.onlineMask; onlineBits != 0 {
			return s.profiles[bits.TrailingZeros64(onlineBits)].ID, nil
		}
		for w := range s.extraOnline {
			if onlineBits := m.extraEn[w] & s.extraOnline[w]; onlineBits != 0 {
				return s.profiles[64+(w<<6)+bits.TrailingZeros64(onlineBits)].ID, nil
			}
		}
		return "", ErrUnmatched
	default:
		candidates := make([]string, 0, totalOnline)
		for bitsLeft := m.enabled & s.onlineMask; bitsLeft != 0; bitsLeft &= bitsLeft - 1 {
			candidates = append(candidates, s.profiles[bits.TrailingZeros64(bitsLeft)].ID)
		}
		for w := range s.extraOnline {
			base := 64 + (w << 6)
			for bitsLeft := m.extraEn[w] & s.extraOnline[w]; bitsLeft != 0; bitsLeft &= bitsLeft - 1 {
				candidates = append(candidates, s.profiles[base+bits.TrailingZeros64(bitsLeft)].ID)
			}
		}
		return "", &Conflict{Target: target, Candidates: candidates}
	}
}
