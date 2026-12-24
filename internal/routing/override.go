package routing

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"math/bits"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// OverrideFormat identifies the output syntax of a generated Mihomo / Clash override.
type OverrideFormat string

const (
	OverrideYAML    OverrideFormat = "yaml"
	OverrideJS      OverrideFormat = "js"
	OverrideRuleSet OverrideFormat = "ruleset"
)

// OverrideProfile describes an access profile and its resources for override generation.
type OverrideProfile struct {
	ID           string
	Name         string
	Gateway      string // URL; kept off nelan by WholeZones
	Online       bool
	Resources    []Resource
	Disabled     map[string]bool
	SOCKSEnabled bool // prefer the profile's dedicated SOCKS5 listener
	SOCKSPort    int  // resolved dedicated port; invalid falls back to unified
}

// OverrideOptions controls filtering, proxy target, and formatting of GenerateOverride.
type OverrideOptions struct {
	Format          OverrideFormat
	ProxyName       string // default "nelan"
	ListenHost      string // default "127.0.0.1"
	ListenPort      int    // default 1080
	ProfileID       string // empty = all included profiles
	OnlyEnabled     bool   // skip Disabled[r.AppID]
	OnlyOnline      bool   // skip offline profiles (if false, still includes known resources)
	NoResolve       bool   // append ",no-resolve" to IP-CIDR / IP-CIDR6 rules
	WholeZones      bool   // route the registrable domain instead of the single hosts published in it
	IncludeComments bool   // group rules with readable "# <Profile> · <AppName>" comments
}

// OverrideResult holds the rendered override text and rule statistics.
type OverrideResult struct {
	Content     string
	DomainCount int
	SuffixCount int
	CIDRCount   int
	TotalRules  int
}

type overrideRuleKind uint8

const (
	ruleDomain overrideRuleKind = iota
	ruleDomainSuffix
	ruleIPCIDR
	ruleIPCIDR6
)

type overrideRule struct {
	kind   overrideRuleKind
	value  string
	prefix netip.Prefix
}

type overrideRuleKey struct {
	kind  overrideRuleKind
	value string
}

type overrideGroup struct {
	label      string
	rules      []overrideRule
	profileIdx int
	target     string
}

type overrideProxy struct {
	name string
	host string
	port int
}

// GenerateOverride builds a deterministic Mihomo override configuration
// from the supplied profiles and options.
func GenerateOverride(profiles []OverrideProfile, opts OverrideOptions) OverrideResult {
	opts = normalizeOverrideOptions(opts)
	groups := collectOverrideGroups(profiles, opts)
	direct := directGateways(profiles, groups, opts)

	var res OverrideResult
	for _, g := range groups {
		for _, r := range g.rules {
			switch r.kind {
			case ruleDomain:
				res.DomainCount++
			case ruleDomainSuffix:
				res.SuffixCount++
			case ruleIPCIDR, ruleIPCIDR6:
				res.CIDRCount++
			}
		}
	}
	res.TotalRules = res.DomainCount + res.SuffixCount + res.CIDRCount
	proxies := assignOverrideTargets(groups, profiles, opts)

	switch opts.Format {
	case OverrideJS:
		res.Content = renderOverrideJS(groups, proxies, direct, opts, res.TotalRules)
	case OverrideRuleSet:
		res.Content = renderOverrideRuleSet(groups, direct, opts, res.TotalRules)
	default:
		res.Content = renderOverrideYAML(groups, proxies, direct, opts, res.TotalRules)
	}
	return res
}

const directGatewayHint = "接入点网关需直连，否则无法重新登录；同一域名下的统一认证站点打不开时，也请在此添加 DIRECT 规则"

// directGateways returns the gateways that WholeZones would send through the
// tunnel they provide. Nobody could log in again once it is down.
func directGateways(profiles []OverrideProfile, groups []overrideGroup, opts OverrideOptions) []string {
	if !opts.WholeZones {
		return nil
	}
	zones := make(map[string]bool)
	for _, group := range groups {
		for _, rule := range group.rules {
			if rule.kind == ruleDomainSuffix {
				zones[rule.value] = true
			}
		}
	}
	var hosts []string
	for _, profile := range profiles {
		gateway, err := url.Parse(profile.Gateway)
		if err != nil {
			continue
		}
		host := normalize(gateway.Hostname())
		if ValidDomain(host) && ParentZone(host, func(zone string) bool { return zones[zone] }) != "" && !slices.Contains(hosts, host) {
			hosts = append(hosts, host)
		}
	}
	slices.Sort(hosts)
	return hosts
}

func formatDirectRule(host string) string { return "DOMAIN," + host + ",DIRECT" }

func normalizeOverrideOptions(opts OverrideOptions) OverrideOptions {
	switch opts.Format {
	case OverrideYAML, OverrideJS, OverrideRuleSet:
	default:
		opts.Format = OverrideYAML
	}
	opts.ProxyName = sanitizeProxyNameComponent(opts.ProxyName)
	if opts.ProxyName == "" {
		opts.ProxyName = "nelan"
	}
	opts.ListenHost = sanitizeSingleLine(opts.ListenHost)
	if opts.ListenHost == "" {
		opts.ListenHost = "127.0.0.1"
	}
	if opts.ListenPort <= 0 || opts.ListenPort > 65535 {
		opts.ListenPort = 1080
	}
	return opts
}

func collectOverrideGroups(profiles []OverrideProfile, opts OverrideOptions) []overrideGroup {
	type groupKey struct {
		profileIdx int
		appKey     string
	}

	// Expanding exact hosts to a whole zone must not let the first profile's
	// dedicated SOCKS port steal another profile's exact resource. When a zone
	// is published by profiles with different effective ports, keep the
	// original per-resource rules for that zone instead of expanding it.
	conflictZones := map[string]bool{}
	if opts.WholeZones {
		zonePorts := map[string]map[int]bool{}
		for _, p := range profiles {
			if opts.ProfileID != "" && p.ID != opts.ProfileID {
				continue
			}
			if opts.OnlyOnline && !p.Online {
				continue
			}
			port := opts.ListenPort
			if p.SOCKSEnabled && p.SOCKSPort >= 1 && p.SOCKSPort <= 65535 && p.SOCKSPort != opts.ListenPort {
				port = p.SOCKSPort
			}
			for _, r := range p.Resources {
				if opts.OnlyEnabled && p.Disabled[r.AppID] {
					continue
				}
				if len(extractResourceRules(r)) == 0 {
					continue
				}
				zone := InternalZone(r.Domain)
				if zone == "" {
					continue
				}
				ports := zonePorts[zone]
				if ports == nil {
					ports = make(map[int]bool)
					zonePorts[zone] = ports
				}
				ports[port] = true
				if len(ports) > 1 {
					conflictZones[zone] = true
				}
			}
		}
	}

	groupOrder := make([]groupKey, 0)
	groupMap := make(map[groupKey]*overrideGroup)

	for pIdx, p := range profiles {
		if opts.ProfileID != "" && p.ID != opts.ProfileID {
			continue
		}
		if opts.OnlyOnline && !p.Online {
			continue
		}
		profileLabel := firstNonEmpty(sanitizeSingleLine(p.Name), sanitizeSingleLine(p.ID), fmt.Sprintf("接入点 %d", pIdx+1))

		for _, r := range p.Resources {
			if opts.OnlyEnabled && p.Disabled[r.AppID] {
				continue
			}
			extracted := extractResourceRules(r)
			if opts.WholeZones {
				if zone := InternalZone(r.Domain); zone != "" && !conflictZones[zone] {
					extracted = []overrideRule{{kind: ruleDomainSuffix, value: zone}}
				}
			}
			if len(extracted) == 0 {
				continue
			}

			appLabel := firstNonEmpty(sanitizeSingleLine(r.AppName), sanitizeSingleLine(r.AppID), "未命名应用")
			appID := r.AppID
			if appID == "" {
				appID = "\x00name:" + appLabel
			}
			gk := groupKey{profileIdx: pIdx, appKey: appID}
			grp, exists := groupMap[gk]
			if !exists {
				grp = &overrideGroup{label: profileLabel + " · " + appLabel, profileIdx: pIdx}
				groupMap[gk] = grp
				groupOrder = append(groupOrder, gk)
			}
			grp.rules = append(grp.rules, extracted...)
		}
	}

	seenGlobal := make(map[overrideRuleKey]bool)
	result := make([]overrideGroup, 0, len(groupOrder))

	for _, gk := range groupOrder {
		grp := groupMap[gk]
		sortAndDedupeGroupRules(grp)

		filtered := grp.rules[:0]
		for _, r := range grp.rules {
			key := overrideRuleKey{kind: r.kind, value: r.value}
			if seenGlobal[key] {
				continue
			}
			seenGlobal[key] = true
			filtered = append(filtered, r)
		}
		if len(filtered) > 0 {
			result = append(result, overrideGroup{
				label:      grp.label,
				rules:      filtered,
				profileIdx: grp.profileIdx,
			})
		}
	}
	return result
}

// assignOverrideTargets picks a proxy target for every rule group. Profiles with
// a valid dedicated SOCKS5 listener get their own proxy node; the rest share the
// unified node. The unified node is omitted when every included rule group uses
// a dedicated port.
func assignOverrideTargets(groups []overrideGroup, profiles []OverrideProfile, opts OverrideOptions) []overrideProxy {
	usedNames := map[string]struct{}{opts.ProxyName: {}}
	dedicated := make(map[int]overrideProxy)
	dedicatedOrder := make([]int, 0)
	unifiedUsed := false

	for i := range groups {
		g := &groups[i]
		var profile OverrideProfile
		if g.profileIdx >= 0 && g.profileIdx < len(profiles) {
			profile = profiles[g.profileIdx]
		}
		if profile.SOCKSEnabled && profile.SOCKSPort >= 1 && profile.SOCKSPort <= 65535 && profile.SOCKSPort != opts.ListenPort {
			proxy, ok := dedicated[g.profileIdx]
			if !ok {
				proxy = overrideProxy{
					name: dedicatedOverrideProxyName(opts.ProxyName, profile, g.profileIdx, usedNames),
					host: opts.ListenHost,
					port: profile.SOCKSPort,
				}
				dedicated[g.profileIdx] = proxy
				dedicatedOrder = append(dedicatedOrder, g.profileIdx)
			}
			g.target = proxy.name
			continue
		}
		g.target = opts.ProxyName
		unifiedUsed = true
	}

	// Keep the historical unified proxy when there are no rules yet.
	if len(groups) == 0 {
		unifiedUsed = true
	}

	proxies := make([]overrideProxy, 0, len(dedicatedOrder)+1)
	if unifiedUsed {
		proxies = append(proxies, overrideProxy{
			name: opts.ProxyName,
			host: opts.ListenHost,
			port: opts.ListenPort,
		})
	}
	for _, idx := range dedicatedOrder {
		proxies = append(proxies, dedicated[idx])
	}
	return proxies
}

func dedicatedOverrideProxyName(base string, profile OverrideProfile, index int, used map[string]struct{}) string {
	label := sanitizeProxyNameComponent(profile.Name)
	if label == "" {
		label = sanitizeProxyNameComponent(profile.ID)
	}
	if label == "" {
		label = fmt.Sprintf("接入点%d", index+1)
	}

	candidate := base + "-" + label
	if _, exists := used[candidate]; !exists {
		used[candidate] = struct{}{}
		return candidate
	}
	for n := 2; ; n++ {
		candidate = base + "-" + label + "-" + strconv.Itoa(n)
		if _, exists := used[candidate]; !exists {
			used[candidate] = struct{}{}
			return candidate
		}
	}
}

func sanitizeProxyNameComponent(s string) string {
	s = sanitizeSingleLine(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == ',' || r == '，' {
			b.WriteRune('-')
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func extractResourceRules(r Resource) []overrideRule {
	// Only TCP can use the generated SOCKS5 proxies. Filter before global
	// deduplication so a UDP-only resource cannot claim another profile's rule.
	// Older override inputs may omit protocol and port metadata entirely.
	if (r.Protocol != "" && r.Protocol != "tcp" && r.Protocol != "all") || r.FirstPort > r.LastPort {
		return nil
	}
	if trimmedDomain := strings.TrimSpace(r.Domain); trimmedDomain != "" {
		domain := strings.TrimSuffix(strings.ToLower(trimmedDomain), ".")
		if domain == "" || domain == "*" || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.ContainsAny(domain, ", \t\r\n\x00") {
			return nil
		}
		if suffix, wildcard := strings.CutPrefix(domain, "*."); wildcard {
			if suffix == "" || suffix == "*" || strings.Contains(suffix, "*") {
				return nil
			}
			return []overrideRule{{kind: ruleDomainSuffix, value: suffix}}
		}
		if strings.Contains(domain, "*") {
			return nil
		}
		return []overrideRule{{kind: ruleDomain, value: domain}}
	}

	if !r.First.IsValid() || !r.Last.IsValid() {
		return nil
	}
	first, last := r.First.Unmap(), r.Last.Unmap()
	if first.BitLen() != last.BitLen() || first.Compare(last) > 0 {
		return nil
	}

	if first.Is4() {
		prefixes := ipv4RangePrefixes(first, last)
		out := make([]overrideRule, 0, len(prefixes))
		for _, pfx := range prefixes {
			out = append(out, overrideRule{kind: ruleIPCIDR, value: pfx.String(), prefix: pfx})
		}
		return out
	}

	prefixes := ipv6RangePrefixes(first, last)
	out := make([]overrideRule, 0, len(prefixes))
	for _, pfx := range prefixes {
		out = append(out, overrideRule{kind: ruleIPCIDR6, value: pfx.String(), prefix: pfx})
	}
	return out
}

func sortAndDedupeGroupRules(grp *overrideGroup) {
	if len(grp.rules) <= 1 {
		return
	}
	slices.SortFunc(grp.rules, compareOverrideRule)
	out := grp.rules[:1]
	for _, r := range grp.rules[1:] {
		prev := out[len(out)-1]
		if prev.kind == r.kind && prev.value == r.value {
			continue
		}
		out = append(out, r)
	}
	grp.rules = out
}

func compareOverrideRule(a, b overrideRule) int {
	if c := cmp.Compare(a.kind, b.kind); c != 0 {
		return c
	}
	if a.kind == ruleIPCIDR || a.kind == ruleIPCIDR6 {
		if c := a.prefix.Addr().Compare(b.prefix.Addr()); c != 0 {
			return c
		}
		if c := cmp.Compare(a.prefix.Bits(), b.prefix.Bits()); c != 0 {
			return c
		}
	}
	return cmp.Compare(a.value, b.value)
}

func ipv4RangePrefixes(first, last netip.Addr) []netip.Prefix {
	fb, lb := first.As4(), last.As4()
	start := uint64(binary.BigEndian.Uint32(fb[:]))
	end := uint64(binary.BigEndian.Uint32(lb[:]))

	var prefixes []netip.Prefix
	for addr := start; addr <= end; {
		trailing := bits.TrailingZeros32(uint32(addr))
		width := min(trailing, bits.Len64(end-addr+1)-1)
		var ip [4]byte
		binary.BigEndian.PutUint32(ip[:], uint32(addr))
		prefixes = append(prefixes, netip.PrefixFrom(netip.AddrFrom4(ip), 32-width))
		addr += uint64(1) << width
	}
	return prefixes
}

type uint128 struct {
	hi, lo uint64
}

func ipv6RangePrefixes(first, last netip.Addr) []netip.Prefix {
	if first == last {
		return []netip.Prefix{netip.PrefixFrom(first, 128)}
	}
	fb, lb := first.As16(), last.As16()
	addr := uint128{
		hi: binary.BigEndian.Uint64(fb[:8]),
		lo: binary.BigEndian.Uint64(fb[8:]),
	}
	end := uint128{
		hi: binary.BigEndian.Uint64(lb[:8]),
		lo: binary.BigEndian.Uint64(lb[8:]),
	}

	var prefixes []netip.Prefix
	for compare128(addr.hi, addr.lo, end.hi, end.lo) <= 0 {
		trailing := trailingZeros128(addr)
		maxWidth := maxPowerOfTwoSpan128(addr, end)
		width := min(trailing, maxWidth)

		var ip [16]byte
		binary.BigEndian.PutUint64(ip[:8], addr.hi)
		binary.BigEndian.PutUint64(ip[8:], addr.lo)
		prefixes = append(prefixes, netip.PrefixFrom(netip.AddrFrom16(ip), 128-width))

		if width == 128 {
			break
		}
		var overflow bool
		addr, overflow = addPow2_128(addr, width)
		if overflow {
			break
		}
	}
	return prefixes
}

func trailingZeros128(v uint128) int {
	if v.lo != 0 {
		return bits.TrailingZeros64(v.lo)
	}
	return 64 + bits.TrailingZeros64(v.hi)
}

func maxPowerOfTwoSpan128(start, end uint128) int {
	// Inclusive span is (end - start + 1).
	loDiff, borrow := bits.Sub64(end.lo, start.lo, 0)
	hiDiff, _ := bits.Sub64(end.hi, start.hi, borrow)
	loSpan, carry := bits.Add64(loDiff, 1, 0)
	hiSpan, carryOut := bits.Add64(hiDiff, 0, carry)
	if carryOut != 0 {
		return 128
	}
	if hiSpan != 0 {
		return 64 + bits.Len64(hiSpan) - 1
	}
	return bits.Len64(loSpan) - 1
}

func addPow2_128(v uint128, shift int) (uint128, bool) {
	if shift >= 64 {
		hi, carry := bits.Add64(v.hi, uint64(1)<<(shift-64), 0)
		return uint128{hi: hi, lo: v.lo}, carry != 0
	}
	lo, carry := bits.Add64(v.lo, uint64(1)<<shift, 0)
	hi, hiCarry := bits.Add64(v.hi, 0, carry)
	return uint128{hi: hi, lo: lo}, hiCarry != 0
}

func formatClashRule(r overrideRule, proxyName string, noResolve, withProxy bool) string {
	var b strings.Builder
	switch r.kind {
	case ruleDomain:
		b.WriteString("DOMAIN,")
	case ruleDomainSuffix:
		b.WriteString("DOMAIN-SUFFIX,")
	case ruleIPCIDR:
		b.WriteString("IP-CIDR,")
	case ruleIPCIDR6:
		b.WriteString("IP-CIDR6,")
	}
	b.WriteString(r.value)
	if withProxy {
		b.WriteByte(',')
		b.WriteString(proxyName)
	}
	if noResolve && (r.kind == ruleIPCIDR || r.kind == ruleIPCIDR6) {
		b.WriteString(",no-resolve")
	}
	return b.String()
}

func renderOverrideYAML(groups []overrideGroup, proxies []overrideProxy, direct []string, opts OverrideOptions, totalRules int) string {
	var b strings.Builder
	b.WriteString("# nelan 自动生成的 Mihomo / Clash 覆写配置\n")
	b.WriteString("# 提示：本配置包含完整 proxies / rules；可作为独立配置使用，若合并覆写会整体覆盖同名列表字段，请改用 JS 脚本。\n")
	b.WriteString("proxies:\n")
	for _, proxy := range proxies {
		b.WriteString("  - name: ")
		b.WriteString(quoteDoubleEscaped(proxy.name))
		b.WriteByte('\n')
		b.WriteString("    type: socks5\n")
		b.WriteString("    server: ")
		b.WriteString(yamlHostScalar(proxy.host))
		b.WriteByte('\n')
		b.WriteString("    port: ")
		b.WriteString(strconv.Itoa(proxy.port))
		b.WriteByte('\n')
		b.WriteString("    udp: false\n")
	}

	if totalRules == 0 {
		b.WriteString("rules: []\n")
		b.WriteString("# 当前暂无可用内网规则，请先连接接入点并启用应用\n")
		return b.String()
	}

	b.WriteString("rules:\n")
	if len(direct) > 0 && opts.IncludeComments {
		b.WriteString("  # " + directGatewayHint + "\n")
	}
	for _, host := range direct {
		b.WriteString("  - " + yamlSingleOrDoubleQuote(formatDirectRule(host)) + "\n")
	}
	for _, g := range groups {
		if opts.IncludeComments {
			b.WriteString("  # ")
			b.WriteString(g.label)
			b.WriteByte('\n')
		}
		for _, r := range g.rules {
			ruleLine := formatClashRule(r, g.target, opts.NoResolve, true)
			b.WriteString("  - ")
			b.WriteString(yamlSingleOrDoubleQuote(ruleLine))
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func renderOverrideRuleSet(groups []overrideGroup, direct []string, opts OverrideOptions, totalRules int) string {
	var b strings.Builder
	b.WriteString("# nelan 自动生成的 Mihomo Rule-Provider 规则集\n")
	if totalRules == 0 {
		b.WriteString("payload: []\n")
		b.WriteString("# 当前暂无可用内网规则，请先连接接入点并启用应用\n")
		return b.String()
	}

	// A rule set has no targets, so these belong into the rules that use it.
	for i, host := range direct {
		if i == 0 {
			b.WriteString("# " + directGatewayHint + "。请在引用本规则集的规则之前加入：\n")
		}
		b.WriteString("#   - " + formatDirectRule(host) + "\n")
	}
	b.WriteString("payload:\n")
	for _, g := range groups {
		if opts.IncludeComments {
			b.WriteString("  # ")
			b.WriteString(g.label)
			b.WriteByte('\n')
		}
		for _, r := range g.rules {
			ruleLine := formatClashRule(r, "", opts.NoResolve, false)
			b.WriteString("  - ")
			b.WriteString(yamlSingleOrDoubleQuote(ruleLine))
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func renderOverrideJS(groups []overrideGroup, proxies []overrideProxy, direct []string, opts OverrideOptions, totalRules int) string {
	var b strings.Builder
	b.WriteString("// nelan 自动生成的 Mihomo 覆写脚本\n")
	b.WriteString("function main(config) {\n")
	b.WriteString("  config = config || {};\n")
	b.WriteString("  const proxies = [\n")
	for _, proxy := range proxies {
		b.WriteString("    { name: ")
		b.WriteString(quoteDoubleEscaped(proxy.name))
		b.WriteString(", type: \"socks5\", server: ")
		b.WriteString(quoteDoubleEscaped(proxy.host))
		b.WriteString(", port: ")
		b.WriteString(strconv.Itoa(proxy.port))
		b.WriteString(", udp: false },\n")
	}
	b.WriteString("  ];\n")
	b.WriteString("  config.proxies = Array.isArray(config.proxies) ? config.proxies : [];\n")
	b.WriteString("  for (const proxy of proxies) {\n")
	b.WriteString("    const index = config.proxies.findIndex((p) => p && p.name === proxy.name);\n")
	b.WriteString("    if (index >= 0) config.proxies[index] = proxy;\n")
	b.WriteString("    else config.proxies.push(proxy);\n")
	b.WriteString("  }\n\n")

	if totalRules == 0 {
		b.WriteString("  // 当前暂无可用内网规则，请先连接接入点并启用应用\n")
		b.WriteString("  const rules = [];\n\n")
	} else {
		b.WriteString("  const rules = [\n")
		if len(direct) > 0 && opts.IncludeComments {
			b.WriteString("    // " + directGatewayHint + "\n")
		}
		for _, host := range direct {
			b.WriteString("    " + quoteDoubleEscaped(formatDirectRule(host)) + ",\n")
		}
		for _, g := range groups {
			if opts.IncludeComments {
				b.WriteString("    // ")
				b.WriteString(g.label)
				b.WriteByte('\n')
			}
			for _, r := range g.rules {
				ruleLine := formatClashRule(r, g.target, opts.NoResolve, true)
				b.WriteString("    ")
				b.WriteString(quoteDoubleEscaped(ruleLine))
				b.WriteString(",\n")
			}
		}
		b.WriteString("  ];\n\n")
	}

	b.WriteString("  const existingRules = Array.isArray(config.rules) ? config.rules : [];\n")
	b.WriteString("  const ruleSet = new Set(rules);\n")
	b.WriteString("  config.rules = rules.concat(existingRules.filter((r) => !ruleSet.has(r)));\n")
	b.WriteString("  return config;\n")
	b.WriteString("}\n")
	return b.String()
}

func sanitizeSingleLine(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '\u2028' || r == '\u2029' || unicode.IsControl(r) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func yamlHostScalar(host string) string {
	if isPlainYAMLHost(host) {
		return host
	}
	return quoteDoubleEscaped(host)
}

func isPlainYAMLHost(s string) bool {
	if s == "" || s[0] == '-' || s[0] == '.' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func yamlSingleOrDoubleQuote(s string) string {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return quoteDoubleEscaped(s)
		}
	}
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// quoteDoubleEscaped formats s as a double-quoted string valid in both YAML 1.2 and JS/JSON.
func quoteDoubleEscaped(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f || unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
				fmt.Fprintf(&b, `\u%04X`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}
