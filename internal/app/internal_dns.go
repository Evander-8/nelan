package app

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"nelan/internal/routing"
	"nelan/internal/store"
	"nelan/internal/vpn"
)

const (
	internalLookupTimeout = 4 * time.Second
	internalCacheTTL      = 30 * time.Second
	internalUnknownTTL    = 5 * time.Second
	internalFailureTTL    = 10 * time.Second
	internalCacheSize     = 1024
)

// internalResolver is implemented by sessions whose gateway can resolve names
// of its own network.
type internalResolver interface {
	PublishedHosts() map[string][]netip.Addr
	HasDNS() bool
	LookupInternal(ctx context.Context, host string) ([]netip.Addr, error)
}

// InternalZone is a registrable domain whose names online gateways resolve.
type InternalZone struct {
	Name string
	// Hosts are the exact resource/published names in it, sorted; wildcards
	// start with "*.".
	Hosts []string
	// Owned reports that the zone belongs to the organization behind the
	// gateway, so all of its names may be resolved by its DNS.
	Owned bool
}

type profileZone struct {
	exact     map[string]struct{} // enabled resource hosts and published hosts
	wildcards map[string]struct{} // suffixes of enabled "*.suffix" resources
	wide      bool                // the gateway's own registrable domain with DNS
}

func (z *profileZone) allows(host string) bool {
	if z == nil {
		return false
	}
	if z.wide {
		return true
	}
	if _, ok := z.exact[host]; ok {
		return true
	}
	for suffix := range z.wildcards {
		if strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

type internalProfile struct {
	id    string
	zones map[string]*profileZone
}

type internalPending struct {
	done      chan struct{}
	waiters   int
	ctx       context.Context
	cancel    context.CancelFunc
	abandoned bool
	answer    internalAnswer
}

// internalNames says which profiles resolve which names. rebuildLocked replaces
// it as a whole, which also forgets cached addresses from old sessions/config.
type internalNames struct {
	zones        []InternalZone
	profiles     []internalProfile
	gatewayHosts map[string]struct{}

	mu      sync.Mutex
	cache   map[string]internalAnswer
	pending map[string]*internalPending
}

type internalAnswer struct {
	addresses []netip.Addr
	byProfile map[string][]netip.Addr
	err       error
	expires   time.Time
}

type internalCandidate struct {
	id      string
	current *connection
	session internalResolver
}

// buildInternalNamesLocked needs the current s.routes and s.connections. A
// profile keeps its zones while a dropped session logs in again so names do not
// flip to their public answers in between.
func (s *Service) buildInternalNamesLocked() *internalNames {
	names := &internalNames{
		cache:        make(map[string]internalAnswer),
		pending:      make(map[string]*internalPending),
		gatewayHosts: make(map[string]struct{}),
	}
	for _, profile := range s.config.Profiles {
		if host := gatewayHost(profile); host != "" {
			names.gatewayHosts[host] = struct{}{}
		}
	}
	merged := make(map[string]*profileZone)
	for _, profile := range s.config.Profiles {
		current := s.connections[profile.ID]
		if current == nil || current.status == Offline {
			continue
		}
		if current.status == Online {
			current.zones = s.profileZonesLocked(profile, current)
		}
		if len(current.zones) == 0 {
			continue
		}
		names.profiles = append(names.profiles, internalProfile{id: profile.ID, zones: maps.Clone(current.zones)})
		for name, zone := range current.zones {
			all := merged[name]
			if all == nil {
				all = &profileZone{exact: make(map[string]struct{}), wildcards: make(map[string]struct{})}
				merged[name] = all
			}
			maps.Copy(all.exact, zone.exact)
			maps.Copy(all.wildcards, zone.wildcards)
			all.wide = all.wide || zone.wide
		}
	}
	for _, name := range slices.Sorted(maps.Keys(merged)) {
		zone := merged[name]
		hosts := make([]string, 0, len(zone.exact)+len(zone.wildcards))
		for host := range zone.exact {
			hosts = append(hosts, host)
		}
		for suffix := range zone.wildcards {
			hosts = append(hosts, "*."+suffix)
		}
		slices.Sort(hosts)
		names.zones = append(names.zones, InternalZone{
			Name: name, Hosts: slices.Compact(hosts), Owned: zone.wide,
		})
	}
	return names
}

func (s *Service) profileZonesLocked(profile store.Profile, current *connection) map[string]*profileZone {
	resolver, ok := current.session.(internalResolver)
	if !ok {
		return nil
	}
	zones := make(map[string]*profileZone)
	get := func(name string) *profileZone {
		zone := zones[name]
		if zone == nil {
			zone = &profileZone{exact: make(map[string]struct{}), wildcards: make(map[string]struct{})}
			zones[name] = zone
		}
		return zone
	}
	hasDNS := resolver.HasDNS()
	published := resolver.PublishedHosts()
	seen := ""
	for _, resource := range current.resources {
		// Consecutive resources often repeat a domain for several ports.
		if resource.Domain == "" || resource.Domain == seen || profile.Disabled[resource.AppID] {
			continue
		}
		if resource.Protocol != "tcp" && resource.Protocol != "all" {
			continue
		}
		seen = resource.Domain
		raw := normalizeHost(strings.TrimSpace(resource.Domain))
		if raw == "" || raw == "*" {
			continue
		}
		zoneName := routing.InternalZone(raw)
		if zoneName == "" {
			continue
		}
		if suffix, wildcard := strings.CutPrefix(raw, "*."); wildcard {
			if !hasDNS {
				continue
			}
			suffix = normalizeHost(suffix)
			if suffix == "" || !routing.ValidDomain(suffix) || routing.InternalZone(suffix) == "" {
				continue
			}
			get(zoneName).wildcards[suffix] = struct{}{}
			continue
		}
		host := normalizeHost(raw)
		if !routing.ValidDomain(host) || routing.InternalZone(host) == "" || s.isGatewayHostLocked(host) {
			continue
		}
		if !hasDNS && len(published[host]) == 0 {
			continue // Nobody could tell its address.
		}
		get(zoneName).exact[host] = struct{}{}
	}
	for rawHost, addresses := range published {
		host := normalizeHost(strings.TrimSpace(rawHost))
		if !routing.ValidDomain(host) || routing.InternalZone(host) == "" || s.isGatewayHostLocked(host) {
			continue
		}
		access := profileResourceAccess(current.resources, profile.Disabled, host, addresses)
		if access == accessDisabled {
			continue
		}
		get(routing.InternalZone(host)).exact[host] = struct{}{}
	}
	if hasDNS {
		// The gateway's DNS may know names of its own domain that no resource
		// publishes.
		if gateway := gatewayHost(profile); gateway != "" {
			if zoneName := routing.InternalZone(gateway); zoneName != "" {
				get(zoneName).wide = true
			}
		}
	}
	return zones
}

func (s *Service) isGatewayHostLocked(host string) bool {
	for _, profile := range s.config.Profiles {
		if gatewayHost(profile) == host {
			return true
		}
	}
	return false
}

type internalAccess uint8

const (
	accessNone internalAccess = iota
	accessDisabled
	accessEnabled
)

func profileResourceAccess(resources []routing.Resource, disabled map[string]bool, host string, addresses []netip.Addr) internalAccess {
	access := accessNone
	for _, resource := range resources {
		if resource.Protocol != "tcp" && resource.Protocol != "all" {
			continue
		}
		matched := false
		if resource.Domain != "" {
			matched = domainResourceMatchesHost(resource.Domain, host)
		} else {
			for _, address := range addresses {
				if addressResourceMatches(resource, address) {
					matched = true
					break
				}
			}
		}
		if !matched {
			continue
		}
		if !disabled[resource.AppID] {
			return accessEnabled
		}
		if access == accessNone {
			access = accessDisabled
		}
	}
	return access
}

func domainResourceMatchesHost(domain, host string) bool {
	domain = normalizeHost(strings.TrimSpace(domain))
	if domain == "" {
		return false
	}
	if domain == "*" {
		return true
	}
	if suffix, wildcard := strings.CutPrefix(domain, "*."); wildcard {
		return suffix != "" && strings.HasSuffix(host, "."+suffix)
	}
	return domain == host
}

func addressResourceMatches(resource routing.Resource, address netip.Addr) bool {
	if resource.Domain != "" || !resource.First.IsValid() || !resource.Last.IsValid() {
		return false
	}
	ip, first, last := address.Unmap(), resource.First.Unmap(), resource.Last.Unmap()
	if !ip.Is4() || !first.Is4() || !last.Is4() {
		return false
	}
	return first.Compare(ip) <= 0 && last.Compare(ip) >= 0
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

func gatewayHost(profile store.Profile) string {
	raw := strings.TrimSpace(profile.Gateway)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	gateway, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return normalizeHost(gateway.Hostname())
}

// begin returns a cached answer, or a pending lookup to wait for, or neither
// with leader set: then the caller starts the lookup for that pending entry.
func (n *internalNames) begin(key string) (*internalAnswer, *internalPending, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if answer, ok := n.cache[key]; ok && time.Now().Before(answer.expires) {
		return &answer, nil, false
	}
	if pending := n.pending[key]; pending != nil {
		pending.waiters++
		return nil, pending, false
	}
	lookupCtx, cancel := context.WithCancel(context.Background())
	pending := &internalPending{done: make(chan struct{}), waiters: 1, ctx: lookupCtx, cancel: cancel}
	n.pending[key] = pending
	return nil, pending, true
}

func (n *internalNames) leave(key string, pending *internalPending) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if pending.waiters > 0 {
		pending.waiters--
	}
	if pending.waiters == 0 {
		pending.abandoned = true
		if n.pending[key] == pending {
			delete(n.pending, key)
		}
		pending.cancel()
	}
}

func (n *internalNames) finish(key string, pending *internalPending, answer internalAnswer, ttl time.Duration) {
	n.mu.Lock()
	pending.answer = answer
	if n.pending[key] == pending {
		delete(n.pending, key)
	}
	if ttl > 0 && !pending.abandoned {
		if len(n.cache) >= internalCacheSize {
			clear(n.cache)
		}
		answer.expires = time.Now().Add(ttl)
		n.cache[key] = answer
	}
	pending.cancel()
	n.mu.Unlock()
	close(pending.done)
}

// InternalZones returns the zones whose names the gateways resolve, sorted.
func (s *Service) InternalZones() []InternalZone {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.internal == nil {
		return nil
	}
	zones := slices.Clone(s.internal.zones)
	for i := range zones {
		zones[i].Hosts = slices.Clone(zones[i].Hosts)
	}
	return zones
}

// Generation changes whenever routes or internal zones may have changed.
func (s *Service) Generation() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.generation
}

func validInternalHost(host string) bool {
	if host == "" {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	if !routing.ValidDomain(host) {
		return false
	}
	return routing.InternalZone(host) != ""
}

// LookupInternal resolves host with the gateways responsible for its zone. It
// returns no addresses for names outside every internal zone, nor for the
// gateways themselves, which must stay reachable without a tunnel. The error is
// routing.ErrOffline when a gateway that might know host is logging in again.
func (s *Service) LookupInternal(ctx context.Context, host string) ([]netip.Addr, error) {
	results, err := s.lookupInternalByProfile(ctx, host, "")
	if len(results) == 0 {
		return nil, err
	}
	var addresses []netip.Addr
	for _, result := range results {
		for _, address := range result.addresses {
			if !slices.Contains(addresses, address) {
				addresses = append(addresses, address)
			}
		}
	}
	if len(addresses) == 0 {
		return nil, err
	}
	return addresses, nil
}

type resolvedProfile struct {
	profileID string
	addresses []netip.Addr
}

// lookupInternalByProfile resolves host only through the profiles whose rules
// allow it, returning addresses attributed to the profile that resolved them.
func (s *Service) lookupInternalByProfile(ctx context.Context, rawHost, onlyProfile string) ([]resolvedProfile, error) {
	host := normalizeHost(rawHost)
	if !validInternalHost(host) {
		return nil, nil
	}
	s.mu.Lock()
	names := s.internal
	if names == nil {
		s.mu.Unlock()
		return nil, nil
	}
	if _, isGateway := names.gatewayHosts[host]; isGateway {
		s.mu.Unlock()
		return nil, nil
	}
	zoneName := routing.InternalZone(host)
	var candidates []internalCandidate
	offline := false
	for _, profile := range names.profiles {
		if onlyProfile != "" && profile.id != onlyProfile {
			continue
		}
		zone := profile.zones[zoneName]
		if zone == nil || !zone.allows(host) {
			continue
		}
		current := s.connections[profile.id]
		if current == nil || current.status != Online {
			offline = true
			continue
		}
		resolver, ok := current.session.(internalResolver)
		if !ok {
			offline = true
			continue
		}
		candidates = append(candidates, internalCandidate{id: profile.id, current: current, session: resolver})
	}
	s.mu.Unlock()
	if len(candidates) == 0 {
		if offline {
			return nil, routing.ErrOffline
		}
		return nil, nil
	}
	key := host
	for _, candidate := range candidates {
		key += "\x00" + candidate.id
	}
	answer, err := s.lookupCached(ctx, names, key, host, candidates)
	if err != nil {
		return nil, err
	}
	var results []resolvedProfile
	for _, candidate := range candidates {
		addresses := answer.byProfile[candidate.id]
		if len(addresses) > 0 {
			results = append(results, resolvedProfile{profileID: candidate.id, addresses: slices.Clone(addresses)})
		}
	}
	if len(results) > 0 {
		return results, nil
	}
	if offline {
		return nil, routing.ErrOffline
	}
	return nil, answer.err
}

func (s *Service) lookupCached(ctx context.Context, names *internalNames, key, host string, candidates []internalCandidate) (internalAnswer, error) {
	if err := ctx.Err(); err != nil {
		return internalAnswer{}, err
	}
	for {
		answer, pending, leader := names.begin(key)
		if answer != nil {
			return *answer, nil
		}
		if leader {
			go s.runInternalLookup(names, pending, key, host, candidates)
		}
		select {
		case <-pending.done:
			return pending.answer, nil
		case <-ctx.Done():
			names.leave(key, pending)
			return internalAnswer{}, ctx.Err()
		}
	}
}

func (s *Service) runInternalLookup(names *internalNames, pending *internalPending, key, host string, candidates []internalCandidate) {
	byProfile, err := s.askGateways(pending.ctx, host, candidates)
	addresses := make([]netip.Addr, 0)
	for _, candidate := range candidates {
		for _, address := range byProfile[candidate.id] {
			if !slices.Contains(addresses, address) {
				addresses = append(addresses, address)
			}
		}
	}
	answer := internalAnswer{addresses: addresses, byProfile: byProfile, err: err}
	var ttl time.Duration
	switch {
	case len(addresses) > 0:
		ttl = internalCacheTTL
	case isUnknownName(err):
		ttl = internalUnknownTTL
	case pending.ctx.Err() != nil || errors.Is(err, vpn.ErrSessionExpired):
		// Says nothing about the next lookup.
	default:
		ttl = internalFailureTTL
		if pending.ctx.Err() == nil {
			s.logs.Addf(LogWarn, "[分流] 内网解析失败 %s：%v", host, err)
		}
	}
	names.finish(key, pending, answer, ttl)
}

func (s *Service) askGateways(ctx context.Context, host string, candidates []internalCandidate) (map[string][]netip.Addr, error) {
	lookupCtx, cancel := context.WithTimeout(ctx, internalLookupTimeout)
	defer cancel()
	type lookupResult struct {
		candidate internalCandidate
		addresses []netip.Addr
		err       error
	}
	results := make(chan lookupResult, len(candidates))
	for _, candidate := range candidates {
		go func(candidate internalCandidate) {
			addresses, err := candidate.session.LookupInternal(lookupCtx, host)
			results <- lookupResult{candidate: candidate, addresses: addresses, err: err}
		}(candidate)
	}
	byProfile := make(map[string][]netip.Addr, len(candidates))
	var failed error
	process := func(result lookupResult) {
		if errors.Is(result.err, vpn.ErrSessionExpired) {
			s.handleSessionExpired(result.candidate.id, result.candidate.current)
		}
		if result.err != nil {
			failed = result.err
			return
		}
		var found []netip.Addr
		for _, address := range result.addresses {
			ip := address.Unmap()
			if !ip.Is4() || slices.Contains(found, ip) {
				continue
			}
			found = append(found, ip)
		}
		if len(found) > 0 {
			byProfile[result.candidate.id] = found
			return
		}
		failed = &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	for remaining := len(candidates); remaining > 0; {
		select {
		case result := <-results:
			remaining--
			process(result)
		case <-lookupCtx.Done():
			if len(byProfile) == 0 && failed == nil {
				failed = lookupCtx.Err()
			}
			for {
				select {
				case result := <-results:
					process(result)
				default:
					if len(byProfile) == 0 && failed == nil {
						failed = lookupCtx.Err()
					}
					return byProfile, failed
				}
			}
		}
	}
	if len(byProfile) == 0 && failed == nil {
		failed = &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return byProfile, failed
}

func isUnknownName(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}
