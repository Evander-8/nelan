package app

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"nelan/internal/network/routing"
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

type internalResolver interface {
	PublishedHosts() map[string][]netip.Addr
	HasDNS() bool
	LookupInternal(context.Context, string) ([]netip.Addr, error)
}

// Only the gateway's own registrable domain is eligible as a whole.
// An explicit disabled name also takes precedence over that implicit scope.
type dnsScope struct {
	gatewayZone   string
	exact, suffix map[string]bool
	published     map[string]bool
	hasDNS        bool
}

func newDNSScope(profile store.Profile, current *connection, gateway string) *dnsScope {
	resolver, ok := current.session.(internalResolver)
	if !ok {
		return nil
	}
	scope := &dnsScope{hasDNS: resolver.HasDNS(), exact: make(map[string]bool), suffix: make(map[string]bool), published: make(map[string]bool)}
	if scope.hasDNS {
		scope.gatewayZone = routing.InternalZone(gateway)
	}
	hasIP := false
	for _, resource := range current.resources {
		if (resource.Protocol != "tcp" && resource.Protocol != "all") || resource.FirstPort > resource.LastPort || resource.LastPort == 0 {
			continue
		}
		if resource.Domain == "" {
			hasIP = hasIP || (resource.First.Unmap().Is4() && resource.Last.Unmap().Is4())
			continue
		}
		domain := normalizeHost(resource.Domain)
		if routing.InternalZone(domain) == "" {
			continue
		}
		names := scope.exact
		if suffix, wildcard := strings.CutPrefix(domain, "*."); wildcard {
			names, domain = scope.suffix, suffix
		}
		names[domain] = names[domain] || !profile.Disabled[resource.AppID]
	}
	// A lookup cannot add a route to a profile with no IPv4 rules.
	if !hasIP {
		return nil
	}
	for host, addresses := range resolver.PublishedHosts() {
		if len(addresses) > 0 {
			scope.published[normalizeHost(host)] = true
		}
	}
	return scope
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

func (scope *dnsScope) allows(host, zone string) bool {
	if scope == nil || (!scope.hasDNS && !scope.published[host]) {
		return false
	}
	if enabled, ok := scope.exact[host]; ok {
		return enabled
	}
	_, parent, _ := strings.Cut(host, ".")
	if suffix := routing.ParentZone(parent, func(name string) bool { _, ok := scope.suffix[name]; return ok }); suffix != "" {
		return scope.suffix[suffix]
	}
	return scope.published[host] || scope.gatewayZone == zone
}

type internalCandidate struct {
	id      string
	current *connection
	session internalResolver
}

type resolvedProfile struct {
	profileID string
	addresses []netip.Addr
}

type internalAnswer struct {
	results []resolvedProfile // ordered by configuration, never by response time
	err     error
	expires time.Time
}

type internalPending struct {
	done    chan struct{}
	waiters int
	cancel  context.CancelFunc
	answer  internalAnswer
}

type lookupKey struct{ host, profileID string }

// Guarded by Service.mu. Each rebuild gets a fresh cache and cancels the old
// lookups, so neither sessions nor routing decisions can inherit stale results.
type internalNames struct {
	gatewayHosts map[string]bool
	cache        map[lookupKey]internalAnswer
	pending      map[lookupKey]*internalPending
}

func (n *internalNames) stop() {
	if n != nil {
		for _, p := range n.pending {
			p.cancel()
		}
	}
}

func (s *Service) buildInternalNamesLocked() *internalNames {
	s.internal.stop()
	names := &internalNames{gatewayHosts: make(map[string]bool), cache: make(map[lookupKey]internalAnswer), pending: make(map[lookupKey]*internalPending)}
	for _, profile := range s.config.Profiles {
		var host string
		if gateway, _, err := vpn.ParseGateway(profile.Gateway); err == nil {
			host = normalizeHost(gateway.Hostname())
			names.gatewayHosts[host] = true
		}
		if current := s.connections[profile.ID]; current != nil && current.status == Online {
			current.scope = newDNSScope(profile, current, host)
		}
	}
	return names
}

func (s *Service) candidatesLocked(key lookupKey) ([]internalCandidate, bool) {
	if s.internal == nil || s.internal.gatewayHosts[key.host] || !routing.ValidDomain(key.host) {
		return nil, false
	}
	zone := routing.InternalZone(key.host)
	if zone == "" {
		return nil, false
	}
	var candidates []internalCandidate
	offline := false
	for _, profile := range s.config.Profiles {
		if key.profileID != "" && profile.ID != key.profileID {
			continue
		}
		current := s.connections[profile.ID]
		if current == nil || !current.scope.allows(key.host, zone) {
			continue
		}
		resolver, ok := current.session.(internalResolver)
		if current.status != Online || !ok || current.expiring {
			offline = true
			continue
		}
		candidates = append(candidates, internalCandidate{id: profile.ID, current: current, session: resolver})
	}
	return candidates, offline
}

func (s *Service) lookupInternal(ctx context.Context, names *internalNames, key lookupKey) ([]resolvedProfile, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	if names != s.internal {
		s.mu.Unlock()
		return nil, errRouteChanged
	}
	if answer, ok := names.cache[key]; ok && time.Now().Before(answer.expires) {
		s.mu.Unlock()
		return answer.results, answer.err
	}
	pending := names.pending[key]
	if pending == nil {
		candidates, offline := s.candidatesLocked(key)
		if len(candidates) == 0 {
			s.mu.Unlock()
			if offline {
				return nil, routing.ErrOffline
			}
			return nil, nil
		}
		if len(names.pending) >= internalCacheSize {
			s.mu.Unlock()
			return nil, errors.New("待处理的内网域名查询过多")
		}
		lookupCtx, cancel := context.WithTimeout(context.Background(), internalLookupTimeout)
		pending = &internalPending{done: make(chan struct{}), cancel: cancel}
		names.pending[key] = pending
		s.workers.Go(func() {
			answer := s.askGateways(lookupCtx, key.host, candidates)
			if offline && len(answer.results) == 0 && isUnknownName(answer.err) {
				answer.err = routing.ErrOffline
			}
			s.finishLookup(names, key, pending, answer)
		})
	}
	pending.waiters++
	s.mu.Unlock()

	select {
	case <-pending.done:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return pending.answer.results, pending.answer.err
	case <-ctx.Done():
		s.mu.Lock()
		pending.waiters--
		if pending.waiters == 0 && names.pending[key] == pending {
			delete(names.pending, key)
			pending.cancel()
		}
		s.mu.Unlock()
		return nil, ctx.Err()
	}
}

func (s *Service) finishLookup(names *internalNames, key lookupKey, pending *internalPending, answer internalAnswer) {
	defer pending.cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	if names.pending[key] == pending {
		delete(names.pending, key)
		switch {
		case s.closed:
			answer = internalAnswer{err: net.ErrClosed}
		case errors.Is(answer.err, vpn.ErrSessionExpired):
			// Never retain a result from an expired session.
		case names != s.internal:
			answer = internalAnswer{err: errRouteChanged}
		default:
			ttl := internalCacheTTL
			if isUnknownName(answer.err) {
				ttl = internalUnknownTTL
			} else if answer.err != nil {
				ttl = internalFailureTTL
				s.logs.Addf(LogWarn, "[分流] 内网解析失败 %s：%v", key.host, answer.err)
			}
			if len(names.cache) >= internalCacheSize {
				clear(names.cache)
			}
			answer.expires = time.Now().Add(ttl)
			names.cache[key] = answer
		}
	}
	pending.answer = answer
	close(pending.done)
}

func (s *Service) askGateways(ctx context.Context, host string, candidates []internalCandidate) internalAnswer {
	type response struct {
		index     int
		addresses []netip.Addr
		err       error
	}
	replies := make(chan response, len(candidates))
	for i, candidate := range candidates {
		go func() {
			addresses, err := candidate.session.LookupInternal(ctx, host)
			replies <- response{i, addresses, err}
		}()
	}
	resolved := make([]resolvedProfile, len(candidates))
	var failure error
	for range candidates {
		select {
		case <-ctx.Done():
			return internalAnswer{err: ctx.Err()}
		case reply := <-replies:
			candidate := candidates[reply.index]
			if errors.Is(reply.err, vpn.ErrSessionExpired) {
				s.handleSessionExpired(candidate.id, candidate.current)
				return internalAnswer{err: vpn.ErrSessionExpired}
			}
			if reply.err != nil {
				if !isUnknownName(reply.err) {
					failure = reply.err
				}
				continue
			}
			entry := &resolved[reply.index]
			entry.profileID = candidate.id
			for _, ip := range reply.addresses {
				ip = ip.Unmap()
				if ip.Is4() && !slices.Contains(entry.addresses, ip) {
					entry.addresses = append(entry.addresses, ip)
				}
			}
		}
	}
	resolved = slices.DeleteFunc(resolved, func(p resolvedProfile) bool { return len(p.addresses) == 0 })
	if len(resolved) > 0 {
		return internalAnswer{results: resolved}
	}
	if failure == nil {
		failure = &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return internalAnswer{err: failure}
}

func isUnknownName(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

var reservedInternalSuffixes = []string{
	".internal",
	".corp",
	".lan",
	".intranet",
	".home.arpa",
	".localdomain",
}

func (s *Service) shouldBlockDirectDNS(rawHost string) bool {
	host := normalizeHost(rawHost)
	if host == "" || host == "localhost" {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	if !strings.Contains(host, ".") {
		return true
	}
	for _, suffix := range reservedInternalSuffixes {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.internal == nil || s.internal.gatewayHosts[host] {
		return false
	}
	zone := routing.InternalZone(host)
	if zone == "" {
		return false
	}
	for _, profile := range s.config.Profiles {
		current := s.connections[profile.ID]
		if current == nil || current.scope == nil {
			continue
		}
		if current.scope.allows(host, zone) {
			return true
		}
	}
	return false
}
