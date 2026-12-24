package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"nelan/internal/routing"
	"nelan/internal/store"
	"nelan/internal/vpn"
)

// DefaultProfileSOCKSPort is the first auto-assigned dedicated SOCKS5 port.
// Profiles receive ports in list order starting here, skipping reserved ports.
const DefaultProfileSOCKSPort = 1081

// ProfileSOCKSConfig describes the resolved dedicated SOCKS5 listener target
// for one profile. Enabled reflects the user's per-profile switch; Port is
// resolved even for disabled profiles so the UI can show the auto assignment.
type ProfileSOCKSConfig struct {
	ProfileID string
	Name      string
	Enabled   bool
	Port      int
	Auto      bool
}

func nextProfileSOCKSPort(used map[int]struct{}, index int) int {
	port := DefaultProfileSOCKSPort + index
	for port <= 65535 {
		if _, taken := used[port]; !taken {
			return port
		}
		port++
	}
	for port := DefaultProfileSOCKSPort; port <= 65535; port++ {
		if _, taken := used[port]; !taken {
			return port
		}
	}
	return 0
}

// ResolveProfileSOCKSPorts computes each profile's dedicated SOCKS5 port.
// Stored ports are reserved first; legacy profiles without a stored port get
// one starting at 1081 plus their list index, skipping reserved ports. The
// unified ingress port is always reserved.
func ResolveProfileSOCKSPorts(profiles []store.Profile, unifiedPort int) []ProfileSOCKSConfig {
	out := make([]ProfileSOCKSConfig, len(profiles))
	used := make(map[int]struct{}, len(profiles)+1)
	if unifiedPort >= 1 && unifiedPort <= 65535 {
		used[unifiedPort] = struct{}{}
	}
	for _, profile := range profiles {
		if profile.SOCKSPort >= 1 && profile.SOCKSPort <= 65535 {
			used[profile.SOCKSPort] = struct{}{}
		}
	}
	for i, profile := range profiles {
		port := profile.SOCKSPort
		auto := false
		if port < 1 || port > 65535 {
			auto = true
			port = nextProfileSOCKSPort(used, i)
			if port > 0 {
				used[port] = struct{}{}
			}
		}
		out[i] = ProfileSOCKSConfig{
			ProfileID: profile.ID,
			Name:      profile.Name,
			Enabled:   profile.SOCKSEnabled,
			Port:      port,
			Auto:      auto,
		}
	}
	return out
}

// SuggestProfileSOCKSPort returns the port to prefill when adding a profile.
func SuggestProfileSOCKSPort(profiles []store.Profile, unifiedPort int) int {
	used := make(map[int]struct{}, len(profiles)+2)
	if unifiedPort >= 1 && unifiedPort <= 65535 {
		used[unifiedPort] = struct{}{}
	}
	for _, cfg := range ResolveProfileSOCKSPorts(profiles, unifiedPort) {
		if cfg.Port >= 1 && cfg.Port <= 65535 {
			used[cfg.Port] = struct{}{}
		}
	}
	return nextProfileSOCKSPort(used, len(profiles))
}

// ProfileSOCKSPortSuggestion returns the prefilled dedicated port for a new
// or legacy profile that has no stored port yet.
func (s *Service) ProfileSOCKSPortSuggestion(profileID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	unifiedPort := store.NormalizeSettings(s.config.Settings).SOCKSPort
	if index := s.profileIndex(profileID); index >= 0 {
		resolved := ResolveProfileSOCKSPorts(s.config.Profiles, unifiedPort)
		if index < len(resolved) && resolved[index].Port > 0 {
			return resolved[index].Port
		}
	}
	return SuggestProfileSOCKSPort(s.config.Profiles, unifiedPort)
}

// ProfileSOCKSConfigs returns the current profile list resolved against
// unifiedPort. It is used by SOCKSManager to reconcile dedicated listeners.
func (s *Service) ProfileSOCKSConfigs(unifiedPort int) []ProfileSOCKSConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	return ResolveProfileSOCKSPorts(s.config.Profiles, unifiedPort)
}

func profileDisplayName(profile store.Profile) string {
	if name := strings.TrimSpace(profile.Name); name != "" {
		return name
	}
	return profile.ID
}

func validateProfileSOCKSPort(profiles []store.Profile, profileID string, unifiedPort, port int) error {
	if port < 1 || port > 65535 {
		return errors.New("独立 SOCKS5 端口必须在 1 到 65535 之间")
	}
	if port == unifiedPort {
		return errors.New("独立 SOCKS5 端口不能与统一入口端口相同")
	}
	for _, other := range profiles {
		if other.ID == profileID || other.SOCKSPort == 0 {
			continue
		}
		if other.SOCKSPort == port {
			return fmt.Errorf("独立 SOCKS5 端口 %d 已被接入点「%s」占用", port, profileDisplayName(other))
		}
	}
	return nil
}

// UnifiedSOCKSPortConflict lets the settings editor retain the previous
// unified port while saving unrelated edits.
type UnifiedSOCKSPortConflict struct {
	Port        int
	ProfileName string
}

func (e *UnifiedSOCKSPortConflict) Error() string {
	return fmt.Sprintf("统一入口端口 %d 已被接入点「%s」的独立 SOCKS5 端口占用", e.Port, e.ProfileName)
}

func validateUnifiedSOCKSPort(profiles []store.Profile, unifiedPort int) error {
	for _, profile := range profiles {
		if profile.SOCKSPort == unifiedPort && unifiedPort > 0 {
			return &UnifiedSOCKSPortConflict{Port: unifiedPort, ProfileName: profileDisplayName(profile)}
		}
	}
	return nil
}

// dialProfileTunnel forwards through profileID only. Unlike the unified
// ingress, it bypasses route selection so overlapping resources on two
// profiles can be used at the same time by dialing different local ports. An
// unmatched name is resolved only by this profile's own gateway DNS/published
// hosts and matched only against this profile's resources.
func (s *Service) dialProfileTunnel(ctx context.Context, profileID, network, address string) (net.Conn, error) {
	target, err := routing.ParseTarget(network, address)
	if err != nil {
		return nil, err
	}
	dest := target.Address()
	const source = "独立 SOCKS5"

	conn, err := s.dialTunnelProfile(ctx, source, "", target, profileID, true)
	if err == nil {
		return conn, nil
	}
	if !errors.Is(err, errProfileNoMatch) {
		return nil, err
	}
	if _, isIP := netip.ParseAddr(target.Host); isIP == nil {
		s.logs.Addf(LogWarn, "[分流] %s -> 未匹配已拒绝 %s", source, dest)
		return nil, routing.ErrUnmatched
	}
	results, lookupErr := s.lookupInternalByProfile(ctx, target.Host, profileID)
	if errors.Is(lookupErr, routing.ErrOffline) || errors.Is(lookupErr, vpn.ErrSessionExpired) || ctx.Err() != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, lookupErr
	}
	var addresses []netip.Addr
	for _, result := range results {
		for _, address := range result.addresses {
			ip := address.Unmap()
			if !ip.Is4() || slices.Contains(addresses, ip) {
				continue
			}
			addresses = append(addresses, ip)
			literal := target
			literal.Host = ip.String()
			conn, err := s.dialTunnelProfile(ctx, source, target.Address(), literal, profileID, true)
			if err == nil {
				return conn, nil
			}
			if errors.Is(err, errProfileNoMatch) {
				continue
			}
			return nil, err
		}
	}
	if len(addresses) > 0 {
		s.logs.Addf(LogWarn, "[分流] %s -> 未匹配已拒绝 %s（内网地址 %s 不在接入点的资源范围内）", source, dest, formatAddresses(addresses))
	} else {
		s.logs.Addf(LogWarn, "[分流] %s -> 未匹配已拒绝 %s", source, dest)
	}
	return nil, routing.ErrUnmatched
}
