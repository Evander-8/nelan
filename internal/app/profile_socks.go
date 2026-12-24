package app

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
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
// profiles can be used at the same time by dialing different local ports.
func (s *Service) dialProfileTunnel(ctx context.Context, profileID, network, address string) (net.Conn, error) {
	target, err := routing.ParseTarget(network, address)
	if err != nil {
		return nil, err
	}
	dest := target.Address()
	const source = "独立 SOCKS5"

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	index := s.profileIndex(profileID)
	if index < 0 {
		s.mu.Unlock()
		return nil, errors.New("接入点已删除")
	}
	profile := s.config.Profiles[index]
	if !profile.SOCKSEnabled {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	profileName := profileDisplayName(profile)
	current := s.connections[profileID]
	disabled := maps.Clone(profile.Disabled)
	var resources []routing.Resource
	if current != nil {
		resources = current.resources
	}
	res, disabledMatch, matched := findMatchingResource(resources, disabled, target)
	if !matched {
		s.logs.Addf(LogWarn, "[分流] %s -> 未匹配已拒绝 %s", source, dest)
		s.mu.Unlock()
		return nil, routing.ErrUnmatched
	}
	if disabledMatch {
		s.logs.Addf(LogWarn, "[分流] %s -> 已拦截（应用已停用） %s", source, dest)
		s.mu.Unlock()
		return nil, routing.ErrDisabled
	}
	if current == nil || current.status != Online || current.session == nil {
		s.logs.Addf(LogWarn, "[分流] %s -> 已拦截（接入点未连接） %s", source, dest)
		s.mu.Unlock()
		return nil, routing.ErrOffline
	}
	session := current.session
	appName := strings.TrimSpace(res.AppName)
	s.mu.Unlock()

	scope := formatTunnelScope(profileName, appName)
	conn, err := session.DialContext(vpn.WithDisabledApps(ctx, disabled), target.Network, target.Address())
	if err != nil {
		s.logs.Addf(LogWarn, "[分流] %s -> 隧道失败%s %s：%s", source, scope, dest, vpn.ErrorDetail(err))
		if errors.Is(err, vpn.ErrSessionExpired) {
			s.handleSessionExpired(profileID, current)
		}
		return nil, err
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	index = s.profileIndex(profileID)
	currentNow := s.connections[profileID]
	var routeErr error
	if index < 0 || currentNow != current || current.status != Online || !s.config.Profiles[index].SOCKSEnabled {
		routeErr = errors.New("拨号期间目标路由已变更")
	} else {
		disabledNow := s.config.Profiles[index].Disabled
		if !maps.Equal(disabled, disabledNow) {
			routeErr = errors.New("拨号期间目标路由已变更")
		} else if _, disabledNowMatch, matchedNow := findMatchingResource(current.resources, disabledNow, target); !matchedNow || disabledNowMatch {
			routeErr = errors.New("拨号期间目标路由已变更")
		}
	}
	if routeErr != nil {
		s.mu.Unlock()
		_ = conn.Close()
		s.logs.Addf(LogWarn, "[分流] %s -> 隧道失败%s %s：%v", source, scope, dest, routeErr)
		return nil, routeErr
	}
	tracked := &flow{Conn: conn, service: s, target: target, profileID: profileID, pinned: true}
	s.flows[tracked] = struct{}{}
	s.activeFlows.Store(int64(len(s.flows)))
	s.totalConns.Add(1)
	s.signalLocked()
	s.mu.Unlock()

	s.logs.Addf(LogInfo, "[分流] %s -> 隧道%s %s", source, scope, dest)
	return tracked, nil
}
