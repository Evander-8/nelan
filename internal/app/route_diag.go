package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"nelan/internal/routing"
)

type RouteVerdict string

const (
	RouteMatched   RouteVerdict = "matched"
	RouteDisabled  RouteVerdict = "disabled"
	RouteOffline   RouteVerdict = "offline"
	RouteConflict  RouteVerdict = "conflict"
	RouteUnmatched RouteVerdict = "unmatched"
	RouteInvalid   RouteVerdict = "invalid"
)

type RouteCandidate struct {
	ProfileID   string
	ProfileName string
	Online      bool
	AppID       string
	AppName     string
	Disabled    bool
	RuleSummary string // e.g. "gitlab.corp.example.com · 443 tcp" or "10.20.0.10 · 22 tcp"
}

type RouteTestResult struct {
	Input       string
	Normalized  string // e.g. "gitlab.corp.example.com:443"
	Verdict     RouteVerdict
	ProfileID   string
	ProfileName string
	AppID       string
	AppName     string
	RuleSummary string
	Message     string // crisp localized explanation of the effective routing action!
	Candidates  []RouteCandidate
	Target      routing.Target
}

// TestRoute evaluates how rawInput would be routed right now without mutating
// service state or active conflicts.
func (s *Service) TestRoute(rawInput string) RouteTestResult {
	result := RouteTestResult{Input: rawInput}
	target, invalidMsg := parseDiagnosticTarget(rawInput)
	if invalidMsg != "" {
		result.Verdict = RouteInvalid
		result.Message = invalidMsg
		return result
	}
	result.Normalized = target.Address()
	result.Target = target

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		result.Verdict = RouteInvalid
		result.Message = "客户端已关闭"
		return result
	}

	routes := s.routes

	var selectedID string
	var selectErr error
	if routes == nil {
		selectErr = routing.ErrUnmatched
	} else {
		selectedID, selectErr = routes.Select(target)
	}

	profileNames := make(map[string]string, len(s.config.Profiles))
	candidates := make([]RouteCandidate, 0, len(s.config.Profiles))
	for _, profile := range s.config.Profiles {
		profileNames[profile.ID] = profile.Name
		current := s.connections[profile.ID]
		if current == nil || len(current.resources) == 0 {
			continue
		}
		res, disabled, ok := findMatchingResource(current.resources, profile.Disabled, target)
		if !ok {
			continue
		}
		candidates = append(candidates, RouteCandidate{
			ProfileID:   profile.ID,
			ProfileName: profile.Name,
			Online:      current.status == Online,
			AppID:       res.AppID,
			AppName:     res.AppName,
			Disabled:    disabled,
			RuleSummary: formatRuleSummary(res),
		})
	}
	result.Candidates = candidates

	var savedChoiceID string
	for _, choice := range s.config.Choices {
		if choice.Target == target {
			savedChoiceID = choice.ProfileID
			break
		}
	}

	if selectErr == nil {
		result.Verdict = RouteMatched
		result.ProfileID = selectedID
		result.ProfileName = profileNames[selectedID]
		if cand, ok := findCandidateByProfile(candidates, selectedID); ok {
			result.AppID = cand.AppID
			result.AppName = cand.AppName
			result.RuleSummary = cand.RuleSummary
		}
		appDisplay := displayAppName(result.AppName, result.AppID)
		switch {
		case result.ProfileName != "" && appDisplay != "":
			result.Message = fmt.Sprintf("已匹配接入点「%s」的应用「%s」，将通过隧道转发", result.ProfileName, appDisplay)
		case result.ProfileName != "":
			result.Message = fmt.Sprintf("已匹配接入点「%s」，将通过隧道转发", result.ProfileName)
		default:
			result.Message = fmt.Sprintf("已匹配接入点 %s，将通过隧道转发", selectedID)
		}
		return result
	}

	var conflict *routing.Conflict
	if errors.As(selectErr, &conflict) {
		result.Verdict = RouteConflict
		for _, cand := range candidates {
			if slices.Contains(conflict.Candidates, cand.ProfileID) {
				result.AppID = cand.AppID
				result.AppName = cand.AppName
				result.RuleSummary = cand.RuleSummary
				break
			}
		}
		result.Message = fmt.Sprintf("匹配到 %d 个在线接入点（路由冲突），请选择归属接入点，或改用接入点独立 SOCKS5 端口", len(conflict.Candidates))
		return result
	}

	if errors.Is(selectErr, routing.ErrDisabled) {
		result.Verdict = RouteDisabled
		var picked RouteCandidate
		var found bool
		if savedChoiceID != "" {
			picked, found = findCandidateByProfile(candidates, savedChoiceID)
		}
		if !found {
			for _, cand := range candidates {
				if cand.Disabled {
					picked = cand
					found = true
					break
				}
			}
		}
		if found {
			result.ProfileID = picked.ProfileID
			result.ProfileName = picked.ProfileName
			result.AppID = picked.AppID
			result.AppName = picked.AppName
			result.RuleSummary = picked.RuleSummary
		}
		appDisplay := displayAppName(result.AppName, result.AppID)
		switch {
		case appDisplay != "" && result.ProfileName != "":
			result.Message = fmt.Sprintf("目标应用「%s」（接入点「%s」）已停用，请求将被拒绝", appDisplay, result.ProfileName)
		case result.ProfileName != "":
			result.Message = fmt.Sprintf("接入点「%s」中的目标应用已停用，请求将被拒绝", result.ProfileName)
		default:
			result.Message = "目标应用已停用，请求将被拒绝"
		}
		return result
	}

	if errors.Is(selectErr, routing.ErrOffline) {
		result.Verdict = RouteOffline
		var picked RouteCandidate
		var found bool
		if savedChoiceID != "" {
			picked, found = findCandidateByProfile(candidates, savedChoiceID)
			if !found {
				result.ProfileID = savedChoiceID
				result.ProfileName = profileNames[savedChoiceID]
			}
		} else {
			for _, cand := range candidates {
				if !cand.Online && !cand.Disabled {
					picked = cand
					found = true
					break
				}
			}
		}
		if found {
			result.ProfileID = picked.ProfileID
			result.ProfileName = picked.ProfileName
			result.AppID = picked.AppID
			result.AppName = picked.AppName
			result.RuleSummary = picked.RuleSummary
		}
		switch {
		case result.ProfileName != "":
			result.Message = fmt.Sprintf("目标接入点「%s」未连接，请求将被拒绝", result.ProfileName)
		case result.ProfileID != "":
			result.Message = fmt.Sprintf("已固定的接入点 %s 不存在或未连接，请求将被拒绝", result.ProfileID)
		default:
			result.Message = "目标接入点未连接，请求将被拒绝"
		}
		return result
	}

	result.Verdict = RouteUnmatched
	result.Message = unmatchedMessage()
	return result
}

// ResolveRoute continues an unmatched TestRoute result the way connections do:
// it asks the resolving gateways for the internal addresses of the host and
// tests those only against the same gateway's resources. It returns result
// unchanged when that adds nothing, and may wait for the network.
func (s *Service) ResolveRoute(ctx context.Context, result RouteTestResult) RouteTestResult {
	if result.Verdict != RouteUnmatched {
		return result
	}
	results, _ := s.lookupInternalByProfile(ctx, result.Target.Host, "")
	var addresses []netip.Addr
	for _, candidateResult := range results {
		for _, address := range candidateResult.addresses {
			ip := address.Unmap()
			if !ip.Is4() || slices.Contains(addresses, ip) {
				continue
			}
			addresses = append(addresses, ip)
			literal := result.Target
			literal.Host = ip.String()
			resolved, ok := s.routeResultForProfile(candidateResult.profileID, literal)
			if !ok {
				continue
			}
			resolved.Input, resolved.Normalized = result.Input, result.Normalized
			resolved.Message = fmt.Sprintf("内网解析为 %s，%s", ip, resolved.Message)
			return resolved
		}
	}
	if len(addresses) > 0 {
		result.Message = fmt.Sprintf("内网解析为 %s，不在任何接入点的资源范围内；%s", formatAddresses(addresses), result.Message)
	}
	return result
}

func (s *Service) routeResultForProfile(profileID string, target routing.Target) (RouteTestResult, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	index := s.profileIndex(profileID)
	if index < 0 || s.closed {
		return RouteTestResult{}, false
	}
	profile := s.config.Profiles[index]
	current := s.connections[profileID]
	var resources []routing.Resource
	if current != nil {
		resources = current.resources
	}
	res, disabled, matched := findMatchingResource(resources, profile.Disabled, target)
	if !matched {
		return RouteTestResult{}, false
	}
	online := current != nil && current.status == Online
	result := RouteTestResult{
		Input:       target.Address(),
		Normalized:  target.Address(),
		ProfileID:   profile.ID,
		ProfileName: profile.Name,
		AppID:       res.AppID,
		AppName:     res.AppName,
		RuleSummary: formatRuleSummary(res),
		Target:      target,
		Candidates: []RouteCandidate{{
			ProfileID:   profile.ID,
			ProfileName: profile.Name,
			Online:      online,
			AppID:       res.AppID,
			AppName:     res.AppName,
			Disabled:    disabled,
			RuleSummary: formatRuleSummary(res),
		}},
	}
	appDisplay := displayAppName(res.AppName, res.AppID)
	if disabled {
		result.Verdict = RouteDisabled
		switch {
		case appDisplay != "" && profile.Name != "":
			result.Message = fmt.Sprintf("目标应用「%s」（接入点「%s」）已停用，请求将被拒绝", appDisplay, profile.Name)
		case profile.Name != "":
			result.Message = fmt.Sprintf("接入点「%s」中的目标应用已停用，请求将被拒绝", profile.Name)
		default:
			result.Message = "目标应用已停用，请求将被拒绝"
		}
		return result, true
	}
	if !online {
		result.Verdict = RouteOffline
		if profile.Name != "" {
			result.Message = fmt.Sprintf("目标接入点「%s」未连接，请求将被拒绝", profile.Name)
		} else {
			result.Message = "目标接入点未连接，请求将被拒绝"
		}
		return result, true
	}
	result.Verdict = RouteMatched
	switch {
	case profile.Name != "" && appDisplay != "":
		result.Message = fmt.Sprintf("已匹配接入点「%s」的应用「%s」，将通过隧道转发", profile.Name, appDisplay)
	case profile.Name != "":
		result.Message = fmt.Sprintf("已匹配接入点「%s」，将通过隧道转发", profile.Name)
	default:
		result.Message = fmt.Sprintf("已匹配接入点 %s，将通过隧道转发", profile.ID)
	}
	return result, true
}

func parseDiagnosticTarget(rawInput string) (routing.Target, string) {
	trimmed := strings.TrimSpace(rawInput)
	if trimmed == "" {
		return routing.Target{}, "请输入域名、IP 或 URL（例如 gitlab.corp.example.com 或 10.20.0.10:22）"
	}

	var hostPort string
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		u, err := url.Parse(trimmed)
		if err != nil || u.Hostname() == "" {
			return routing.Target{}, "URL 格式无效，请检查主机名或端口"
		}
		port := u.Port()
		if port == "" {
			if strings.EqualFold(u.Scheme, "http") {
				port = "80"
			} else {
				port = "443"
			}
		}
		hostPort = net.JoinHostPort(u.Hostname(), port)
	} else if _, _, err := net.SplitHostPort(trimmed); err == nil {
		hostPort = trimmed
	} else if ip, err := netip.ParseAddr(trimmed); err == nil && ip.Zone() == "" {
		hostPort = net.JoinHostPort(ip.Unmap().String(), "443")
	} else if !strings.ContainsAny(trimmed, ":[]") {
		hostPort = net.JoinHostPort(trimmed, "443")
	} else {
		hostPort = trimmed
	}

	target, err := routing.ParseTarget("tcp", hostPort)
	if err != nil {
		return routing.Target{}, "目标地址无效：" + err.Error()
	}
	return target, ""
}

func findMatchingResource(resources []routing.Resource, disabled map[string]bool, target routing.Target) (routing.Resource, bool, bool) {
	var firstDisabled routing.Resource
	var haveDisabled bool
	for _, res := range resources {
		if !res.Matches(target) {
			continue
		}
		if !disabled[res.AppID] {
			return res, false, true
		}
		if !haveDisabled {
			firstDisabled = res
			haveDisabled = true
		}
	}
	if haveDisabled {
		return firstDisabled, true, true
	}
	return routing.Resource{}, false, false
}

func findCandidateByProfile(candidates []RouteCandidate, profileID string) (RouteCandidate, bool) {
	for _, cand := range candidates {
		if cand.ProfileID == profileID {
			return cand, true
		}
	}
	return RouteCandidate{}, false
}

func formatRuleSummary(r routing.Resource) string {
	var host string
	switch {
	case r.Domain != "":
		host = r.Domain
	case r.First.IsValid() && r.Last.IsValid():
		first := r.First.Unmap()
		last := r.Last.Unmap()
		if first == last {
			host = first.String()
		} else {
			host = first.String() + "-" + last.String()
		}
	default:
		host = "-"
	}

	var port string
	if r.FirstPort == r.LastPort {
		port = strconv.Itoa(int(r.FirstPort))
	} else {
		port = fmt.Sprintf("%d-%d", r.FirstPort, r.LastPort)
	}

	proto := r.Protocol
	if proto == "" {
		proto = "tcp"
	}
	return fmt.Sprintf("%s · %s %s", host, port, proto)
}

func displayAppName(appName, appID string) string {
	if strings.TrimSpace(appName) != "" {
		return appName
	}
	return appID
}

func unmatchedMessage() string {
	return "未匹配任何接入点应用，系统代理下将直连，SOCKS5 下将被拒绝"
}
