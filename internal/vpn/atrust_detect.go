package vpn

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"
)

// GatewayAuth contains the gateway's primary authentication sources.
type GatewayAuth struct {
	DefaultDomain string
	Options       []AuthOption
}

type AuthOption struct {
	AuthType    string // e.g. "auth/psw", "auth/smsCheckCode", "auth/cas", "auth/httpsOauth2"
	AuthName    string // gateway display name
	LoginDomain string // auth domain
	Supported   bool   // whether nelan supports this AuthType
	loginURL    string // browser login endpoint for this specific source
}

// Choose keeps an explicit source exact. An empty domain requests the
// gateway default, then the first non-empty domain for the selected method.
// An empty method allows discovery to recommend any supported primary method.
func (g GatewayAuth) Choose(method, domain string) (AuthOption, bool) {
	method, domain = strings.TrimSpace(method), strings.TrimSpace(domain)
	var fallback AuthOption
	for _, opt := range g.Options {
		if !opt.Supported || method != "" && opt.AuthType != method {
			continue
		}
		if domain != "" {
			if opt.LoginDomain == domain {
				return opt, true
			}
			continue
		}
		if g.DefaultDomain != "" && opt.LoginDomain == g.DefaultDomain {
			return opt, true
		}
		if fallback.AuthType == "" || fallback.LoginDomain == "" && opt.LoginDomain != "" {
			fallback = opt
		}
	}
	return fallback, fallback.AuthType != ""
}

func isSupportedMethod(method string) bool {
	switch method {
	case "auth/psw", "auth/smsCheckCode", "auth/cas", "auth/httpsOauth2":
		return true
	default:
		return false
	}
}

func normalizeGatewayURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("请输入 HTTPS 网关地址，地址只包含主机和可选端口")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	gateway, err := url.Parse(raw)
	if err != nil || !isHTTPS(gateway) || gateway.Hostname() == "" || (gateway.Path != "" && gateway.Path != "/") || gateway.RawQuery != "" || gateway.Fragment != "" {
		return nil, errors.New("请输入 HTTPS 网关地址，地址只包含主机和可选端口")
	}
	if _, err := parseGatewayPort(gateway); err != nil {
		return nil, err
	}
	return gateway, nil
}

// DetectGateway queries the gateway's advertised authentication options.
func DetectGateway(ctx context.Context, gateway string) (GatewayAuth, error) {
	return DetectGatewayWithSPA(ctx, gateway, "")
}

// DetectGatewayWithSPA queries the gateway's advertised authentication options,
// using an optional SPA security code when service hiding is enabled.
func DetectGatewayWithSPA(ctx context.Context, gateway, spaCode string) (GatewayAuth, error) {
	u, err := normalizeGatewayURL(gateway)
	if err != nil {
		return GatewayAuth{}, err
	}
	spaCode = normalizeSPACode(spaCode)
	if spaCode != "" {
		if err := ValidateSPACode(spaCode); err != nil {
			return GatewayAuth{}, err
		}
	}
	transport, err := newGatewayTransport(u.Hostname())
	if err != nil {
		return GatewayAuth{}, err
	}
	defer transport.Close()
	dial := transport.DialContext
	if spaCode != "" {
		spa, spaErr := newSPADialer(spaCode, spaRandomDeviceID(), transport.DialContext)
		if spaErr != nil {
			return GatewayAuth{}, spaErr
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		spa.controllerAddr = net.JoinHostPort(u.Hostname(), port)
		dial = spa.DialContext
	}
	detectCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	sess := newATrustPwdSession(u.Host, dial, nil)
	defer sess.httpClient.CloseIdleConnections()
	config, err := sess.fetchAuthConfig(detectCtx, false, false)
	if err != nil {
		if detectCtx.Err() != nil {
			return GatewayAuth{}, localizeContextError(detectCtx.Err(), "探测网关认证方式超时，请检查网关地址和网络连接", "已取消探测网关认证方式")
		}
		return GatewayAuth{}, errors.New("无法获取网关认证方式，请检查网关地址和网络连接")
	}
	return config.gatewayAuth(), nil
}

func (config *atrustAuthConfig) gatewayAuth() GatewayAuth {
	// Older gateways omit firstAuth. Keep accepting their source list, and
	// tolerate a single method instead of an array.
	var first []string
	if len(config.FirstAuth) > 0 && json.Unmarshal(config.FirstAuth, &first) != nil {
		var method string
		_ = json.Unmarshal(config.FirstAuth, &method)
		first = []string{method}
	}
	primary := make(map[string]bool, len(first))
	for _, method := range first {
		if method = strings.TrimSpace(method); method != "" {
			primary[method] = true
		}
	}
	list := config.AuthServerInfoList
	options := make([]AuthOption, 0, len(list))
	seen := make(map[[2]string]int, len(list))
	for _, item := range list {
		authType := strings.TrimSpace(item.AuthType)
		if authType == "" || len(primary) > 0 && !primary[authType] {
			continue
		}
		loginDomain := strings.TrimSpace(item.LoginDomain)
		authName := strings.TrimSpace(item.AuthName)
		key := [2]string{authType, loginDomain}
		if idx, ok := seen[key]; ok {
			if options[idx].AuthName == "" && authName != "" {
				options[idx].AuthName = authName
			}
			if options[idx].loginURL == "" {
				options[idx].loginURL = item.LoginURL
			}
			continue
		}
		seen[key] = len(options)
		options = append(options, AuthOption{
			AuthType:    authType,
			AuthName:    authName,
			LoginDomain: loginDomain,
			Supported:   isSupportedMethod(authType),
			loginURL:    item.LoginURL,
		})
	}
	return GatewayAuth{DefaultDomain: strings.TrimSpace(config.DefaultDomain), Options: options}
}
