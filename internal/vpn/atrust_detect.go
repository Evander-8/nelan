package vpn

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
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

// DetectGateway queries the gateway's advertised authentication options.
func DetectGateway(ctx context.Context, gateway string) (GatewayAuth, error) {
	return DetectGatewayWithSPA(ctx, gateway, "")
}

// DetectGatewayWithSPA queries the gateway's advertised authentication options,
// using an optional SPA security code when service hiding is enabled.
func DetectGatewayWithSPA(ctx context.Context, gateway, spaCode string) (GatewayAuth, error) {
	u, port, err := ParseGateway(gateway)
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
		spa.controllerAddr = net.JoinHostPort(u.Hostname(), strconv.Itoa(port))
		dial = spa.DialContext
	}
	detectCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	sess := newATrustPwdSession(atrustAuthHost(u, port), dial, nil)
	defer sess.httpClient.CloseIdleConnections()
	sess.httpClient.CheckRedirect = sameGatewayRedirect
	// Match the login request without submitting credentials or continuing
	// into the authentication chain.
	config, err := sess.fetchAuthConfig(detectCtx, configLogin)
	if err != nil {
		if detectCtx.Err() != nil {
			return GatewayAuth{}, localizeContextError(detectCtx.Err(), "探测网关认证方式超时，请检查网关地址和网络连接", "已取消探测网关认证方式")
		}
		return GatewayAuth{}, discoveryError(err)
	}
	if len(config.AuthServerInfoList) == 0 {
		return GatewayAuth{}, errors.New("网关未返回认证源列表，请确认接入地址或手动选择认证方式")
	}
	return config.gatewayAuth(), nil
}

func sameGatewayRedirect(req *http.Request, via []*http.Request) error {
	if len(via) == 0 || len(via) >= 5 || !isHTTPS(req.URL) || !isHTTPS(via[0].URL) || !SameGatewayAddress(req.URL.Host, via[0].URL.Host) {
		return http.ErrUseLastResponse
	}
	return nil
}

// Avoid showing the transport error verbatim: URL errors can contain
// credentials, redirect queries, and gateway-generated headers.
func discoveryError(err error) error {
	var status *atrustHTTPError
	var rejection *atrustConfigRejection
	var dns *net.DNSError
	var network net.Error
	var record tls.RecordHeaderError
	var unknownAuth x509.UnknownAuthorityError
	var invalidCert x509.CertificateInvalidError
	var hostErr x509.HostnameError
	switch {
	case errors.As(err, &unknownAuth), errors.As(err, &invalidCert), errors.As(err, &hostErr):
		return errors.New("网关 TLS 证书校验失败，请检查网关证书或通过 NELAN_CA_CERT 指定公司根 CA")
	case errors.As(err, &status):
		switch {
		case status.status >= 300 && status.status < 400:
			return fmt.Errorf("认证配置请求被重定向（HTTP %d），请使用 aTrust 网关地址", status.status)
		case status.status == 401 || status.status == 403:
			return fmt.Errorf("网关拒绝读取认证配置（HTTP %d），请核对访问权限及 SPA 安全码", status.status)
		default:
			return fmt.Errorf("获取认证配置时网关返回 HTTP %d，请核对地址和端口", status.status)
		}
	case errors.As(err, &rejection):
		return fmt.Errorf("网关拒绝获取认证配置（错误码 %d），请核对网关和 SPA 设置", rejection.code)
	case errors.Is(err, errATrustConfigFormat):
		return errors.New("网关未返回有效的 aTrust 认证配置，请确认地址和端口，勿使用登录门户网址")
	case errors.Is(err, errATrustOversized):
		return errors.New("网关认证配置响应过大（上限 1 MiB）")
	case errors.As(err, &dns):
		return errors.New("无法解析网关域名，请检查域名和 DNS 设置")
	case errors.As(err, &network) && network.Timeout():
		return errors.New("连接网关超时，请检查端口、网络和 SPA 安全码")
	case errors.Is(err, syscall.ECONNREFUSED):
		return errors.New("网关拒绝连接，请核对 HTTPS 端口及 SPA 安全码")
	case errors.As(err, &record) || strings.Contains(err.Error(), "tls:") || strings.Contains(err.Error(), "HTTP response to HTTPS"):
		return errors.New("网关 TLS 握手失败，请核对 HTTPS 端口和网关协议")
	default:
		return errors.New("获取认证配置时连接中断，请检查网络及网关是否要求 SPA 安全码")
	}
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
