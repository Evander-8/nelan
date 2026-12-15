package atrust

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/mythologyli/zju-connect/client/atrust/auth"
	"github.com/mythologyli/zju-connect/underlay"

	"nelan/internal/tun"
)

type AuthOption struct {
	AuthType    string // e.g. "auth/psw", "auth/smsCheckCode", "auth/cas", "auth/httpsOauth2"
	AuthName    string // gateway display name
	LoginDomain string // auth domain
	Supported   bool   // whether nelan supports this AuthType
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

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// DetectGateway queries the gateway's advertised authentication options.
func DetectGateway(ctx context.Context, gateway string) ([]AuthOption, error) {
	u, err := normalizeGatewayURL(gateway)
	if err != nil {
		return nil, err
	}
	autoDetect := tun.Supported() && !isLoopbackHost(u.Hostname())
	transport, err := underlay.New(underlay.Options{AutoDetect: autoDetect})
	if err != nil {
		return nil, errors.New("无法初始化网关网络连接")
	}
	defer transport.Close()
	if autoDetect {
		transport.ExcludeIP(tun.InterfaceAddress().AsSlice())
	}
	detectCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	sess := auth.NewSessionContext(detectCtx, u.Host, nil, transport.DialContext)
	list, err := sess.GetAuthInfoList()
	if err != nil {
		if detectCtx.Err() != nil {
			return nil, localizeContextError(detectCtx.Err(), "探测网关认证方式超时，请检查网关地址和网络连接", "已取消探测网关认证方式")
		}
		return nil, errors.New("无法获取网关认证方式，请检查网关地址和网络连接")
	}
	return buildAuthOptions(list), nil
}

func buildAuthOptions(list []auth.AuthInfo) []AuthOption {
	options := make([]AuthOption, 0, len(list))
	seen := make(map[[2]string]int, len(list))
	for _, item := range list {
		authType := strings.TrimSpace(item.AuthType)
		if authType == "" {
			continue
		}
		loginDomain := strings.TrimSpace(item.LoginDomain)
		authName := strings.TrimSpace(item.AuthName)
		key := [2]string{authType, loginDomain}
		if idx, ok := seen[key]; ok {
			if options[idx].AuthName == "" && authName != "" {
				options[idx].AuthName = authName
			}
			continue
		}
		seen[key] = len(options)
		options = append(options, AuthOption{
			AuthType:    authType,
			AuthName:    authName,
			LoginDomain: loginDomain,
			Supported:   isSupportedMethod(authType),
		})
	}
	return options
}
