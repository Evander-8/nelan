//go:build windows

package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"syscall"

	"golang.org/x/sys/windows/registry"
)

const (
	// internetSettingsPath is the per-user WinInet proxy configuration.
	// HKCU needs no administrator rights.
	internetSettingsPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

	valueProxyEnable   = "ProxyEnable"
	valueProxyServer   = "ProxyServer"
	valueAutoConfigURL = "AutoConfigURL"

	// Internet option codes for wininet.dll's InternetSetOptionW.
	optionSettingsChanged = 39
	optionRefresh         = 37
)

var (
	wininet               = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOption = wininet.NewProc("InternetSetOptionW")
)

// registryBackend reads and writes the WinInet proxy values under HKCU.
type registryBackend struct{}

func newProxyBackend() (proxyBackend, error) { return &registryBackend{}, nil }

// ProxySupported reports whether the platform can configure the system proxy.
func ProxySupported() bool { return true }

func (b *registryBackend) Read(ctx context.Context) (*ProxySettings, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsPath, registry.QUERY_VALUE)
	if err != nil {
		return nil, fmt.Errorf("打开 Internet 设置注册表失败：%w", err)
	}
	defer key.Close()

	enable := 0
	if v, _, err := key.GetIntegerValue(valueProxyEnable); err == nil {
		enable = int(v)
	} else if !errors.Is(err, registry.ErrNotExist) {
		return nil, fmt.Errorf("读取 ProxyEnable 失败：%w", err)
	}
	server := ""
	if v, _, err := key.GetStringValue(valueProxyServer); err == nil {
		server = v
	} else if !errors.Is(err, registry.ErrNotExist) {
		return nil, fmt.Errorf("读取 ProxyServer 失败：%w", err)
	}
	pac := ""
	if v, _, err := key.GetStringValue(valueAutoConfigURL); err == nil {
		pac = v
	} else if !errors.Is(err, registry.ErrNotExist) {
		return nil, fmt.Errorf("读取 AutoConfigURL 失败：%w", err)
	}
	host, port := splitServer(server)
	// Windows uses one proxy value for both HTTP and HTTPS.
	ep := Endpoint{Enabled: enable != 0, Server: host, Port: port}
	return &ProxySettings{Services: []ServiceProxy{{
		Name:       "Internet",
		Web:        ep,
		Secure:     ep,
		PACEnabled: pac != "",
		PACURL:     pac,
	}}}, nil
}

func (b *registryBackend) WriteService(ctx context.Context, svc ServiceProxy) error {
	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("打开 Internet 设置注册表失败：%w", err)
	}
	defer key.Close()

	server := svc.Web.Server
	if svc.Web.Port > 0 {
		server = net.JoinHostPort(server, strconv.Itoa(svc.Web.Port))
	}
	if err := key.SetStringValue(valueProxyServer, server); err != nil {
		return fmt.Errorf("写入 ProxyServer 失败：%w", err)
	}
	var enable uint32
	if svc.Web.Enabled {
		enable = 1
	}
	if err := key.SetDWordValue(valueProxyEnable, enable); err != nil {
		return fmt.Errorf("写入 ProxyEnable 失败：%w", err)
	}
	return nil
}

// Notify asks WinInet to drop its cached proxy settings so running
// applications pick up the change. Best effort; the registry write itself
// is what persists.
func (b *registryBackend) Notify() {
	_, _, _ = procInternetSetOption.Call(0, optionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOption.Call(0, optionRefresh, 0, 0)
}

// splitServer splits a ProxyServer value into host and port. A value
// without a port keeps the whole string as the server, so restoring it
// writes back exactly what was read.
func splitServer(server string) (host string, port int) {
	if server == "" {
		return "", 0
	}
	h, portStr, err := net.SplitHostPort(server)
	if err != nil {
		return server, 0
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 || net.JoinHostPort(h, strconv.Itoa(p)) != server {
		return server, 0
	}
	return h, p
}
