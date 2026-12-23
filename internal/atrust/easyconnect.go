package atrust

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/client/easyconnect"
	"github.com/mythologyli/zju-connect/underlay"

	"nelan/internal/routing"
	"nelan/internal/tun"
)

type easyConnectClient struct {
	client   *easyconnect.Client
	tcpOnly  bool
	l3       *easyConnectL3Stack
	hosts    map[string][]net.IP
	resolver *net.Resolver
	expired  atomic.Bool
}

func (ec *easyConnectClient) isExpired() bool {
	if ec == nil {
		return true
	}
	return ec.expired.Load() || ec.l3.isExpired()
}

func (ec *easyConnectClient) Close() {
	if ec == nil {
		return
	}
	if ec.l3 != nil {
		_ = ec.l3.Close()
	}
	if ec.client != nil {
		ec.client.Close()
	}
}

func (ec *easyConnectClient) dialTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
	if ec.isExpired() {
		return nil, ErrSessionExpired
	}
	if ec.tcpOnly {
		return ec.client.DialTCP(ctx, addr)
	}
	return ec.l3.dialTCP(ctx, addr)
}

func (ec *easyConnectClient) dialDNS(ctx context.Context, network, address string) (net.Conn, error) {
	if ec.isExpired() {
		return nil, ErrSessionExpired
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("DNS 端口无效")
	}
	ip4 := net.ParseIP(host).To4()
	if ip4 == nil {
		return nil, errors.New("DNS 地址无效")
	}
	if ec.tcpOnly {
		return ec.client.DialTCP(ctx, &net.TCPAddr{IP: ip4, Port: port})
	}
	if strings.HasPrefix(network, "udp") {
		return ec.l3.dialUDP(ctx, &net.UDPAddr{IP: ip4, Port: port})
	}
	return ec.l3.dialTCP(ctx, &net.TCPAddr{IP: ip4, Port: port})
}

func connectEasyConnect(ctx context.Context, settings Settings, ask func(context.Context, Challenge) (Answer, error)) (*Session, error) {
	if settings.ResumeOnly {
		return nil, ErrSessionExpired
	}
	gateway, err := url.Parse(settings.Gateway)
	if err != nil || !isHTTPS(gateway) || gateway.Hostname() == "" {
		return nil, errors.New("网关地址无效")
	}
	port, err := parseGatewayPort(gateway)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(settings.Username) == "" || settings.Password == "" {
		return nil, errors.New("请输入 EasyConnect 账号和密码")
	}

	autoDetect := tun.Supported() && !isLoopbackHost(gateway.Hostname())
	transport, err := underlay.New(underlay.Options{AutoDetect: autoDetect})
	if err != nil {
		return nil, errors.New("无法初始化网关网络连接")
	}
	if tun.Supported() {
		transport.ExcludeIP(tun.InterfaceAddress().AsSlice())
	}

	loginCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	ec := easyconnect.NewClient(easyconnect.Options{
		Server: net.JoinHostPort(gateway.Hostname(), strconv.Itoa(port)),
		Auth: easyconnect.AuthOptions{
			Username: settings.Username,
			Password: settings.Password,
		},
		Resources: easyconnect.ResourceOptions{
			Fetch:          true,
			IncludeDomains: true,
		},
		UnderlayDialer:   transport,
		ChallengeHandler: challengeHandler(loginCtx, gateway, ask),
	})

	setupErr := runEasyConnectSetup(loginCtx, ec)
	if setupErr != nil {
		ec.Close()
		_ = transport.Close()
		if loginCtx.Err() != nil {
			return nil, localizeContextError(loginCtx.Err(), "登录或验证超时，请重新登录", "登录已取消")
		}
		return nil, localizeEasyConnectError(setupErr)
	}

	tcpOnly := ec.CanUseTCPTunnel()
	var l3 *easyConnectL3Stack
	if !tcpOnly {
		clientIP, ipErr := ec.IP()
		if ipErr != nil || clientIP.To4() == nil {
			ec.Close()
			_ = transport.Close()
			return nil, errors.New("EasyConnect 网关未分配虚拟 IP，且未启用 TCP 隧道")
		}
		l3Conn, connErr := ec.NewL3Conn()
		if connErr != nil {
			ec.Close()
			_ = transport.Close()
			return nil, localizeEasyConnectError(connErr)
		}
		l3, err = newEasyConnectL3Stack(l3Conn, clientIP)
		if err != nil {
			_ = l3Conn.Close()
			ec.Close()
			_ = transport.Close()
			return nil, fmt.Errorf("无法初始化 EasyConnect 隧道协议栈：%w", err)
		}
	}

	ipRes, _ := ec.IPResources()
	domainRes, _ := ec.DomainResources()
	resources := buildEasyConnectResources(ipRes, domainRes)

	rawHosts, _ := ec.DNSResource()
	hosts := normalizeEasyConnectHosts(rawHosts)

	wrapper := &easyConnectClient{
		client:  ec,
		tcpOnly: tcpOnly,
		l3:      l3,
		hosts:   hosts,
	}

	if servers, _ := ec.DNSServers(); len(servers) > 0 {
		validServers := filterIPv4Strings(servers)
		if len(validServers) > 0 {
			wrapper.resolver = &net.Resolver{
				PreferGo: true,
				Dial: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
					var lastErr error
					for _, server := range validServers {
						conn, err := wrapper.dialDNS(dialCtx, network, net.JoinHostPort(server, "53"))
						if err == nil {
							return conn, nil
						}
						if errors.Is(err, ErrSessionExpired) {
							markDNSExpired(dialCtx)
							return nil, err
						}
						lastErr = err
					}
					if lastErr != nil {
						return nil, lastErr
					}
					return nil, errors.New("接入点的 DNS 服务器无法访问")
				},
			}
		}
	}

	return &Session{
		ec:           wrapper,
		underlay:     transport,
		dialUnderlay: transport.DialContext,
		resources:    resources,
		hosts:        hosts,
		resolver:     wrapper.resolver,
	}, nil
}

func runEasyConnectSetup(ctx context.Context, ec *easyconnect.Client) error {
	done := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() {
		ec.Close()
	})
	defer stop()

	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Errorf("easyconnect setup panic: %v", r)
			}
		}()
		done <- ec.Setup()
	}()

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		ec.Close()
		return ctx.Err()
	}
}

func localizeEasyConnectError(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	switch {
	case errors.Is(err, easyconnect.ErrSangforShutdown):
		return errors.New("EasyConnect 网关已拒绝并终止当前会话")
	case errors.Is(err, easyconnect.ErrSangforReconnectLater):
		return errors.New("EasyConnect 网关繁忙或存在会话冲突，请稍后重试")
	case strings.Contains(msg, "easyconnect setup panic"):
		return errors.New("EasyConnect 网关响应异常，请检查网关地址和协议类型")
	case strings.Contains(msg, "Cert required") || strings.Contains(msg, "Cert verification failed"):
		return errors.New("该 EasyConnect 网关要求客户端证书认证，当前暂不支持")
	case strings.Contains(msg, "Not implemented auth"):
		return errors.New("该 EasyConnect 网关要求的认证方式暂不支持")
	case strings.Contains(msg, "SMS code verification failed"):
		return errors.New("短信验证码校验失败，请重试")
	case strings.Contains(msg, "TOTP verification failed"):
		return errors.New("动态口令（TOTP）校验失败，请重试")
	case strings.Contains(msg, "captcha"):
		return errors.New("图形验证码校验失败或已取消")
	case strings.Contains(msg, "Login failed"):
		return errors.New("EasyConnect 登录失败，请检查账号、密码或验证码")
	default:
		return errors.New("EasyConnect 登录失败，请检查网关、账号及验证信息")
	}
}

func isEasyConnectSessionExpiredError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrSessionExpired) || errors.Is(err, easyconnect.ErrSangforShutdown) || errors.Is(err, easyconnect.ErrSangforReconnectLater) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "TCP tunnel C02: unexpected response")
}

func normalizeECDomain(raw string) string {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if d == "" {
		return ""
	}
	// upstream easyconnect/parse.go strips "*" from wildcard hosts like "*.example.com",
	// leaving ".example.com"; restore "*." so nelan's routing matcher handles wildcards.
	if strings.HasPrefix(d, ".") {
		d = "*" + d
	}
	return d
}

func formatECIPRange(start, end netip.Addr) string {
	start, end = start.Unmap(), end.Unmap()
	if start == end {
		return start.String()
	}
	return start.String() + " - " + end.String()
}

func buildEasyConnectResources(ipResources []client.IPResource, domainResources client.DomainResources) []resource {
	out := make([]resource, 0, len(ipResources)+len(domainResources))
	for _, r := range ipResources {
		start, ok1 := netip.AddrFromSlice(r.IPMin)
		end, ok2 := netip.AddrFromSlice(r.IPMax)
		if !ok1 || !ok2 {
			continue
		}
		start, end = start.Unmap(), end.Unmap()
		if !start.IsValid() || !end.IsValid() || start.BitLen() != end.BitLen() || start.Compare(end) > 0 {
			continue
		}
		label := formatECIPRange(start, end)
		appID := "ec:ip:" + label
		if !validRule(appID, r.PortMin, r.PortMax) {
			continue
		}
		proto := strings.TrimSpace(r.Protocol)
		if proto == "" {
			continue
		}
		out = append(out, resource{
			Resource: routing.Resource{
				AppID:     appID,
				AppName:   label,
				First:     start,
				Last:      end,
				FirstPort: uint16(r.PortMin),
				LastPort:  uint16(r.PortMax),
				Protocol:  proto,
			},
		})
	}
	for rawDomain, rules := range domainResources {
		domain := normalizeECDomain(rawDomain)
		if domain == "" {
			continue
		}
		appID := "ec:domain:" + domain
		for _, r := range rules {
			if !validRule(appID, r.PortMin, r.PortMax) {
				continue
			}
			proto := strings.TrimSpace(r.Protocol)
			if proto == "" {
				continue
			}
			out = append(out, resource{
				Resource: routing.Resource{
					AppID:     appID,
					AppName:   domain,
					Domain:    domain,
					FirstPort: uint16(r.PortMin),
					LastPort:  uint16(r.PortMax),
					Protocol:  proto,
				},
			})
		}
	}
	return out
}

func normalizeEasyConnectHosts(raw map[string][]net.IP) map[string][]net.IP {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string][]net.IP, len(raw))
	for host, ips := range raw {
		key := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
		if key == "" {
			continue
		}
		for _, ip := range ips {
			if ip4 := ip.To4(); ip4 != nil {
				out[key] = append(out[key], ip4)
			}
		}
	}
	return out
}

func filterIPv4Strings(servers []string) []string {
	var out []string
	for _, s := range servers {
		s = strings.TrimSpace(s)
		if s == "" || s == "0.0.0.0" {
			continue
		}
		if ip := net.ParseIP(s); ip != nil && ip.To4() != nil {
			out = append(out, s)
		}
	}
	return out
}

func (ec *easyConnectClient) lookupIPv4(ctx context.Context, host string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4, nil
		}
		return nil, errors.New("EasyConnect 暂仅支持 IPv4 目标")
	}
	if ips := ec.hosts[host]; len(ips) > 0 {
		return ips[0], nil
	}
	if ec.resolver != nil {
		var dnsExpired atomic.Bool
		lookupCtx := context.WithValue(ctx, dnsExpiredKey{}, &dnsExpired)
		addresses, _ := ec.resolver.LookupIP(lookupCtx, "ip4", host+".")
		if dnsExpired.Load() {
			ec.expired.Store(true)
			return nil, ErrSessionExpired
		}
		for _, ip := range addresses {
			if ip4 := ip.To4(); ip4 != nil {
				return ip4, nil
			}
		}
	}
	return nil, errors.New("接入点无法解析目标域名")
}

func (ec *easyConnectClient) dial(ctx context.Context, target routing.Target, r resource) (net.Conn, error) {
	if ec.isExpired() {
		return nil, ErrSessionExpired
	}
	ip4, err := ec.lookupIPv4(ctx, target.Host)
	if err != nil {
		return nil, err
	}
	conn, err := ec.dialTCP(ctx, &net.TCPAddr{IP: ip4, Port: int(target.Port)})
	if err != nil {
		if isEasyConnectSessionExpiredError(err) || ec.isExpired() {
			ec.expired.Store(true)
			return nil, ErrSessionExpired
		}
		return nil, fmt.Errorf("接入点无法连接目标 %s", target.Address())
	}
	return conn, nil
}
