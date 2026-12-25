package vpn

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	easyConnectHTTPTimeout           = 30 * time.Second
	easyConnectResponseHeaderTimeout = 15 * time.Second
	easyConnectMaxAuthResponse       = 1 << 20
	easyConnectUserAgent             = "EasyConnect_windows"
	easyConnectMaxAuthSteps          = 8
	easyConnectMaxPwdChangeAttempts  = 3

	// Official EasyConnect portal status codes (jssdk/common/errcode.js):
	// 20046: hardware verification failed; binding application can be submitted.
	// 20200: binding application submitted; waiting for administrator approval.
	// 20202: a pending binding application already exists.
	ecHIDCodeVerificationFailed = "20046"
	ecHIDCodeSubmitted          = "20200"
	ecHIDCodeApprovalPending    = "20202"

	// Confirmed pwpErrorCode bit flags (EasyConnect Web SDK common/dto.js):
	// 2: password expired
	// 4: password expiration warning (non-blocking)
	// 16: initial password must be changed on first login
	ecPWPExpired = 2
	ecPWPWarning = 4
	ecPWPInitial = 16
)

var (
	errECHIDRequired            = errors.New("hardware ID required")
	errECSMSRequired            = errors.New("SMS code required")
	errECTOTPRequired           = errors.New("TOTP required")
	errECCertRequired           = errors.New("cert required")
	errECPasswordChangeRequired = errors.New("password change required")
	errECUnparsedResponse       = errors.New("unparsed gateway response")

	// ErrHIDApprovalPending indicates the gateway has not approved this device yet.
	ErrHIDApprovalPending = errors.New("硬件特征码等待管理员审批")
	// ErrHIDRegistrationRequired indicates the gateway requires a device binding application.
	ErrHIDRegistrationRequired = errors.New("网关要求提交设备绑定申请")
	// ErrPasswordChangeRequired indicates the gateway requires changing the password before continuing.
	ErrPasswordChangeRequired = errors.New("网关要求先修改密码")

	ecPerinfoLocationPattern = regexp.MustCompile(`(?i)Location\s*=\s*(https?://[^\s<>"']+/por/perinfo\.csp(?:\?[^\s<>"']*)?)`)
	ecCSRFVarPattern         = regexp.MustCompile(`(?is)(?:CSRF_RAND_CODE["']?\s*[:=]\s*["']([^"']+)["']|name=["']svpn_req_randcode["'][^>]*value=["']([^"']+)["'])`)
	ecMinLenPattern          = regexp.MustCompile(`(?is)MINLEN["']?\s*[:=]\s*["']?(\d+)`)
	ecJSAlertPattern         = regexp.MustCompile(`(?is)alert\s*\(\s*["']([^"']+)["']\s*\)`)
	ecHTMLTitlePattern       = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	ecPswMaskPattern         = regexp.MustCompile(`(?is)<\s*PswMask\s*>(.*?)</\s*PswMask\s*>`)
	ecTagNamePattern         = regexp.MustCompile(`<([A-Za-z][A-Za-z0-9_:-]{0,31})(?:[\s/>]|$)`)
	ecScriptStylePattern     = regexp.MustCompile(`(?is)<(script|style)\b[^>]*>.*?</(script|style)>`)
	ecAnyTagPattern          = regexp.MustCompile(`<[^>]+>`)
	ecSensitiveElemPattern   = regexp.MustCompile(`(?is)<(TwfID|RSA_ENCRYPT_KEY|RSA_ENCRYPT_EXP|CSRF_RAND_CODE|Cookie|Set-Cookie|Password|svpn_password|pripsw|newpsw|token|sid)\b[^>]*>.*?</(TwfID|RSA_ENCRYPT_KEY|RSA_ENCRYPT_EXP|CSRF_RAND_CODE|Cookie|Set-Cookie|Password|svpn_password|pripsw|newpsw|token|sid)>`)
)

type ecUnparsedError struct {
	msg string
}

func (e ecUnparsedError) Error() string { return e.msg }
func (e ecUnparsedError) Unwrap() error { return errECUnparsedResponse }

// PasswordChangeRequiredError carries a structured policy hint when a forced
// password change cannot be completed interactively (or is cancelled).
type PasswordChangeRequiredError struct {
	Code    int
	Message string
	URL     string
}

func (e *PasswordChangeRequiredError) Error() string {
	return formatEasyConnectPWPMessage(e.Code, e.Message, e.URL)
}

func (e *PasswordChangeRequiredError) Unwrap() error { return ErrPasswordChangeRequired }

func extractECPerinfoPolicy(reply ecAuthResponse) (code int, rawURL string, required bool) {
	if pwp := strings.TrimSpace(reply.PWPErrorCode); pwp != "" {
		if n, err := strconv.Atoi(pwp); err == nil && n > 0 {
			code = n
		}
	}
	for _, candidate := range []string{reply.Note, reply.Message} {
		if m := ecPerinfoLocationPattern.FindStringSubmatch(candidate); len(m) == 2 {
			rawURL = strings.TrimSpace(m[1])
			if u, err := url.Parse(rawURL); err == nil {
				if q := strings.TrimSpace(u.Query().Get("pwp_errorcode")); q != "" {
					if n, parseErr := strconv.Atoi(q); parseErr == nil && n > 0 {
						code = n
					}
				}
			}
			break
		}
	}
	if rawURL != "" {
		// An explicit perinfo.csp redirect with non-success Result requires action,
		// unless it's solely a non-blocking expiration warning (4) on a successful Result.
		if (reply.Result == "1" || reply.Result == "2") && code == ecPWPWarning {
			return code, rawURL, false
		}
		return code, rawURL, true
	}
	if code != 0 && (code&^ecPWPWarning) != 0 {
		return code, "", true
	}
	return code, "", false
}

func formatEasyConnectPWPMessage(code int, fallback, _ string) string {
	var reasons []string
	if code&ecPWPExpired != 0 {
		reasons = append(reasons, "密码已过期")
	}
	if code&ecPWPInitial != 0 {
		reasons = append(reasons, "首次登录需修改初始密码")
	}
	summary := ""
	switch {
	case len(reasons) > 0:
		summary = "EasyConnect 网关要求先修改密码：" + strings.Join(reasons, "、")
	case strings.TrimSpace(fallback) != "":
		summary = "EasyConnect 网关要求先修改密码：" + sanitizeDetail(fallback, 160)
	default:
		summary = "EasyConnect 网关密码策略要求先修改密码"
	}
	if code > 0 {
		summary += fmt.Sprintf("（pwp_errorcode=%d）", code)
	}
	return summary
}

func formatEasyConnectChangePwdErrorCode(code string) string {
	switch strings.TrimSpace(code) {
	case "20237", "20241", "20248":
		return "该账号不允许在 VPN 修改密码，请联系管理员"
	case "20239":
		return "当前密码不正确"
	case "20242":
		return "新密码长度不符合要求"
	case "20243":
		return "新密码不能包含用户名"
	case "20244":
		return "新密码必须包含数字"
	case "20245":
		return "新密码必须包含字母"
	case "20246":
		return "新密码必须包含特殊字符（!@#$%^&*()）"
	case "20247":
		return "新密码不能与旧密码相同"
	default:
		return ""
	}
}

func formatEasyConnectPswMask(mask int) string {
	return formatEasyConnectPolicyRules(mask, 0, "密码不符合网关策略")
}

func formatEasyConnectPolicyRules(mask, minLen int, prefix string) string {
	var rules []string
	if mask&1 != 0 {
		if minLen > 0 {
			rules = append(rules, fmt.Sprintf("至少 %d 位", minLen))
		} else {
			rules = append(rules, "长度未达最小要求")
		}
	}
	if mask&8 != 0 {
		rules = append(rules, "不能包含用户名")
	}
	if mask&32 != 0 {
		hasDetail := false
		if mask&64 != 0 {
			rules = append(rules, "需包含数字")
			hasDetail = true
		}
		if mask&128 != 0 {
			rules = append(rules, "需包含字母")
			hasDetail = true
		}
		if mask&256 != 0 {
			rules = append(rules, "需包含特殊字符（!@#$%^&*()）")
			hasDetail = true
		}
		if !hasDetail {
			rules = append(rules, "未满足复杂度要求")
		}
	} else {
		if mask&64 != 0 {
			rules = append(rules, "需包含数字")
		}
		if mask&128 != 0 {
			rules = append(rules, "需包含字母")
		}
		if mask&256 != 0 {
			rules = append(rules, "需包含特殊字符（!@#$%^&*()）")
		}
	}
	if mask&512 != 0 {
		rules = append(rules, "不能与旧密码相同")
	}
	if len(rules) == 0 {
		return fmt.Sprintf("%s（PswMask=%d）", prefix, mask)
	}
	return prefix + "：" + strings.Join(rules, "、")
}

type ecPerinfoPolicy struct {
	ErrorCode    string
	Message      string
	TwfID        string
	CSRFRandCode string
	MinLen       int
	EnableMask   int
}

type ecPerinfoXML struct {
	ErrorCode    string `xml:"ErrorCode"`
	Message      string `xml:"Message"`
	Note         string `xml:"Note"`
	TwfID        string `xml:"TwfID"`
	CSRFRandCode string `xml:"CSRF_RAND_CODE"`
	MinLen       string `xml:"MINLEN"`
	AllEnablePWP string `xml:"ALL_ENABLE_PWP"`
}

func parseECPerinfo(data []byte) ecPerinfoPolicy {
	var policy ecPerinfoPolicy
	trimmed := bytes.TrimPrefix(bytes.TrimSpace(data), []byte("\xef\xbb\xbf"))
	var doc ecPerinfoXML
	if xml.Unmarshal(trimmed, &doc) == nil {
		policy.ErrorCode = strings.TrimSpace(doc.ErrorCode)
		policy.Message = strings.TrimSpace(doc.Note)
		if policy.Message == "" {
			policy.Message = strings.TrimSpace(doc.Message)
		}
		policy.TwfID = strings.TrimSpace(doc.TwfID)
		policy.CSRFRandCode = strings.TrimSpace(doc.CSRFRandCode)
		if n, err := strconv.Atoi(strings.TrimSpace(doc.MinLen)); err == nil && n > 0 {
			policy.MinLen = n
		}
		if n, err := strconv.Atoi(strings.TrimSpace(doc.AllEnablePWP)); err == nil && n > 0 {
			policy.EnableMask = n
		}
	}
	raw := string(trimmed)
	if policy.CSRFRandCode == "" {
		if m := ecCSRFVarPattern.FindStringSubmatch(raw); len(m) >= 3 {
			if m[1] != "" {
				policy.CSRFRandCode = strings.TrimSpace(m[1])
			} else {
				policy.CSRFRandCode = strings.TrimSpace(m[2])
			}
		}
	}
	if policy.MinLen == 0 {
		if m := ecMinLenPattern.FindStringSubmatch(raw); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				policy.MinLen = n
			}
		}
	}
	return policy
}

func (p ecPerinfoPolicy) hint() string {
	if p.EnableMask > 0 {
		return formatEasyConnectPolicyRules(p.EnableMask, p.MinLen, "密码规则")
	}
	if p.MinLen > 0 {
		return fmt.Sprintf("网关要求密码长度至少 %d 位（具体复杂度以提交校验为准）", p.MinLen)
	}
	return ""
}

func (a *easyConnectAuthenticator) portalURL() string {
	host, port, err := net.SplitHostPort(a.server)
	if err == nil && port == "443" {
		return "https://" + host
	}
	return "https://" + a.server
}

// HIDApprovalPendingError carries the gateway's pending approval status without session tokens.
type HIDApprovalPendingError struct {
	Code      string
	Message   string
	AdminHint string
}

func (e *HIDApprovalPendingError) Error() string {
	var parts []string
	if msg := sanitizeDetail(e.Message, 160); msg != "" {
		parts = append(parts, msg)
	}
	if hint := sanitizeDetail(e.AdminHint, 120); hint != "" {
		parts = append(parts, "管理员提示："+hint)
	}
	if e.Code != "" {
		parts = append(parts, "错误码 "+e.Code)
	}
	if len(parts) == 0 {
		return "设备硬件特征码正在等待管理员审批，请获批后使用同一 MAC 重新连接"
	}
	return "设备硬件特征码待审批：" + strings.Join(parts, "，") + "。请获批后使用同一 MAC 重新连接"
}

func (e *HIDApprovalPendingError) Unwrap() error { return ErrHIDApprovalPending }

type easyConnectHIDOptions struct {
	HID        string
	MACAddress string
	Hostname   string
	Register   bool
}

// NormalizeHID validates and normalizes an explicit EasyConnect auth/hid value.
func NormalizeHID(raw string) (string, error) {
	hid := strings.TrimSpace(raw)
	if hid == "" {
		return "", nil
	}
	if utf8.RuneCountInString(hid) > 128 || !utf8.ValidString(hid) || strings.ContainsFunc(hid, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	}) {
		return "", errors.New("硬件特征码无效，请输入 1 至 128 个不含空格或控制字符的字符")
	}
	if _, err := hex.DecodeString(hid); err == nil {
		return strings.ToUpper(hid), nil
	}
	return hid, nil
}

// DetectLocalHIDDefaults returns a best-effort local MAC address (hyphen-separated)
// and hostname for EasyConnect auth/hid. Empty strings mean detection was unavailable.
func DetectLocalHIDDefaults() (mac, hostname string) {
	mac = detectLocalMAC(nil)
	if h, err := os.Hostname(); err == nil {
		h = strings.TrimSpace(h)
		if h != "" && len(h) <= 255 && utf8.ValidString(h) && !strings.ContainsFunc(h, unicode.IsControl) {
			hostname = h
		}
	}
	return mac, hostname
}

var virtualInterfaceTokens = []string{
	"nelan", "wintun", "tun", "tap", "utun",
	"vethernet", "hyper-v", "vmware", "vmnet", "vbox", "virtualbox",
	"wsl", "docker", "podman", "tailscale", "zerotier", "wireguard",
	"npcap", "bluetooth", "teredo", "isatap", "loopback",
}

func isLikelyVirtualInterface(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, token := range virtualInterfaceTokens {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func isUsableMAC(hw net.HardwareAddr) bool {
	if len(hw) != 6 {
		return false
	}
	// Reject multicast addresses (LSB of first octet set).
	if hw[0]&1 != 0 {
		return false
	}
	allZero := true
	for _, b := range hw {
		if b != 0 {
			allZero = false
			break
		}
	}
	return !allZero
}

func formatHIDMAC(hw net.HardwareAddr) string {
	return strings.ReplaceAll(hw.String(), ":", "-")
}

func detectLocalMAC(preferredIP net.IP) string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	return pickLocalMAC(ifaces, preferredIP)
}

func pickLocalMAC(ifaces []net.Interface, preferredIP net.IP) string {
	type candidate struct {
		iface net.Interface
		score int
	}
	if preferredIP != nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 || !isUsableMAC(iface.HardwareAddr) {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				var ip net.IP
				switch v := addr.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip != nil && ip.Equal(preferredIP) {
					return formatHIDMAC(iface.HardwareAddr)
				}
			}
		}
	}

	var candidates []candidate
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 || !isUsableMAC(iface.HardwareAddr) {
			continue
		}
		score := 0
		if !isLikelyVirtualInterface(iface.Name) {
			score += 2
		}
		// Prefer globally administered MAC over locally administered random MAC.
		if iface.HardwareAddr[0]&2 == 0 {
			score += 1
		}
		candidates = append(candidates, candidate{iface: iface, score: score})
	}
	if len(candidates) == 0 {
		return ""
	}
	slices.SortFunc(candidates, func(a, b candidate) int {
		if a.score != b.score {
			return b.score - a.score
		}
		if a.iface.Index != b.iface.Index {
			return a.iface.Index - b.iface.Index
		}
		return strings.Compare(a.iface.Name, b.iface.Name)
	})
	return formatHIDMAC(candidates[0].iface.HardwareAddr)
}

func (o easyConnectHIDOptions) form(preferredIP net.IP) (url.Values, string, string, error) {
	macAddress := strings.TrimSpace(o.MACAddress)
	if macAddress == "" {
		macAddress = detectLocalMAC(preferredIP)
		if macAddress == "" {
			return nil, "", "", errors.New("EasyConnect 网关要求硬件认证（auth/hid），但无法自动获取本机网卡 MAC，请在接入点「硬件认证」中手动填写")
		}
	}
	mac, err := net.ParseMAC(macAddress)
	if err != nil || len(mac) != 6 {
		return nil, "", "", errors.New("硬件特征码认证需要有效的 6 字节 MAC 地址（如 AA-BB-CC-DD-EE-FF 或 AA:BB:CC:DD:EE:FF）")
	}
	hostname := strings.TrimSpace(o.Hostname)
	if hostname == "" {
		hostname, err = os.Hostname()
		if err != nil {
			return nil, "", "", fmt.Errorf("无法获取本机主机名用于硬件特征码认证：%w", err)
		}
	}
	if hostname == "" || len(hostname) > 255 || !utf8.ValidString(hostname) || strings.ContainsFunc(hostname, unicode.IsControl) {
		return nil, "", "", errors.New("硬件认证主机名须为 1 至 255 字节的有效 UTF-8 文本，且不能包含控制字符")
	}
	// Matches EasyConnect M7.6.8R2's MAC branch (Mythologyli/zju-connect#170):
	// MD5 of raw 6 address bytes, uppercased hex. Used strictly for wire compatibility.
	// An explicit HID overrides the derived value so an already-bound device can be reused.
	hidValue, err := NormalizeHID(o.HID)
	if err != nil {
		return nil, "", "", err
	}
	if hidValue == "" {
		digest := md5.Sum(mac)
		hidValue = strings.ToUpper(hex.EncodeToString(digest[:]))
	}
	formattedMAC := formatHIDMAC(mac)
	return url.Values{
		"hid":        {hidValue},
		"hostname":   {base64.StdEncoding.EncodeToString([]byte(hostname))},
		"macaddress": {formattedMAC},
	}, formattedMAC, hostname, nil
}

// Structured XML reply keeps session tokens out of error messages.
type ecAuthResponse struct {
	XMLName         xml.Name `xml:"Auth"`
	ErrorCode       string   `xml:"ErrorCode"`
	Result          string   `xml:"Result"`
	NextAuth        string   `xml:"NextAuth"`
	NextService     string   `xml:"NextService"`
	Message         string   `xml:"Message"`
	Note            string   `xml:"Note"`
	AdminHint       string   `xml:"ADMIN_HINT"`
	UserPhone       string   `xml:"USER_PHONE"`
	TwfID           string   `xml:"TwfID"`
	RSAKey          string   `xml:"RSA_ENCRYPT_KEY"`
	RSAExponent     string   `xml:"RSA_ENCRYPT_EXP"`
	CSRFRandCode    string   `xml:"CSRF_RAND_CODE"`
	RandomImage     string   `xml:"RndImg"`
	VPNVersion      string   `xml:"VPNVERSION"`
	PWPErrorCode    string   `xml:"pwpErrorCode"`
	PWPRemain       string   `xml:"pwdRemaintm"`
	PswMask         string   `xml:"PswMask"`
	IsInPeriod      string   `xml:"IS_IN_PERIOD"`
	SmsSendInterval string   `xml:"SmsSendInterval"`
	CurrentPhone    string   `xml:"CURRENT_PHONE"`
}

func (r ecAuthResponse) failure(stage string) error {
	var parts []string
	msg := sanitizeDetail(r.Note, 160)
	if msg == "" {
		msg = sanitizeDetail(r.Message, 160)
	}
	if msg != "" {
		parts = append(parts, msg)
	}
	if hint := sanitizeDetail(r.AdminHint, 120); hint != "" {
		parts = append(parts, "管理员提示："+hint)
	}
	if code := strings.TrimSpace(r.ErrorCode); code != "" {
		parts = append(parts, "错误码 "+code)
	}
	if len(parts) == 0 {
		return fmt.Errorf("%s失败", stage)
	}
	return fmt.Errorf("%s失败：%s", stage, strings.Join(parts, "，"))
}

type easyConnectAuthenticator struct {
	server            string
	username          string
	password          string
	hid               easyConnectHIDOptions
	httpClient        *http.Client
	ask               func(context.Context, Challenge) (Answer, error)
	onPasswordChanged func(string)
	stopOnPWP         bool
	pendingPWP        *PasswordChangeRequiredError
	twfID             string
	localIPMu         sync.Mutex
	localIP           net.IP
}

func (a *easyConnectAuthenticator) recordLocalAddr(addr net.Addr) {
	if addr == nil {
		return
	}
	var ip net.IP
	switch v := addr.(type) {
	case *net.TCPAddr:
		ip = v.IP
	case *net.UDPAddr:
		ip = v.IP
	}
	if ip == nil {
		return
	}
	a.localIPMu.Lock()
	a.localIP = ip
	a.localIPMu.Unlock()
}

func (a *easyConnectAuthenticator) lastLocalIP() net.IP {
	a.localIPMu.Lock()
	defer a.localIPMu.Unlock()
	return a.localIP
}

func newEasyConnectHTTPClient(dial func(context.Context, string, string) (net.Conn, error)) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// Gateway control traffic must use the underlay even if HTTPS_PROXY
	// points at a local proxy that currently routes through this profile.
	transport.Proxy = nil
	transport.DialContext = dial
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	transport.ResponseHeaderTimeout = easyConnectResponseHeaderTimeout
	return &http.Client{
		Timeout:   easyConnectHTTPTimeout,
		Transport: transport,
	}
}

func authenticateEasyConnect(ctx context.Context, server string, settings Settings, dial func(context.Context, string, string) (net.Conn, error), ask func(context.Context, Challenge) (Answer, error)) (string, error) {
	httpClient := newEasyConnectHTTPClient(dial)
	defer httpClient.CloseIdleConnections()

	auth := &easyConnectAuthenticator{
		server:   server,
		username: settings.Username,
		password: settings.Password,
		hid: easyConnectHIDOptions{
			HID:        settings.HID,
			MACAddress: settings.HIDMAC,
			Hostname:   settings.HIDHostname,
			Register:   settings.HIDRegister,
		},
		httpClient:        httpClient,
		ask:               ask,
		onPasswordChanged: settings.OnPasswordChanged,
	}
	return auth.authenticate(ctx)
}

func changePasswordEasyConnect(ctx context.Context, settings Settings, req PasswordChangeRequest, ask func(context.Context, Challenge) (Answer, error)) error {
	gateway, port, err := ParseGateway(settings.Gateway)
	if err != nil {
		return err
	}
	if strings.TrimSpace(settings.Username) == "" {
		return errors.New("请输入 EasyConnect 账号")
	}
	transport, err := newGatewayTransport(gateway.Hostname())
	if err != nil {
		return err
	}
	defer transport.Close()
	httpClient := newEasyConnectHTTPClient(transport.DialContext)
	defer httpClient.CloseIdleConnections()

	changeCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	auth := &easyConnectAuthenticator{
		server:   net.JoinHostPort(gateway.Hostname(), strconv.Itoa(port)),
		username: settings.Username,
		password: req.OldPassword,
		hid: easyConnectHIDOptions{
			HID:        settings.HID,
			MACAddress: settings.HIDMAC,
			Hostname:   settings.HIDHostname,
			Register:   settings.HIDRegister,
		},
		httpClient: httpClient,
		ask:        ask,
		stopOnPWP:  true,
	}
	twfID, authErr := auth.authenticate(changeCtx)
	if authErr != nil && !errors.Is(authErr, errECPasswordChangeRequired) {
		if changeCtx.Err() != nil {
			return localizeContextError(changeCtx.Err(), "修改密码或验证超时，请重试", "已取消修改密码")
		}
		return authErr
	}
	if errors.Is(authErr, errECPasswordChangeRequired) && auth.twfID == "" {
		return auth.pendingPWP
	}
	if twfID != "" {
		auth.twfID = twfID
	}
	defer func() {
		// Best-effort logout; never turn a successful password change into an error.
		if auth.twfID != "" {
			_, _ = auth.doRequest(context.Background(), "/por/logout.csp?apiversion=1", url.Values{})
		}
	}()

	policy, err := auth.fetchPerinfoPolicy(changeCtx)
	if err != nil {
		return err
	}
	if err := auth.submitPasswordChange(changeCtx, req.OldPassword, req.NewPassword, policy); err != nil {
		return err
	}
	if settings.OnPasswordChanged != nil {
		settings.OnPasswordChanged(req.NewPassword)
	}
	return nil
}

func (a *easyConnectAuthenticator) authenticate(ctx context.Context) (twfID string, err error) {
	// login_auth issues a provisional TWFID; never return it on failure or pending approval.
	defer func() {
		if err != nil && !(a.stopOnPWP && errors.Is(err, errECPasswordChangeRequired)) {
			a.twfID = ""
		}
	}()

	err = a.loginAuthAndPassword(ctx)
	hidRegistrationAttempted := false
	passwordChangeCompleted := false
	for step := 0; err != nil && step < easyConnectMaxAuthSteps; step++ {
		switch {
		case errors.Is(err, errECPasswordChangeRequired):
			if a.stopOnPWP {
				return a.twfID, errECPasswordChangeRequired
			}
			if passwordChangeCompleted {
				if a.pendingPWP != nil {
					return "", a.pendingPWP
				}
				return "", ErrPasswordChangeRequired
			}
			newPwd, changeErr := a.handleForcedPasswordChange(ctx)
			if changeErr != nil {
				return "", changeErr
			}
			passwordChangeCompleted = true
			a.password = newPwd
			if a.onPasswordChanged != nil {
				a.onPasswordChanged(newPwd)
			}
			// Re-run authentication with the new password so the gateway issues a fresh authorized TwfID.
			a.twfID = ""
			a.pendingPWP = nil
			err = a.loginAuthAndPassword(ctx)
		case errors.Is(err, errECHIDRequired):
			err = a.loginHID(ctx, &hidRegistrationAttempted)
		case errors.Is(err, errECSMSRequired):
			err = a.loginSMS(ctx)
		case errors.Is(err, errECTOTPRequired):
			err = a.loginTOTP(ctx)
		case errors.Is(err, errECCertRequired):
			return "", errors.New("该 EasyConnect 网关要求客户端证书认证，当前暂不支持")
		default:
			return "", err
		}
	}
	if errors.Is(err, errECHIDRequired) || errors.Is(err, errECSMSRequired) || errors.Is(err, errECTOTPRequired) || errors.Is(err, errECCertRequired) || errors.Is(err, errECPasswordChangeRequired) {
		return "", errors.New("EasyConnect 认证步骤过多，请检查网关配置")
	}
	if err != nil {
		return "", err
	}
	if a.twfID == "" {
		return "", errors.New("EasyConnect 认证成功但未返回有效会话标识")
	}
	return a.twfID, nil
}

type ecHTTPResult struct {
	data        []byte
	contentType string
	finalPath   string
}

func (a *easyConnectAuthenticator) doRequest(ctx context.Context, path string, form url.Values) ([]byte, error) {
	res, err := a.doRequestMetaWithHeaders(ctx, path, form, nil)
	return res.data, err
}

func (a *easyConnectAuthenticator) doRequestMeta(ctx context.Context, path string, form url.Values) (ecHTTPResult, error) {
	return a.doRequestMetaWithHeaders(ctx, path, form, nil)
}

func (a *easyConnectAuthenticator) doRequestMetaWithHeaders(ctx context.Context, path string, form url.Values, headers map[string]string) (ecHTTPResult, error) {
	method := http.MethodGet
	var body io.Reader
	if form != nil {
		method = http.MethodPost
		body = strings.NewReader(form.Encode())
	}
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn != nil {
				a.recordLocalAddr(info.Conn.LocalAddr())
			}
		},
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), method, "https://"+a.server+path, body)
	if err != nil {
		return ecHTTPResult{}, err
	}
	if a.twfID != "" {
		req.Header.Set("Cookie", "TWFID="+a.twfID)
	}
	req.Header.Set("User-Agent", easyConnectUserAgent)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return ecHTTPResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ecHTTPResult{}, fmt.Errorf("网关返回 HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, easyConnectMaxAuthResponse+1))
	if err != nil {
		return ecHTTPResult{}, err
	}
	if len(data) > easyConnectMaxAuthResponse {
		return ecHTTPResult{}, errors.New("网关认证响应过大")
	}
	finalPath := ""
	if resp.Request != nil && resp.Request.URL != nil {
		finalPath = resp.Request.URL.Path
	}
	return ecHTTPResult{
		data:        data,
		contentType: strings.TrimSpace(resp.Header.Get("Content-Type")),
		finalPath:   finalPath,
	}, nil
}

func (a *easyConnectAuthenticator) requestAuth(ctx context.Context, path string, form url.Values) (ecAuthResponse, error) {
	var reply ecAuthResponse
	res, err := a.doRequestMeta(ctx, path, form)
	if err != nil {
		return reply, err
	}
	trimmed := bytes.TrimPrefix(bytes.TrimSpace(res.data), []byte("\xef\xbb\xbf"))
	if err := xml.Unmarshal(trimmed, &reply); err != nil {
		if fallback, ok := parseECAuthResponseLenient(trimmed); ok {
			return fallback, nil
		}
		return reply, formatUnparsedECResponseError("无法解析 EasyConnect 网关认证响应", res)
	}
	return reply, nil
}

// parseECAuthResponseLenient parses EasyConnect XML responses with any root tag
// (e.g. <ChangePwd>, <Response>, <Result>) or JSON payloads when strict <Auth>
// XML unmarshaling fails.
func parseECAuthResponseLenient(data []byte) (ecAuthResponse, bool) {
	var reply ecAuthResponse
	found := false
	trimmed := bytes.TrimPrefix(bytes.TrimSpace(data), []byte("\xef\xbb\xbf"))
	if len(trimmed) == 0 {
		return reply, false
	}

	assign := func(name, val string) {
		val = strings.TrimSpace(val)
		if val == "" {
			return
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "errorcode", "errcode":
			if reply.ErrorCode == "" {
				reply.ErrorCode = val
			}
			found = true
		case "result":
			if reply.Result == "" {
				reply.Result = val
			}
			found = true
		case "pswmask":
			if reply.PswMask == "" {
				reply.PswMask = val
			}
			found = true
		case "message", "msg", "errormsg", "errmsg", "tips", "reason", "description":
			if reply.Message == "" {
				reply.Message = val
			}
			found = true
		case "note":
			if reply.Note == "" {
				reply.Note = val
			}
			found = true
		case "admin_hint":
			if reply.AdminHint == "" {
				reply.AdminHint = val
			}
			found = true
		case "nextauth":
			if reply.NextAuth == "" {
				reply.NextAuth = val
			}
			found = true
		case "nextservice":
			if reply.NextService == "" {
				reply.NextService = val
			}
			found = true
		case "pwperrorcode":
			if reply.PWPErrorCode == "" {
				reply.PWPErrorCode = val
			}
			found = true
		case "twfid":
			if reply.TwfID == "" {
				reply.TwfID = val
			}
			found = true
		}
	}

	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	dec.Strict = false
	type xmlFrame struct {
		name string
		buf  strings.Builder
	}
	var stack []xmlFrame
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			for _, attr := range t.Attr {
				assign(attr.Name.Local, attr.Value)
			}
			stack = append(stack, xmlFrame{name: t.Name.Local})
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].buf.Write(t)
			}
		case xml.EndElement:
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				assign(top.name, top.buf.String())
			}
		}
	}
	if found && (reply.ErrorCode != "" || reply.Result != "" || reply.PswMask != "") {
		return reply, true
	}

	// JSON response support (some newer gateways answer .csp endpoints with JSON).
	if trimmed[0] == '{' {
		var obj map[string]any
		if json.Unmarshal(trimmed, &obj) == nil {
			for k, v := range obj {
				switch val := v.(type) {
				case string:
					assign(k, val)
				case float64:
					assign(k, strconv.FormatInt(int64(val), 10))
				case bool:
					if val {
						assign(k, "1")
					} else {
						assign(k, "0")
					}
				}
			}
			if found && (reply.ErrorCode != "" || reply.Result != "" || reply.PswMask != "") {
				return reply, true
			}
		}
	}

	// Fallback to tag regexes for malformed XML / non-UTF-8 declarations.
	raw := string(trimmed)
	xmlSummary := parseEasyConnectXML(raw)
	if xmlSummary.errorCode != "" || xmlSummary.result != "" || xmlSummary.message != "" || xmlSummary.nextAuth != "" || xmlSummary.nextService != "" {
		assign("errorcode", xmlSummary.errorCode)
		assign("result", xmlSummary.result)
		assign("message", xmlSummary.message)
		assign("nextauth", xmlSummary.nextAuth)
		assign("nextservice", xmlSummary.nextService)
		if m := ecPswMaskPattern.FindStringSubmatch(raw); len(m) == 2 {
			assign("pswmask", m[1])
		}
		if reply.ErrorCode != "" || reply.Result != "" || reply.PswMask != "" {
			return reply, true
		}
	}

	return reply, false
}

func extractSafeTagNames(raw string, limit int) []string {
	matches := ecTagNamePattern.FindAllStringSubmatch(raw, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, limit)
	var out []string
	for _, m := range matches {
		name := strings.ToLower(m[1])
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func extractSafeJSONKeys(data []byte, limit int) []string {
	var obj map[string]any
	if json.Unmarshal(data, &obj) != nil || len(obj) == 0 {
		return nil
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if len(keys) > limit {
		keys = keys[:limit]
	}
	return keys
}

func formatUnparsedECResponseError(prefix string, res ecHTTPResult) error {
	trimmed := bytes.TrimPrefix(bytes.TrimSpace(res.data), []byte("\xef\xbb\xbf"))
	raw := string(trimmed)
	var details []string
	if res.finalPath != "" {
		details = append(details, "path="+sanitizeDetail(res.finalPath, 80))
	}
	if res.contentType != "" {
		ct, _, _ := strings.Cut(res.contentType, ";")
		if ct = strings.TrimSpace(ct); ct != "" {
			details = append(details, "type="+sanitizeDetail(ct, 40))
		}
	}
	details = append(details, fmt.Sprintf("len=%d", len(trimmed)))

	if len(trimmed) > 0 {
		if m := ecJSAlertPattern.FindStringSubmatch(raw); len(m) == 2 {
			if alert := sanitizeDetail(m[1], 120); alert != "" {
				details = append(details, alert)
			}
		} else if m := ecHTMLTitlePattern.FindStringSubmatch(raw); len(m) == 2 {
			if title := sanitizeDetail(m[1], 80); title != "" {
				details = append(details, "title="+title)
			}
		} else if trimmed[0] == '{' {
			if keys := extractSafeJSONKeys(trimmed, 12); len(keys) > 0 {
				details = append(details, "keys="+strings.Join(keys, ","))
			}
		} else if strings.Contains(raw, "<") {
			if xmlDetail := formatEasyConnectXMLDetail("", raw); xmlDetail != "" {
				details = append(details, strings.TrimPrefix(xmlDetail, "："))
			} else {
				if tags := extractSafeTagNames(raw, 12); len(tags) > 0 {
					details = append(details, "tags="+strings.Join(tags, ","))
				}
				stripped := ecSensitiveElemPattern.ReplaceAllString(raw, " ")
				stripped = ecScriptStylePattern.ReplaceAllString(stripped, " ")
				stripped = ecAnyTagPattern.ReplaceAllString(stripped, " ")
				if preview := sanitizeDetail(stripped, 100); preview != "" {
					details = append(details, "text="+preview)
				}
			}
		} else {
			if plain := sanitizeDetail(raw, 120); plain != "" {
				details = append(details, plain)
			}
		}
	}
	return ecUnparsedError{msg: fmt.Sprintf("%s（%s）", prefix, strings.Join(details, "，"))}
}

func (a *easyConnectAuthenticator) handleAuthResponse(reply ecAuthResponse) error {
	if reply.TwfID != "" {
		a.twfID = reply.TwfID
	}
	// Detect forced password policy redirect before checking Result/ErrorCode,
	// because gateways return ErrorCode=1 with Location=.../por/perinfo.csp?pwp_errorcode=<mask>.
	if pwpCode, perinfoURL, required := extractECPerinfoPolicy(reply); required {
		note := reply.Note
		if strings.TrimSpace(note) == "" {
			note = reply.Message
		}
		if strings.Contains(strings.ToLower(note), "perinfo.csp") {
			note = ""
		}
		a.pendingPWP = &PasswordChangeRequiredError{
			Code:    pwpCode,
			Message: note,
			URL:     perinfoURL,
		}
		return errECPasswordChangeRequired
	}
	// 20021 (relogin) is treated as success by the portal when Result is 1 or 2.
	if reply.ErrorCode != "" && reply.ErrorCode != "1" && reply.ErrorCode != "20021" {
		return reply.failure("EasyConnect 登录")
	}
	if reply.Result != "1" && reply.Result != "2" {
		return reply.failure("EasyConnect 登录")
	}
	service := strings.TrimSpace(reply.NextService)
	next := strings.TrimSpace(reply.NextAuth)
	switch service {
	case "auth/hid":
		return errECHIDRequired
	case "auth/sms":
		return errECSMSRequired
	case "auth/token":
		return errECTOTPRequired
	case "auth/cert":
		return errECCertRequired
	case "":
		if reply.Result == "1" && (next == "" || next == "-1") {
			return nil
		}
		switch next {
		case "4":
			return errECHIDRequired
		case "2":
			return errECSMSRequired
		case "7":
			return errECTOTPRequired
		case "0":
			return errECCertRequired
		}
	}
	var extras []string
	if service != "" {
		extras = append(extras, "NextService="+sanitizeDetail(service, 60))
	}
	if next != "" {
		extras = append(extras, "NextAuth="+sanitizeDetail(next, 24))
	}
	if len(extras) > 0 {
		return fmt.Errorf("EasyConnect 网关要求暂不支持的认证步骤：%s", strings.Join(extras, "，"))
	}
	return errors.New("EasyConnect 网关要求暂不支持的认证步骤")
}

// Legacy SMS/TOTP endpoints may return plain-text success messages; dispatch
// structured Auth responses with explicit status or next-factor fields first.
func (a *easyConnectAuthenticator) continueAuth(data []byte) (bool, error) {
	var reply ecAuthResponse
	if err := xml.Unmarshal(data, &reply); err != nil {
		return false, nil
	}
	if reply.Result != "" || (reply.ErrorCode != "" && reply.ErrorCode != "1" && reply.ErrorCode != "20021") || reply.NextService != "" || (reply.NextAuth != "" && reply.NextAuth != "-1") {
		return true, a.handleAuthResponse(reply)
	}
	return false, nil
}

func (a *easyConnectAuthenticator) loginAuthAndPassword(ctx context.Context) error {
	initReply, err := a.requestAuth(ctx, "/por/login_auth.csp?apiversion=1", nil)
	if err != nil {
		return err
	}
	if initReply.ErrorCode != "" && initReply.ErrorCode != "1" {
		return initReply.failure("EasyConnect 初始化认证")
	}
	if initReply.TwfID == "" || initReply.RSAKey == "" {
		return errors.New("EasyConnect 网关未返回会话标识或 RSA 公钥")
	}
	a.twfID = initReply.TwfID

	exponent := 65537
	if initReply.RSAExponent != "" {
		exponent, err = strconv.Atoi(strings.TrimSpace(initReply.RSAExponent))
		if err != nil || exponent < 3 || exponent%2 == 0 {
			return errors.New("EasyConnect 网关返回的 RSA 公钥指数无效")
		}
	}
	modulus, ok := new(big.Int).SetString(strings.TrimSpace(initReply.RSAKey), 16)
	if !ok || modulus.Sign() <= 0 {
		return errors.New("EasyConnect 网关返回的 RSA 公钥无效")
	}

	password := a.password
	if initReply.CSRFRandCode != "" {
		password += "_" + initReply.CSRFRandCode
	}
	encrypted, err := rsa.EncryptPKCS1v15(rand.Reader, &rsa.PublicKey{N: modulus, E: exponent}, []byte(password))
	if err != nil {
		return fmt.Errorf("无法加密登录密码：%w", err)
	}

	randCode := ""
	if strings.TrimSpace(initReply.RandomImage) == "1" {
		if a.ask == nil {
			return errors.New("网关要求图形验证码，但当前不支持交互验证")
		}
		img, err := a.doRequest(ctx, "/por/rand_code.csp?apiversion=1", nil)
		if err != nil {
			return fmt.Errorf("获取图形验证码失败：%w", err)
		}
		ans, err := a.ask(ctx, Challenge{
			Kind:    "text-captcha",
			Message: "请输入图形验证码",
			Image:   img,
		})
		if err != nil {
			return err
		}
		randCode = strings.TrimSpace(ans.Text)
	}

	form := url.Values{
		"svpn_rand_code":    {randCode},
		"mitm":              {""},
		"mitm_result":       {""},
		"svpn_req_randcode": {initReply.CSRFRandCode},
		"svpn_name":         {a.username},
		"svpn_password":     {hex.EncodeToString(encrypted)},
	}
	reply, err := a.requestAuth(ctx, "/por/login_psw.csp?anti_replay=1&encrypt=1&type=cs&apiversion=1", form)
	if err != nil {
		return err
	}
	return a.handleAuthResponse(reply)
}

func (a *easyConnectAuthenticator) confirmHIDRegistration(ctx context.Context, hidUsed, macUsed, hostUsed, reason string) (bool, error) {
	if a.hid.Register {
		return true, nil
	}
	if a.ask == nil {
		return false, nil
	}
	msg := fmt.Sprintf("此设备尚未在 EasyConnect 网关绑定，提交后需等待管理员审批。\n\n触发原因：%s\n硬件特征码：%s\n设备 MAC：%s\n设备主机名：%s\n\n是否使用上述信息提交设备绑定申请？", reason, hidUsed, macUsed, hostUsed)
	ans, err := a.ask(ctx, Challenge{
		Kind:     "confirm",
		CodeKind: "hid-register",
		Message:  msg,
	})
	if err != nil {
		return false, err
	}
	return ans.Confirm, nil
}

func (a *easyConnectAuthenticator) loginHID(ctx context.Context, registrationAttempted *bool) error {
	form, macUsed, hostUsed, err := a.hid.form(a.lastLocalIP())
	if err != nil {
		return err
	}
	hidUsed := form.Get("hid")
	config, err := a.requestAuth(ctx, "/por/hardid.csp?manual_submit=1&apiversion=1", nil)
	if err != nil {
		return fmt.Errorf("获取硬件认证配置失败：%w", err)
	}
	if config.ErrorCode != "1" {
		return config.failure("获取硬件认证配置")
	}
	if config.TwfID != "" {
		a.twfID = config.TwfID
	}

	path := "/por/login_hid.csp?manual_submit=1&apiversion=1"
	submitted := false
	switch strings.TrimSpace(config.Result) {
	case "1":
		// Gateway requests binding registration directly; confirm before submitting.
		if !*registrationAttempted {
			confirmed, confirmErr := a.confirmHIDRegistration(ctx, hidUsed, macUsed, hostUsed, "hardid.csp 返回 Result=1")
			if confirmErr != nil {
				return confirmErr
			}
			if !confirmed {
				return fmt.Errorf("%w（MAC %s）：已取消提交，或可在接入点「硬件认证」中开启自动申请", ErrHIDRegistrationRequired, macUsed)
			}
			path = "/por/submithid.csp?apiversion=1"
			submitted = true
			*registrationAttempted = true
		} else {
			form.Set("ignore", "0")
		}
	case "2":
		form.Set("ignore", "0")
	default:
		return fmt.Errorf("不支持的硬件认证类型：%s", sanitizeDetail(config.Result, 24))
	}

	reply, err := a.requestAuth(ctx, path, form)
	if err != nil {
		return fmt.Errorf("硬件特征码认证失败：%w", err)
	}
	if reply.TwfID != "" {
		a.twfID = reply.TwfID
	}

	if reply.ErrorCode == ecHIDCodeVerificationFailed && !*registrationAttempted {
		reason := fmt.Sprintf("login_hid.csp 错误码 %s", reply.ErrorCode)
		detailText := reply.Message
		if strings.TrimSpace(detailText) == "" {
			detailText = reply.Note
		}
		if detail := sanitizeDetail(detailText, 80); detail != "" {
			reason += "（" + detail + "）"
		}
		confirmed, confirmErr := a.confirmHIDRegistration(ctx, hidUsed, macUsed, hostUsed, reason)
		if confirmErr != nil {
			return confirmErr
		}
		if !confirmed {
			return fmt.Errorf("%w（MAC %s，错误码 %s）：已取消提交，或可在接入点「硬件认证」中开启自动申请", ErrHIDRegistrationRequired, macUsed, reply.ErrorCode)
		}
		*registrationAttempted = true
		submitted = true
		// submithid.csp accepts only hid, hostname and macaddress (no ignore or manual_submit).
		form.Del("ignore")
		reply, err = a.requestAuth(ctx, "/por/submithid.csp?apiversion=1", form)
		if err != nil {
			return fmt.Errorf("提交设备绑定申请失败：%w", err)
		}
		if reply.TwfID != "" {
			a.twfID = reply.TwfID
		}
	}

	if reply.ErrorCode != ecHIDCodeSubmitted && reply.ErrorCode != ecHIDCodeApprovalPending {
		// Official dto.js authData treats ErrorCode=1 on submithid.csp as success
		// (or next-factor transition when NextService is set) regardless of Result.
		if submitted && strings.TrimSpace(reply.ErrorCode) == "1" && reply.Result != "1" && reply.Result != "2" {
			if strings.TrimSpace(reply.NextService) != "" || (strings.TrimSpace(reply.NextAuth) != "" && strings.TrimSpace(reply.NextAuth) != "-1") {
				reply.Result = "2"
			} else {
				reply.Result = "1"
			}
		}
		return a.handleAuthResponse(reply)
	}
	message := reply.Note
	if strings.TrimSpace(message) == "" {
		message = reply.Message
	}
	adminHint := reply.AdminHint
	if strings.TrimSpace(adminHint) == "" {
		adminHint = config.AdminHint
	}
	return &HIDApprovalPendingError{
		Code:      reply.ErrorCode,
		Message:   message,
		AdminHint: adminHint,
	}
}

func (a *easyConnectAuthenticator) fetchPerinfoPolicy(ctx context.Context) (ecPerinfoPolicy, error) {
	res, err := a.doRequestMeta(ctx, "/por/perinfo.csp?apitype=0", nil)
	if err != nil {
		return ecPerinfoPolicy{}, fmt.Errorf("获取密码策略页面失败：%w", err)
	}
	policy := parseECPerinfo(res.data)
	if policy.TwfID != "" {
		a.twfID = policy.TwfID
	}
	if policy.ErrorCode != "" && policy.ErrorCode != "1" {
		if msg := sanitizeDetail(policy.Message, 160); msg != "" {
			return policy, fmt.Errorf("网关未允许读取改密信息：%s（错误码 %s）", msg, policy.ErrorCode)
		}
		return policy, fmt.Errorf("网关未允许读取改密信息（错误码 %s）", policy.ErrorCode)
	}
	return policy, nil
}

func (a *easyConnectAuthenticator) submitPasswordChange(ctx context.Context, oldPassword, newPassword string, policy ecPerinfoPolicy) error {
	form := url.Values{
		"pripsw":            {oldPassword},
		"newpsw":            {newPassword},
		"svpn_req_randcode": {policy.CSRFRandCode},
		"apitype":           {"0"},
	}
	res, err := a.doRequestMetaWithHeaders(ctx, "/por/changepwd.csp?cknote=0", form, map[string]string{
		"Referer": a.portalURL() + "/por/perinfo.csp",
	})
	if err != nil {
		return fmt.Errorf("提交修改密码失败：%w", err)
	}
	trimmed := bytes.TrimPrefix(bytes.TrimSpace(res.data), []byte("\xef\xbb\xbf"))
	// Verified against real EasyConnect gateways (with apitype=0): some return
	// plain text "0\n\n" (Content-Type: text/plain) on success instead of <Auth> XML.
	if bytes.Equal(trimmed, []byte("0")) {
		return nil
	}
	var reply ecAuthResponse
	if xmlErr := xml.Unmarshal(trimmed, &reply); xmlErr != nil {
		fallback, ok := parseECAuthResponseLenient(trimmed)
		if !ok {
			if alertMatch := ecJSAlertPattern.FindStringSubmatch(string(trimmed)); len(alertMatch) == 2 {
				msg := sanitizeDetail(alertMatch[1], 120)
				if strings.Contains(msg, "修改密码成功") || strings.Contains(strings.ToLower(msg), "change password success") {
					return nil
				}
				return fmt.Errorf("修改密码失败：%s", msg)
			}
			baseErr := formatUnparsedECResponseError("无法解析 EasyConnect 网关认证响应", res)
			csrfState := "empty"
			if policy.CSRFRandCode != "" {
				csrfState = "present"
			}
			perinfoCode := policy.ErrorCode
			if perinfoCode == "" {
				perinfoCode = "none"
			}
			return ecUnparsedError{msg: fmt.Sprintf("提交修改密码失败：%s（perinfo_code=%s，csrf=%s）", baseErr.Error(), perinfoCode, csrfState)}
		}
		reply = fallback
	}
	if reply.TwfID != "" {
		a.twfID = reply.TwfID
	}
	if maskStr := strings.TrimSpace(reply.PswMask); maskStr != "" && maskStr != "0" {
		if mask, parseErr := strconv.Atoi(maskStr); parseErr == nil && mask != 0 {
			return errors.New(formatEasyConnectPolicyRules(mask, policy.MinLen, "密码不符合网关策略"))
		}
		return fmt.Errorf("密码不符合网关策略（PswMask=%s）", sanitizeDetail(maskStr, 32))
	}
	if reply.ErrorCode == "" && reply.Result == "" {
		return reply.failure("修改密码")
	}
	if reply.ErrorCode != "" && reply.ErrorCode != "1" {
		if known := formatEasyConnectChangePwdErrorCode(reply.ErrorCode); known != "" {
			return fmt.Errorf("修改密码失败：%s（错误码 %s）", known, reply.ErrorCode)
		}
		return reply.failure("修改密码")
	}
	if reply.Result != "" && reply.Result != "1" {
		return reply.failure("修改密码")
	}
	return nil
}

func (a *easyConnectAuthenticator) handleForcedPasswordChange(ctx context.Context) (string, error) {
	pwpErr := a.pendingPWP
	if pwpErr == nil {
		pwpErr = &PasswordChangeRequiredError{}
	}
	if a.ask == nil {
		return "", pwpErr
	}
	policy, perinfoErr := a.fetchPerinfoPolicy(ctx)
	if perinfoErr != nil {
		return "", fmt.Errorf("%s；%s，请前往网关门户 %s 处理", pwpErr.Error(), perinfoErr.Error(), a.portalURL())
	}
	baseMsg := pwpErr.Error()
	codeKind := "policy"
	if pwpErr.Code&ecPWPInitial != 0 {
		codeKind = "initial"
	} else if pwpErr.Code&ecPWPExpired != 0 {
		codeKind = "expired"
	}

	msg := baseMsg
	for attempt := 0; attempt < easyConnectMaxPwdChangeAttempts; attempt++ {
		ans, err := a.ask(ctx, Challenge{
			Kind:               "password-change",
			CodeKind:           codeKind,
			Message:            msg,
			URL:                a.portalURL(),
			Username:           a.username,
			PolicyHint:         policy.hint(),
			RequireOldPassword: false,
		})
		if err != nil {
			return "", err
		}
		newPwd := ans.NewPassword
		if newPwd == "" {
			msg = "请输入新密码。"
			continue
		}
		// Official EasyConnect forced-change omits the old password value in the authenticated session.
		oldPwd := ans.OldPassword
		if err := a.submitPasswordChange(ctx, oldPwd, newPwd, policy); err != nil {
			if errors.Is(err, errECUnparsedResponse) {
				return "", err
			}
			if attempt+1 < easyConnectMaxPwdChangeAttempts && ctx.Err() == nil {
				msg = err.Error() + "，请重新设置。"
				continue
			}
			return "", err
		}
		return newPwd, nil
	}
	return "", errors.New("修改密码失败次数过多，请稍后重试")
}

func easyConnectSMSSentText(raw string) bool {
	return strings.Contains(raw, "验证码已发送到您的手机") || strings.Contains(raw, "请输入验证码：")
}

func (a *easyConnectAuthenticator) loginSMS(ctx context.Context) error {
	data, err := a.doRequest(ctx, "/por/login_sms.csp?apiversion=1", url.Values{})
	if err != nil {
		return fmt.Errorf("请求短信验证码失败：%w", err)
	}
	raw := string(data)
	alreadySent := easyConnectSMSSentText(raw)
	var phoneReply ecAuthResponse
	parsed := xml.Unmarshal(data, &phoneReply) == nil
	if !alreadySent && !strings.Contains(raw, "<USER_PHONE>") {
		if handled, herr := a.continueAuth(data); handled {
			return herr
		}
		if formatted := formatEasyConnectXMLDetail("EasyConnect 发送短信失败", raw); formatted != "" {
			return errors.New(formatted)
		}
		return errors.New("EasyConnect 发送短信验证码失败，请重试")
	}
	if a.ask == nil {
		return errors.New("网关要求短信验证码，但当前不支持交互验证")
	}
	if parsed && phoneReply.TwfID != "" {
		a.twfID = phoneReply.TwfID
	}
	// Official auth_sms.js uses login_sms.csp to fetch SMS config and calls
	// post_sms.csp to trigger sending the verification code.
	if !alreadySent && parsed && strings.TrimSpace(phoneReply.ErrorCode) == "1" && strings.TrimSpace(phoneReply.IsInPeriod) != "1" {
		phoneIndex := "0"
		if idx := strings.TrimSpace(phoneReply.CurrentPhone); idx != "" {
			if n, err := strconv.Atoi(idx); err == nil && n >= 0 {
				phoneIndex = strconv.Itoa(n)
			}
		}
		sendForm := url.Values{
			"phone_number": {""},
			"phone_index":  {phoneIndex},
		}
		sendData, err := a.doRequest(ctx, "/por/post_sms.csp?apiversion=1", sendForm)
		if err != nil {
			return fmt.Errorf("发送短信验证码失败：%w", err)
		}
		var sendReply ecAuthResponse
		if xml.Unmarshal(sendData, &sendReply) == nil {
			if sendReply.TwfID != "" {
				a.twfID = sendReply.TwfID
			}
			if sendReply.ErrorCode != "" && sendReply.ErrorCode != "1" {
				return sendReply.failure("发送短信验证码")
			}
		} else if !easyConnectSMSSentText(string(sendData)) && !strings.Contains(string(sendData), "Auth sms suc") {
			if formatted := formatEasyConnectXMLDetail("发送短信验证码失败", string(sendData)); formatted != "" {
				return errors.New(formatted)
			}
		}
	}
	msg := "请输入短信验证码"
	if parsed {
		if phone := sanitizeDetail(phoneReply.UserPhone, 32); phone != "" {
			msg = "请输入发送到 " + phone + " 的短信验证码"
		}
	}
	ans, err := a.ask(ctx, Challenge{
		Kind:     "code",
		CodeKind: "sms",
		Message:  msg,
	})
	if err != nil {
		return err
	}

	form := url.Values{"svpn_inputsms": {strings.TrimSpace(ans.Text)}}
	verifyData, err := a.doRequest(ctx, "/por/login_sms1.csp?apiversion=1", form)
	if err != nil {
		return fmt.Errorf("校验短信验证码失败：%w", err)
	}
	if handled, herr := a.continueAuth(verifyData); handled {
		return herr
	}
	verifyRaw := string(verifyData)
	if !strings.Contains(verifyRaw, "Auth sms suc") && !strings.Contains(verifyRaw, "欢迎访问") {
		if formatted := formatEasyConnectXMLDetail("短信验证码校验失败", verifyRaw); formatted != "" {
			return errors.New(formatted)
		}
		return errors.New("短信验证码校验失败，请重试")
	}
	var okReply ecAuthResponse
	if xml.Unmarshal(verifyData, &okReply) == nil && okReply.TwfID != "" {
		a.twfID = okReply.TwfID
	}
	return nil
}

func (a *easyConnectAuthenticator) loginTOTP(ctx context.Context) error {
	if a.ask == nil {
		return errors.New("网关要求动态口令（TOTP），但当前不支持交互验证")
	}
	ans, err := a.ask(ctx, Challenge{
		Kind:     "code",
		CodeKind: "totp",
		Message:  "请输入动态口令（TOTP）",
	})
	if err != nil {
		return err
	}
	form := url.Values{"svpn_inputtoken": {strings.TrimSpace(ans.Text)}}
	data, err := a.doRequest(ctx, "/por/login_token.csp", form)
	if err != nil {
		return fmt.Errorf("校验动态口令失败：%w", err)
	}
	if handled, herr := a.continueAuth(data); handled {
		return herr
	}
	if !strings.Contains(string(data), "Totp auth succ") {
		if formatted := formatEasyConnectXMLDetail("动态口令（TOTP）校验失败", string(data)); formatted != "" {
			return errors.New(formatted)
		}
		return errors.New("动态口令（TOTP）校验失败，请重试")
	}
	var okReply ecAuthResponse
	if xml.Unmarshal(data, &okReply) == nil && okReply.TwfID != "" {
		a.twfID = okReply.TwfID
	}
	return nil
}
