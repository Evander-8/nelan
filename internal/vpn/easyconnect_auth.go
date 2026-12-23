package vpn

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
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

	// Official EasyConnect portal status codes (jssdk/common/errcode.js):
	// 20046: hardware verification failed; binding application can be submitted.
	// 20200: binding application submitted; waiting for administrator approval.
	// 20202: a pending binding application already exists.
	ecHIDCodeVerificationFailed = "20046"
	ecHIDCodeSubmitted          = "20200"
	ecHIDCodeApprovalPending    = "20202"
)

var (
	errECHIDRequired  = errors.New("hardware ID required")
	errECSMSRequired  = errors.New("SMS code required")
	errECTOTPRequired = errors.New("TOTP required")
	errECCertRequired = errors.New("cert required")

	// ErrHIDApprovalPending indicates the gateway has not approved this device yet.
	ErrHIDApprovalPending = errors.New("硬件特征码等待管理员审批")
	// ErrHIDRegistrationRequired indicates the gateway requires a device binding application.
	ErrHIDRegistrationRequired = errors.New("网关要求提交设备绑定申请")
)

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
	MACAddress string
	Hostname   string
	Register   bool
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
	digest := md5.Sum(mac)
	formattedMAC := formatHIDMAC(mac)
	return url.Values{
		"hid":        {strings.ToUpper(hex.EncodeToString(digest[:]))},
		"hostname":   {base64.StdEncoding.EncodeToString([]byte(hostname))},
		"macaddress": {formattedMAC},
	}, formattedMAC, hostname, nil
}

// Structured XML reply keeps session tokens out of error messages.
type ecAuthResponse struct {
	XMLName      xml.Name `xml:"Auth"`
	ErrorCode    string   `xml:"ErrorCode"`
	Result       string   `xml:"Result"`
	NextAuth     string   `xml:"NextAuth"`
	NextService  string   `xml:"NextService"`
	Message      string   `xml:"Message"`
	Note         string   `xml:"Note"`
	AdminHint    string   `xml:"ADMIN_HINT"`
	UserPhone    string   `xml:"USER_PHONE"`
	TwfID        string   `xml:"TwfID"`
	RSAKey       string   `xml:"RSA_ENCRYPT_KEY"`
	RSAExponent  string   `xml:"RSA_ENCRYPT_EXP"`
	CSRFRandCode string   `xml:"CSRF_RAND_CODE"`
	RandomImage  string   `xml:"RndImg"`
	VPNVersion   string   `xml:"VPNVERSION"`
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
	server     string
	username   string
	password   string
	hid        easyConnectHIDOptions
	httpClient *http.Client
	ask        func(context.Context, Challenge) (Answer, error)
	twfID      string
	localIPMu  sync.Mutex
	localIP    net.IP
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
		server:     server,
		username:   settings.Username,
		password:   settings.Password,
		hid: easyConnectHIDOptions{
			MACAddress: settings.HIDMAC,
			Hostname:   settings.HIDHostname,
			Register:   settings.HIDRegister,
		},
		httpClient: httpClient,
		ask:        ask,
	}
	return auth.authenticate(ctx)
}

func (a *easyConnectAuthenticator) authenticate(ctx context.Context) (twfID string, err error) {
	// login_auth issues a provisional TWFID; never return it on failure or pending approval.
	defer func() {
		if err != nil {
			a.twfID = ""
		}
	}()

	err = a.loginAuthAndPassword(ctx)
	hidRegistrationAttempted := false
	for step := 0; err != nil && step < easyConnectMaxAuthSteps; step++ {
		switch {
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
	if errors.Is(err, errECHIDRequired) || errors.Is(err, errECSMSRequired) || errors.Is(err, errECTOTPRequired) || errors.Is(err, errECCertRequired) {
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

func (a *easyConnectAuthenticator) doRequest(ctx context.Context, path string, form url.Values) ([]byte, error) {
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
		return nil, err
	}
	if a.twfID != "" {
		req.Header.Set("Cookie", "TWFID="+a.twfID)
	}
	req.Header.Set("User-Agent", easyConnectUserAgent)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("网关返回 HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, easyConnectMaxAuthResponse+1))
	if err != nil {
		return nil, err
	}
	if len(data) > easyConnectMaxAuthResponse {
		return nil, errors.New("网关认证响应过大")
	}
	return data, nil
}

func (a *easyConnectAuthenticator) requestAuth(ctx context.Context, path string, form url.Values) (ecAuthResponse, error) {
	var reply ecAuthResponse
	data, err := a.doRequest(ctx, path, form)
	if err != nil {
		return reply, err
	}
	if err := xml.Unmarshal(data, &reply); err != nil {
		return reply, errors.New("无法解析 EasyConnect 网关认证响应")
	}
	return reply, nil
}

func (a *easyConnectAuthenticator) handleAuthResponse(reply ecAuthResponse) error {
	// 20021 (relogin) is treated as success by the portal when Result is 1 or 2.
	if reply.ErrorCode != "" && reply.ErrorCode != "1" && reply.ErrorCode != "20021" {
		return reply.failure("EasyConnect 登录")
	}
	if reply.Result != "1" && reply.Result != "2" {
		return reply.failure("EasyConnect 登录")
	}
	if reply.TwfID != "" {
		a.twfID = reply.TwfID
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

func (a *easyConnectAuthenticator) confirmHIDRegistration(ctx context.Context, macUsed, hostUsed string) (bool, error) {
	if a.hid.Register {
		return true, nil
	}
	if a.ask == nil {
		return false, nil
	}
	msg := fmt.Sprintf("此设备尚未在 EasyConnect 网关绑定，提交后需等待管理员审批。\n\n设备 MAC：%s\n设备主机名：%s\n\n是否使用上述信息提交设备绑定申请？", macUsed, hostUsed)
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
	switch strings.TrimSpace(config.Result) {
	case "1":
		// Gateway requests binding registration directly; confirm before submitting.
		if !*registrationAttempted {
			confirmed, confirmErr := a.confirmHIDRegistration(ctx, macUsed, hostUsed)
			if confirmErr != nil {
				return confirmErr
			}
			if !confirmed {
				return fmt.Errorf("%w（MAC %s）：已取消提交，或可在接入点「硬件认证」中开启自动申请", ErrHIDRegistrationRequired, macUsed)
			}
			path = "/por/submithid.csp?apiversion=1"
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
		confirmed, confirmErr := a.confirmHIDRegistration(ctx, macUsed, hostUsed)
		if confirmErr != nil {
			return confirmErr
		}
		if !confirmed {
			return fmt.Errorf("%w（MAC %s，错误码 %s）：已取消提交，或可在接入点「硬件认证」中开启自动申请", ErrHIDRegistrationRequired, macUsed, reply.ErrorCode)
		}
		*registrationAttempted = true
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

func (a *easyConnectAuthenticator) loginSMS(ctx context.Context) error {
	data, err := a.doRequest(ctx, "/por/login_sms.csp?apiversion=1", url.Values{})
	if err != nil {
		return fmt.Errorf("请求短信验证码失败：%w", err)
	}
	raw := string(data)
	if !strings.Contains(raw, "验证码已发送到您的手机") && !strings.Contains(raw, "请输入验证码：") && !strings.Contains(raw, "<USER_PHONE>") {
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
	msg := "请输入短信验证码"
	var phoneReply ecAuthResponse
	if xml.Unmarshal(data, &phoneReply) == nil {
		if phone := sanitizeDetail(phoneReply.UserPhone, 32); phone != "" {
			msg = "请输入发送到 " + phone + " 的短信验证码"
		}
	}
	ans, err := a.ask(ctx, Challenge{
		Kind:    "code",
		CodeKind: "sms",
		Message: msg,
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
		Kind:    "code",
		CodeKind: "totp",
		Message: "请输入动态口令（TOTP）",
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
