package vpn

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/mythologyli/zju-connect/client/easyconnect"
)

var (
	codeMsgPattern       = regexp.MustCompile(`^([A-Za-z0-9_/ -]+?)\s+failed with code\s+(-?\d+)(?::\s*(.*))?$`)
	httpStatusPattern    = regexp.MustCompile(`(?:HTTP status|HTTP|invalid status code:)\s*(\d{3})`)
	captchaFailPattern   = regexp.MustCompile(`captcha verification failed after (\d+) attempts`)
	chainLimitPattern    = regexp.MustCompile(`authentication chain exceeded (\d+) steps`)
	xmlTagCache          = map[string]*regexp.Regexp{}
	secretHeaderPattern  = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization|(?:set-)?cookie)\s*:[^\r\n]*`)
	callbackQueryPattern = regexp.MustCompile(`(?i)([?&](?:code|state|data|ticket)=)[^&\s"']+`)
	atrustPolicyCode     = regexp.MustCompile(`\bL[0-9]{6}\b`)
	secretKVPattern      = regexp.MustCompile(`(?i)\b(twfid|sid|session[_-]?id|cookie|set-cookie|(?:old|new|svpn)?[_-]?password|pripsw|newpsw|csrf(?:[_-]?token|_rand_code)?|rsa_encrypt_key|(?:access|refresh|id|totp|radius)?[_-]?token|ticket|spa(?:secret|code))["']?\s*[:=]\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s;,&]+)`)
)

func init() {
	for _, tag := range []string{
		"Message", "Msg", "ErrorMsg", "ErrMsg", "Tips", "Tip",
		"Error", "Reason", "Description", "ErrorCode", "Result",
		"NextAuth", "NextService", "NOTE", "Note",
	} {
		xmlTagCache[strings.ToLower(tag)] = regexp.MustCompile(`(?is)<\s*` + tag + `\s*>(.*?)</\s*` + tag + `\s*>`)
	}
}

type easyConnectXMLSummary struct {
	message     string
	errorCode   string
	result      string
	nextAuth    string
	nextService string
}

func parseEasyConnectXML(raw string) easyConnectXMLSummary {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return easyConnectXMLSummary{}
	}
	var out easyConnectXMLSummary
	dec := xml.NewDecoder(strings.NewReader(raw))
	dec.Strict = false
	for {
		tok, err := dec.Token()
		if err != nil {
			if err != io.EOF {
				break
			}
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(se.Name.Local))
		if !isSummaryXMLTag(name) {
			continue
		}
		var text string
		if err := dec.DecodeElement(&text, &se); err != nil {
			continue
		}
		assignXMLField(&out, name, text)
	}
	// Fallback regex pass for malformed XML fragments.
	if out.message == "" || out.errorCode == "" || out.nextAuth == "" || out.nextService == "" {
		for name, re := range xmlTagCache {
			m := re.FindStringSubmatch(raw)
			if len(m) < 2 {
				continue
			}
			val := m[1]
			val = strings.TrimPrefix(val, "<![CDATA[")
			val = strings.TrimSuffix(val, "]]>")
			val = html.UnescapeString(val)
			assignXMLField(&out, name, val)
		}
	}
	return out
}

func isSummaryXMLTag(name string) bool {
	switch name {
	case "message", "msg", "errormsg", "errmsg", "tips", "tip",
		"error", "reason", "description", "note", "errorcode",
		"result", "nextauth", "nextservice":
		return true
	default:
		return false
	}
}

func assignXMLField(out *easyConnectXMLSummary, name, raw string) {
	val := sanitizeDetail(raw, 200)
	if val == "" {
		return
	}
	switch name {
	case "message", "msg", "errormsg", "errmsg", "tips", "tip", "error", "reason", "description", "note":
		if out.message == "" {
			out.message = val
		}
	case "errorcode":
		if out.errorCode == "" {
			out.errorCode = val
		}
	case "result":
		if out.result == "" {
			out.result = val
		}
	case "nextauth":
		if out.nextAuth == "" {
			out.nextAuth = val
		}
	case "nextservice":
		if out.nextService == "" {
			out.nextService = val
		}
	}
}

func formatEasyConnectXMLDetail(prefix, body string) string {
	info := parseEasyConnectXML(body)
	var parts []string
	if info.message != "" {
		parts = append(parts, info.message)
	}
	if info.nextService != "" || (info.nextAuth != "" && info.nextAuth != "-1") {
		var nextParts []string
		if info.nextService != "" {
			nextParts = append(nextParts, "NextService="+info.nextService)
		}
		if info.nextAuth != "" && info.nextAuth != "-1" {
			nextParts = append(nextParts, "NextAuth="+info.nextAuth)
		}
		parts = append(parts, strings.Join(nextParts, ", "))
	}
	if info.errorCode != "" {
		parts = append(parts, "错误码 "+info.errorCode)
	}
	if len(parts) > 0 {
		return prefix + "：" + strings.Join(parts, "，")
	}
	// Avoid dumping raw XML/HTML; only surface plain text if it has no tags.
	if !strings.Contains(body, "<") {
		if plain := sanitizeDetail(body, 200); plain != "" {
			return prefix + "：" + plain
		}
	}
	return ""
}

// Never log custom names, arguments, bind IDs or reported values.
func atrustCheckLabel(item atrustEnvItem) string {
	if item.Type == "fn" {
		switch item.Name {
		case "endpoint.function.antivirus_exist_all", "endpoint.function.antivirus_exist_any",
			"endpoint.function.check_application", "endpoint.function.file",
			"endpoint.function.os_listen_port_exist_all", "endpoint.function.os_listen_port_exist_any",
			"endpoint.function.process_running", "endpoint.function.window_patch_exist_all",
			"endpoint.function.window_patch_exist_any", "endpoint.function.windows_registry":
			return "函数 " + item.Name
		}
		return "函数（名称已隐藏）"
	}
	name := item.Name
	switch name {
	case "endpoint.uem_client.application.skip_check_sandbox_web_resource",
		"endpoint.uem_client.application.skip_check_platform_sandbox_web_resource",
		"endpoint.uem_client.application.skip_check_virtualnet_web_resource":
		return "变量 " + name
	}
	if canonical := atrustEnvAliases[name]; canonical != "" {
		name = canonical
	}
	switch name {
	case "endpoint.edr_agentid", "endpoint.uem_client.version", "endpoint.sandboxType",
		"endpoint.device_id", "endpoint.device.type", "endpoint.os.family", "endpoint.os.arch",
		"endpoint.uem_client.secure_events", "endpoint.atrust_client.version",
		"endpoint.security.is_firewall_enabled", "endpoint.security.is_antivirus_enabled",
		"endpoint.antivirus.is_latest", "endpoint.security.is_domain", "endpoint.domain_name",
		"endpoint.device_model", "endpoint.device_brand", "endpoint.mac_addresses",
		"endpoint.os.version", "endpoint.os.hostname", "endpoint.client_ips", "endpoint.os.sub_os",
		"endpoint.internet_ip", "endpoint.antivirus.out_of_date", "endpoint.security.is_network_virus_exists":
		return "变量 " + name
	}
	return "变量（名称已隐藏）"
}

// Count the requested checks before the wire format coalesces duplicate keys.
// Bound checks can share a name, and distinct names can share a failure key.
func atrustEnvSummary(items []atrustEnvItem, env map[string]any, failureCount int) string {
	if len(items) == 0 {
		return "网关未返回终端检查项"
	}
	var collected, bound, supplemental int
	missing := make(map[string]bool)
	var names []string
	for i, item := range items {
		if item.fromReportItems {
			supplemental++
		}
		if item.collected(env) {
			collected++
			continue
		}
		if item.BindID != "" {
			bound++
		}
		if !missing[item.Name] && len(names) < 2 {
			names = append(names, fmt.Sprintf("第 %d 项为%s", i+1, atrustCheckLabel(item)))
		}
		missing[item.Name] = true
	}
	summary := fmt.Sprintf("检查 %d 条（env %d，reportItems %d），已采集 %d 条", len(items), len(items)-supplemental, supplemental, collected)
	if len(missing) > 0 {
		summary += fmt.Sprintf("，未采集 %d 条（%d 个不同名称，%d 条带绑定 ID），上报缺项 %d 条。%s",
			len(items)-collected, len(missing), bound, failureCount, strings.Join(names, "、"))
	}
	return summary
}

func (s *atrustPwdSession) envCheckError(step string, code int, message string, data json.RawMessage) error {
	// Error data is not a next-service response. Some controllers put the
	// reason and public policy number here instead of in the message.
	var acl struct {
		Reason     string `json:"reason"`
		PolicyCode string `json:"policyCode"`
		PolicyID   string `json:"policyId"`
	}
	_ = json.Unmarshal(data, &acl)
	var diagnostic string
	switch {
	case acl.Reason == "EndpointVarsIncompleted" || strings.Contains(message, "EndpointVarsIncompleted"):
		diagnostic = "终端环境信息不完整（EndpointVarsIncompleted）"
	case acl.Reason == "EndpointVarsNotFound" || strings.Contains(message, "EndpointVarsNotFound"):
		diagnostic = "网关未找到终端环境信息（EndpointVarsNotFound）"
	case code == 75500000 && strings.Contains(strings.ToLower(message), "virtual network domain component"):
		message = "网关要求虚拟网络域组件，请使用已安装该组件的官方 aTrust 客户端登录"
	}
	if diagnostic != "" {
		if policy := atrustPolicyCode.FindString(message + " " + acl.PolicyCode + " " + acl.PolicyID); policy != "" {
			diagnostic = "策略 " + policy + " 检查未通过，" + diagnostic
		}
		if s.envSummary != "" {
			diagnostic += "，" + s.envSummary
		}
		message = "请管理员核对准入策略。" + diagnostic
	}
	return fmt.Errorf("%s failed with code %d: %s", step, code, message)
}

func localizeATrustError(err error) error {
	if err == nil {
		return nil
	}
	msg := strings.TrimSpace(err.Error())
	if strings.Contains(msg, "auth type/login domain combination not found") {
		return errors.New("网关未提供此认证方式和认证域的组合")
	}
	if m, ok := strings.CutPrefix(msg, "unsupported next authentication service:"); ok {
		return fmt.Errorf("aTrust 登录失败：网关要求暂不支持的验证步骤（%s）", sanitizeDetail(m, 120))
	}
	if m, ok := strings.CutPrefix(msg, "unsupported token authentication service:"); ok {
		return fmt.Errorf("aTrust 登录失败：网关要求暂不支持的令牌验证（%s）", sanitizeDetail(m, 120))
	}
	if m, ok := strings.CutPrefix(msg, "unsupported enhanced authentication service:"); ok {
		return fmt.Errorf("aTrust 登录失败：网关要求暂不支持的增强验证（%s）", sanitizeDetail(m, 120))
	}
	if m := captchaFailPattern.FindStringSubmatch(msg); len(m) == 2 {
		return fmt.Errorf("aTrust 登录失败：图形验证码连续 %s 次校验失败", m[1])
	}
	if m := chainLimitPattern.FindStringSubmatch(msg); len(m) == 2 {
		return fmt.Errorf("aTrust 登录失败：认证步骤超过上限（%s 步）", m[1])
	}
	if m := codeMsgPattern.FindStringSubmatch(msg); len(m) >= 3 {
		step := translateATrustStep(strings.TrimSpace(m[1]))
		code := m[2]
		detail := ""
		if len(m) >= 4 {
			detail = sanitizeDetail(m[3], 200)
		}
		if detail != "" {
			return fmt.Errorf("aTrust 登录失败（%s）：%s（错误码 %s）", step, detail, code)
		}
		return fmt.Errorf("aTrust 登录失败（%s，错误码 %s）", step, code)
	}
	if m := httpStatusPattern.FindStringSubmatch(msg); len(m) == 2 {
		return fmt.Errorf("aTrust 登录失败：网关返回 HTTP %s", m[1])
	}
	if detail := sanitizeDetail(msg, 220); detail != "" {
		return fmt.Errorf("aTrust 登录失败：%s", detail)
	}
	return errors.New("aTrust 登录失败，请检查网关、账号及验证信息")
}

func translateATrustStep(step string) string {
	switch strings.ToLower(step) {
	case "password authentication":
		return "密码认证"
	case "sms authentication":
		return "短信认证"
	case "sendsms":
		return "发送短信"
	case "smscheckcode":
		return "短信校验"
	case "sendcustomsms":
		return "发送自定义短信"
	case "customsmscheckcode":
		return "自定义短信校验"
	case "token authentication":
		return "动态口令认证"
	case "bindauthdevice":
		return "绑定受信任设备"
	case "authcheck":
		return "认证检查"
	case "accesscheck", "auth/accesscheck":
		return "准入检查"
	case "authconfig":
		return "获取认证配置"
	case "endpointstrategy":
		return "获取终端策略"
	case "reportenv":
		return "上报环境信息"
	case "clientresource":
		return "获取应用资源"
	case "uemspace":
		return "终端空间策略"
	case "uemvirtualnet":
		return "虚拟网络域策略"
	case "sdppolicy":
		return "访问策略"
	case "onlineinfo":
		return "获取用户信息"
	case "phonenumber":
		return "获取手机号"
	case "modifypwd", "security/modifypwd":
		return "修改密码"
	case "atrust server manifest":
		return "获取网关信息"
	default:
		return step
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
	case strings.Contains(msg, "Cert required"):
		return errors.New("该 EasyConnect 网关要求客户端证书认证，当前暂不支持")
	case strings.Contains(msg, "Cert verification failed"):
		if body, ok := cutErrorBody(msg, "Cert verification failed:"); ok {
			if formatted := formatEasyConnectXMLDetail("客户端证书认证失败", body); formatted != "" {
				return errors.New(formatted)
			}
		}
		return errors.New("该 EasyConnect 网关要求客户端证书认证，当前暂不支持")
	case strings.Contains(msg, "Not implemented auth:"):
		if body, ok := cutErrorBody(msg, "Not implemented auth:"); ok {
			if formatted := formatEasyConnectXMLDetail("EasyConnect 网关要求暂不支持的认证步骤", body); formatted != "" {
				return errors.New(formatted)
			}
		}
		return errors.New("该 EasyConnect 网关要求的认证方式暂不支持")
	case strings.Contains(msg, "unexpected SMS response:"):
		if body, ok := cutErrorBody(msg, "unexpected SMS response:"); ok {
			if formatted := formatEasyConnectXMLDetail("EasyConnect 发送短信失败", body); formatted != "" {
				return errors.New(formatted)
			}
		}
		return errors.New("EasyConnect 发送短信验证码失败，请重试")
	case strings.Contains(msg, "SMS code verification failed:"):
		if body, ok := cutErrorBody(msg, "SMS code verification failed:"); ok {
			if formatted := formatEasyConnectXMLDetail("短信验证码校验失败", body); formatted != "" {
				return errors.New(formatted)
			}
		}
		return errors.New("短信验证码校验失败，请重试")
	case strings.Contains(msg, "TOTP verification failed:"):
		if body, ok := cutErrorBody(msg, "TOTP verification failed:"); ok {
			if formatted := formatEasyConnectXMLDetail("动态口令（TOTP）校验失败", body); formatted != "" {
				return errors.New(formatted)
			}
		}
		return errors.New("动态口令（TOTP）校验失败，请重试")
	case strings.Contains(msg, "captcha"):
		return errors.New("图形验证码校验失败或已取消")
	case strings.Contains(msg, "Login failed:"):
		if body, ok := cutErrorBody(msg, "Login failed:"); ok {
			if formatted := formatEasyConnectXMLDetail("EasyConnect 登录失败", body); formatted != "" {
				return errors.New(formatted)
			}
		}
		return errors.New("EasyConnect 登录失败，请检查账号、密码或验证码")
	default:
		if detail := sanitizeDetail(msg, 220); detail != "" {
			return fmt.Errorf("EasyConnect 登录失败：%s", detail)
		}
		return errors.New("EasyConnect 登录失败，请检查网关、账号及验证信息")
	}
}

func cutErrorBody(full, marker string) (string, bool) {
	_, rest, ok := strings.Cut(full, marker)
	if !ok {
		return "", false
	}
	return strings.TrimSpace(rest), true
}

// ErrorDetail is the display form of gateway errors, including errors from
// transports that might include a complete login callback URL.
func ErrorDetail(err error) string {
	if err == nil {
		return ""
	}
	return sanitizeDetail(err.Error(), 512)
}

func sanitizeDetail(raw string, maxRunes int) string {
	// Keep header boundaries until multi-value cookies and authorization
	// headers have been removed. Redact before truncating quoted values.
	s := secretHeaderPattern.ReplaceAllString(raw, "$1=[redacted]")
	s = callbackQueryPattern.ReplaceAllString(s, "$1[redacted]")
	s = secretKVPattern.ReplaceAllString(s, "$1=[redacted]")
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return ""
	}
	if maxRunes > 0 && utf8.RuneCountInString(s) > maxRunes {
		runes := []rune(s)
		s = string(runes[:maxRunes]) + "…"
	}
	return s
}
