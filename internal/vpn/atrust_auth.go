package vpn

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"math/big"
	mathrand "math/rand"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mythologyli/zju-connect/client/atrust/auth"
	"github.com/mythologyli/zju-connect/client/authchallenge"
	"github.com/mythologyli/zju-connect/underlay"

	"nelan/internal/tun"
)

const (
	atrustCodePasswordAccountRename   = 75500402
	atrustCodePasswordChangeSkippable = 75500404
	atrustMaxPwdChangeAttempts        = 3
	atrustMaxCaptchaAttempts          = 5
	atrustMaxResponseBytes            = 1 << 20
	atrustSignatureSalt               = "3uW5IEy8KwDaOMK8uw1TmNr50U3aK1Qdu8b6vopXxGstzan3AJXxVNR6piuKi5Nq"
)

type atrustFlexBool bool

func (b *atrustFlexBool) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	switch string(data) {
	case "true", "1", `"1"`, `"true"`:
		*b = true
	case "false", "0", "null", `"0"`, `"false"`, `""`:
		*b = false
	default:
		var num json.Number
		if err := json.Unmarshal(data, &num); err != nil {
			return err
		}
		*b = num.String() != "0"
	}
	return nil
}

type atrustFlexInt int

func (i *atrustFlexInt) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	var num int
	if err := json.Unmarshal(data, &num); err == nil {
		*i = atrustFlexInt(num)
		return nil
	}
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return err
	}
	if strings.TrimSpace(text) == "" {
		*i = 0
		return nil
	}
	parsed, err := strconv.Atoi(strings.TrimSpace(text))
	if err != nil {
		return err
	}
	*i = atrustFlexInt(parsed)
	return nil
}

type atrustPasswordStrategy struct {
	EnablePswLength struct {
		Enable atrustFlexBool `json:"enable"`
		Value  atrustFlexInt  `json:"value"`
	} `json:"enablePswLength"`
	EnablePswCombination struct {
		Enable atrustFlexBool `json:"enable"`
		Value  struct {
			EnableAllLetter           atrustFlexBool `json:"enableAllLetter"`
			EnableUpperAndLowerLetter atrustFlexBool `json:"enableUpperAndLowerLetter"`
			EnableNumber              atrustFlexBool `json:"enableNumber"`
			EnableSpecialLetter       atrustFlexBool `json:"enableSpecialLetter"`
		} `json:"value"`
	} `json:"enablePswCombination"`
	EnablePswNotContainName atrustFlexBool `json:"enablePswNotContainName"`
	ChangeFirstLogin        atrustFlexBool `json:"changeFirstLogin"`
	ChangeMangerResetPwd    atrustFlexBool `json:"changeMangerResetPwd"`
}

func decodeATrustPasswordStrategy(raw json.RawMessage) atrustPasswordStrategy {
	var strategy atrustPasswordStrategy
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return strategy
	}
	if json.Unmarshal(raw, &strategy) == nil {
		return strategy
	}
	var encoded string
	if json.Unmarshal(raw, &encoded) == nil {
		_ = json.Unmarshal([]byte(encoded), &strategy)
	}
	return strategy
}

func (s atrustPasswordStrategy) hint() string {
	var parts []string
	if s.EnablePswLength.Enable && s.EnablePswLength.Value > 0 {
		parts = append(parts, fmt.Sprintf("至少 %d 位", int(s.EnablePswLength.Value)))
	}
	if s.EnablePswCombination.Enable {
		v := s.EnablePswCombination.Value
		if v.EnableUpperAndLowerLetter {
			parts = append(parts, "含大小写字母")
		} else if v.EnableAllLetter {
			parts = append(parts, "含字母")
		}
		if v.EnableNumber {
			parts = append(parts, "含数字")
		}
		if v.EnableSpecialLetter {
			parts = append(parts, "含特殊字符")
		}
	}
	if s.EnablePswNotContainName {
		parts = append(parts, "不能包含用户名")
	}
	if len(parts) == 0 {
		return ""
	}
	return "密码规则：" + strings.Join(parts, "、")
}

type atrustModifyPwdData struct {
	NextService      string                  `json:"nextService"`
	NextServiceList  []atrustAuthServiceInfo `json:"nextServiceList"`
	ModifyPwdCode    atrustFlexInt           `json:"modifyPwdCode"`
	ModifyPwdMessage string                  `json:"modifyPwdMessage"`
	PswStrategy      json.RawMessage         `json:"pswStrategy"`
	Username         string                  `json:"username"`
	Domain           string                  `json:"domain"`
	PwdRulePrompt    string                  `json:"pwdRulePrompt"`
}

type atrustPwdSession struct {
	baseHost          string
	baseURL           string
	rid               string
	env               string
	deviceID          string
	macAddresses      []string
	username          string
	nextService       string
	csrfToken         string
	pubKey            string
	pubKeyExp         string
	antiReplayRand    string
	signKey           []byte
	ticket            string
	serverVersionInfo json.RawMessage
	httpClient        *http.Client
	ask               func(context.Context, Challenge) (Answer, error)
	challenges        authchallenge.Handler
}

func newATrustPwdSession(baseHost string, dial func(context.Context, string, string) (net.Conn, error), ask func(context.Context, Challenge) (Answer, error)) *atrustPwdSession {
	tr := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		ResponseHeaderTimeout: 15 * time.Second,
	}
	if dial != nil {
		tr.DialContext = dial
	}
	jar, _ := cookiejar.New(nil)
	deviceID := atrustRandHex(32)
	return &atrustPwdSession{
		baseHost:   baseHost,
		baseURL:    "https://" + baseHost,
		rid:        base64.StdEncoding.EncodeToString([]byte(baseHost)),
		deviceID:   deviceID,
		env:        atrustEnvHeader(deviceID),
		httpClient: &http.Client{Transport: tr, Jar: jar, Timeout: 25 * time.Second},
		ask:        ask,
	}
}

func atrustEnvHeader(deviceID string) string {
	return base64.StdEncoding.EncodeToString([]byte(`{"deviceId":"` + deviceID + `"}`))
}

func newATrustLoginSession(
	baseHost string,
	data auth.ClientAuthData,
	dial func(context.Context, string, string) (net.Conn, error),
	ask func(context.Context, Challenge) (Answer, error),
	challenges authchallenge.Handler,
) *atrustPwdSession {
	s := newATrustPwdSession(baseHost, dial, ask)
	if strings.TrimSpace(data.DeviceID) != "" {
		s.deviceID = strings.TrimSpace(data.DeviceID)
		s.env = atrustEnvHeader(s.deviceID)
	}
	if len(data.MACAddresses) == 0 {
		data.MACAddresses = []string{atrustRandMAC()}
	}
	s.macAddresses = append([]string(nil), data.MACAddresses...)
	s.challenges = challenges
	for _, cookie := range data.Cookies {
		if cookie.Name == "" || cookie.Host == "" {
			continue
		}
		scheme := cookie.Scheme
		if scheme == "" {
			scheme = "https"
		}
		s.httpClient.Jar.SetCookies(&url.URL{Host: cookie.Host, Scheme: scheme}, []*http.Cookie{{Name: cookie.Name, Value: cookie.Value, Path: "/"}})
	}
	return s
}

func atrustRandHex(n int) string {
	buf := make([]byte, n)
	for i := range buf {
		buf[i] = "0123456789abcdef"[mathrand.Intn(16)]
	}
	return string(buf)
}

func (s *atrustPwdSession) setHeaders(req *http.Request, contentType string) {
	req.Header.Set("User-Agent", auth.UserAgent)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if s.csrfToken != "" {
		req.Header.Set("x-csrf-token", s.csrfToken)
	}
	req.Header.Set("x-sdp-rid", s.rid)
	req.Header.Set("x-sdp-traceid", atrustRandHex(8))
}

func (s *atrustPwdSession) readBody(resp *http.Response, op string) ([]byte, error) {
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s HTTP %d", op, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, atrustMaxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > atrustMaxResponseBytes {
		return nil, fmt.Errorf("%s 响应过大", op)
	}
	return data, nil
}

func (s *atrustPwdSession) encrypt(plain string) (string, error) {
	n, ok := new(big.Int).SetString(strings.TrimSpace(s.pubKey), 16)
	if !ok || n.Sign() <= 0 {
		return "", errors.New("网关返回的 RSA 公钥无效")
	}
	e, err := strconv.Atoi(strings.TrimSpace(s.pubKeyExp))
	if err != nil || e < 3 || e%2 == 0 {
		return "", errors.New("网关返回的 RSA 公钥指数无效")
	}
	pub := &rsa.PublicKey{N: n, E: e}
	maxChunk := pub.Size() - 11
	if maxChunk <= 0 {
		return "", errors.New("网关 RSA 公钥长度过短")
	}
	msg := []byte(plain + "_" + s.antiReplayRand)
	ciphertext := make([]byte, 0, ((len(msg)+maxChunk-1)/maxChunk)*pub.Size())
	for len(msg) > 0 {
		chunkSize := min(len(msg), maxChunk)
		chunk, encErr := rsa.EncryptPKCS1v15(rand.Reader, pub, msg[:chunkSize])
		if encErr != nil {
			return "", fmt.Errorf("加密密码失败：%w", encErr)
		}
		ciphertext = append(ciphertext, chunk...)
		msg = msg[chunkSize:]
	}
	return hex.EncodeToString(ciphertext), nil
}

func atrustHMAC(key, msg []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(msg)
	return strings.ToUpper(hex.EncodeToString(mac.Sum(nil)))
}

func (s *atrustPwdSession) authConfig(ctx context.Context) ([]auth.AuthInfo, error) {
	_, infos, err := s.authConfigWith(ctx, false, true)
	return infos, err
}

func (s *atrustPwdSession) authConfigWith(ctx context.Context, mod, needTicket bool) (int, []auth.AuthInfo, error) {
	params := auth.WithSharedParams(nil)
	if mod {
		params.Set("mod", "1")
	}
	if needTicket {
		params.Set("needTicket", "1")
	}
	u := s.baseURL + "/passport/v1/public/authConfig?" + params.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, nil, err
	}
	s.setHeaders(req, "")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	body, err := s.readBody(resp, "authConfig")
	if err != nil {
		return 0, nil, err
	}
	var re struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			AuthServerInfoList []auth.AuthInfo `json:"authServerInfoList"`
			IsLogin            int             `json:"isLogin"`
			CSRF               string          `json:"csrfToken"`
			Ticket             string          `json:"ticket"`
			Security           struct {
				CSRF string `json:"csrfToken"`
			} `json:"security"`
			PubKey         string `json:"pubKey"`
			PubKeyExp      string `json:"pubKeyExp"`
			AntiReplayRand string `json:"antiReplayRand"`
			AntiMITM       struct {
				Enable             int    `json:"enable"`
				DevicePubKeyMod    string `json:"devicePubKeyMod"`
				DevicePubKeyExp    string `json:"devicePubKeyExp"`
				RSACert            string `json:"rsaCert"`
				SM2EncCert         string `json:"sm2encCert"`
				Challenge          string `json:"challenge"`
				EncryptedChallenge string `json:"encryptedChallenge"`
				Ticket             string `json:"ticket"`
				AntiMITMRequest    bool   `json:"antiMITMRequest"`
				MITMSignature      string `json:"mitmSig"`
			} `json:"antiMITMAttackData"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &re); err != nil {
		return 0, nil, fmt.Errorf("解析 authConfig 响应失败：%w", err)
	}
	if re.Code != 0 {
		return 0, nil, fmt.Errorf("authConfig failed with code %d: %s", re.Code, re.Message)
	}
	s.csrfToken = re.Data.CSRF
	if s.csrfToken == "" {
		s.csrfToken = re.Data.Security.CSRF
	}
	s.pubKey = re.Data.PubKey
	s.pubKeyExp = re.Data.PubKeyExp
	if re.Data.AntiReplayRand != "" {
		s.antiReplayRand = re.Data.AntiReplayRand
	}
	if re.Data.Ticket != "" {
		s.ticket = re.Data.Ticket
	}
	anti := re.Data.AntiMITM
	first := sha256.Sum256([]byte(anti.DevicePubKeyMod + anti.DevicePubKeyExp + atrustSignatureSalt))
	second := sha256.Sum256([]byte(strings.ToUpper(hex.EncodeToString(first[:])) + anti.Challenge))
	s.signKey = make([]byte, sha256.Size)
	for i := range s.signKey {
		s.signKey[i] = first[i] ^ second[i]
	}
	if anti.Enable == 1 && !anti.AntiMITMRequest && len(s.signKey) > 0 && anti.Ticket != "" {
		_ = s.performAntiMITMRequest(ctx, anti.Ticket)
	}
	return re.Data.IsLogin, re.Data.AuthServerInfoList, nil
}

func (s *atrustPwdSession) fetchCheckCode(ctx context.Context) ([]byte, error) {
	params := auth.WithSharedParams(url.Values{"rnd": {strconv.FormatInt(time.Now().UnixMilli(), 10)}})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.baseURL+"/passport/v1/public/checkCode?"+params.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", auth.UserAgent)
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	return s.readBody(resp, "checkCode")
}

func (s *atrustPwdSession) loginPassword(ctx context.Context, username, password, domain string) (atrustModifyPwdData, error) {
	fullUser := username
	if domain != "" {
		fullUser = username + "@" + domain
	}
	graphCode := ""
	for attempt := 0; attempt <= atrustMaxCaptchaAttempts; attempt++ {
		cipher, err := s.encrypt(password)
		if err != nil {
			return atrustModifyPwdData{}, err
		}
		payload := map[string]any{
			"username":    fullUser,
			"password":    cipher,
			"rememberPwd": "0",
		}
		if graphCode != "" {
			payload["graphCheckCode"] = graphCode
		}
		rawReq, err := json.Marshal(payload)
		if err != nil {
			return atrustModifyPwdData{}, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.baseURL+"/passport/v1/auth/psw?"+auth.WithSharedParams(nil).Encode(), bytes.NewReader(rawReq))
		if err != nil {
			return atrustModifyPwdData{}, err
		}
		s.setHeaders(req, "application/json;charset=utf-8")
		req.Header.Set("x-sdp-env", s.env)
		resp, err := s.httpClient.Do(req)
		if err != nil {
			return atrustModifyPwdData{}, err
		}
		body, err := s.readBody(resp, "auth/psw")
		if err != nil {
			return atrustModifyPwdData{}, err
		}
		var re struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    struct {
				Ticket               string          `json:"ticket"`
				GraphCheckCodeEnable int             `json:"graphCheckCodeEnable"`
				NextService          string          `json:"nextService"`
				AntiReplayRand       string          `json:"antiReplayRand"`
				ModifyPwdCode        atrustFlexInt   `json:"modifyPwdCode"`
				ModifyPwdMessage     string          `json:"modifyPwdMessage"`
				PswStrategy          json.RawMessage `json:"pswStrategy"`
				Username             string          `json:"username"`
				Domain               string          `json:"domain"`
				PwdRulePrompt        string          `json:"pwdRulePrompt"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &re); err != nil {
			return atrustModifyPwdData{}, fmt.Errorf("解析密码认证响应失败：%w", err)
		}
		if re.Data.AntiReplayRand != "" {
			s.antiReplayRand = re.Data.AntiReplayRand
		}
		if re.Code != 0 {
			if re.Data.GraphCheckCodeEnable == 1 && attempt < atrustMaxCaptchaAttempts {
				if s.ask == nil {
					return atrustModifyPwdData{}, errors.New("网关要求图形点选验证码，但当前不支持交互验证")
				}
				img, imgErr := s.fetchCheckCode(ctx)
				if imgErr != nil {
					return atrustModifyPwdData{}, imgErr
				}
				_, _ = s.authConfig(ctx)
				ans, askErr := s.ask(ctx, Challenge{
					Kind:    "click-captcha",
					Message: "按网关要求依次点击图片。",
					Image:   img,
				})
				if askErr != nil {
					return atrustModifyPwdData{}, askErr
				}
				encoded, encErr := encodeATrustClickCaptcha(ans, img)
				if encErr != nil {
					return atrustModifyPwdData{}, encErr
				}
				graphCode = encoded
				continue
			}
			return atrustModifyPwdData{}, fmt.Errorf("password authentication failed with code %d: %s", re.Code, re.Message)
		}
		if re.Data.Ticket == "" {
			return atrustModifyPwdData{}, errors.New("密码认证成功但未返回有效凭证")
		}
		s.ticket = re.Data.Ticket
		s.username = fullUser
		s.nextService = re.Data.NextService
		return atrustModifyPwdData{
			NextService:      re.Data.NextService,
			ModifyPwdCode:    re.Data.ModifyPwdCode,
			ModifyPwdMessage: re.Data.ModifyPwdMessage,
			PswStrategy:      re.Data.PswStrategy,
			Username:         re.Data.Username,
			Domain:           re.Data.Domain,
			PwdRulePrompt:    re.Data.PwdRulePrompt,
		}, nil
	}
	return atrustModifyPwdData{}, errors.New("图形验证码校验次数过多，请重试")
}

func encodeATrustClickCaptcha(ans Answer, img []byte) (string, error) {
	if len(ans.Points) == 0 {
		return "", errors.New("未选择验证码坐标")
	}
	w, h := ans.Width, ans.Height
	if w <= 0 || h <= 0 {
		cfg, _, err := image.DecodeConfig(bytes.NewReader(img))
		if err != nil {
			return "", errors.New("无法解析验证码图片尺寸")
		}
		w, h = cfg.Width, cfg.Height
	}
	coords := make([][]int, len(ans.Points))
	for i, pt := range ans.Points {
		coords[i] = []int{pt[0], pt[1]}
	}
	raw, err := json.Marshal(struct {
		Coordinates [][]int `json:"coordinates"`
		Width       int     `json:"width"`
		Height      int     `json:"height"`
	}{Coordinates: coords, Width: w, Height: h})
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (s *atrustPwdSession) reportEnv(ctx context.Context) error {
	if s.ticket != "" {
		_ = s.endpointStrategy(ctx)
	}
	path := "/controller/v1/public/reportEnv?" + auth.WithSharedParams(nil).Encode()
	env, failure := atrustReportEnv(s.deviceID, s.macAddresses)
	payload := map[string]any{
		"ticket":   s.ticket,
		"deviceId": s.deviceID,
		"accessIp": "",
		"env":      env,
		"failure":  failure,
		"timing":   "pre-login",
	}
	rawReq, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.baseURL+path, bytes.NewReader(rawReq))
	if err != nil {
		return err
	}
	s.setHeaders(req, "application/json;charset=utf-8")
	if len(s.signKey) > 0 {
		sig := atrustHMAC(s.signKey, append([]byte(path), rawReq...))
		req.Header.Set("X-Request-Sig", sig)
		req.Header.Set("x-sdp-signature", sig)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	body, err := s.readBody(resp, "reportEnv")
	if err != nil {
		return err
	}
	var re struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &re); err != nil {
		return err
	}
	if re.Code != 0 {
		return fmt.Errorf("reportEnv failed with code %d: %s", re.Code, re.Message)
	}
	return nil
}

func (s *atrustPwdSession) authCheck(ctx context.Context) (atrustModifyPwdData, error) {
	u := s.baseURL + "/passport/v1/auth/authCheck?" + auth.WithSharedParams(nil).Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return atrustModifyPwdData{}, err
	}
	s.setHeaders(req, "")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return atrustModifyPwdData{}, err
	}
	body, err := s.readBody(resp, "authCheck")
	if err != nil {
		return atrustModifyPwdData{}, err
	}
	var re struct {
		Code    int                 `json:"code"`
		Message string              `json:"message"`
		Data    atrustModifyPwdData `json:"data"`
	}
	if err := json.Unmarshal(body, &re); err != nil {
		return atrustModifyPwdData{}, err
	}
	if re.Code != 0 {
		return atrustModifyPwdData{}, fmt.Errorf("authCheck failed with code %d: %s", re.Code, re.Message)
	}
	return re.Data, nil
}

func (s *atrustPwdSession) submitForcedModifyPwd(ctx context.Context, form url.Values) error {
	u := s.baseURL + "/passport/v1/auth/modifyPwd?" + auth.WithSharedParams(nil).Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	s.setHeaders(req, "application/x-www-form-urlencoded")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	body, err := s.readBody(resp, "modifyPwd")
	if err != nil {
		return err
	}
	var re struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			Ticket string `json:"ticket"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &re); err != nil {
		return fmt.Errorf("解析改密响应失败：%w", err)
	}
	if re.Data.Ticket != "" {
		s.ticket = re.Data.Ticket
	}
	if re.Code != 0 {
		return fmt.Errorf("modifyPwd failed with code %d: %s", re.Code, re.Message)
	}
	return nil
}

func (s *atrustPwdSession) submitSecurityModifyPwd(ctx context.Context, oldPassword, newPassword string) error {
	oldCipher, err := s.encrypt(oldPassword)
	if err != nil {
		return err
	}
	newCipher, err := s.encrypt(newPassword)
	if err != nil {
		return err
	}
	rawReq, err := json.Marshal(map[string]string{
		"oldPassword": oldCipher,
		"newPassword": newCipher,
	})
	if err != nil {
		return err
	}
	u := s.baseURL + "/passport/v1/security/modifyPwd?" + auth.WithSharedParams(nil).Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(rawReq))
	if err != nil {
		return err
	}
	s.setHeaders(req, "application/json;charset=utf-8")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	body, err := s.readBody(resp, "security/modifyPwd")
	if err != nil {
		return err
	}
	var re struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &re); err != nil {
		return fmt.Errorf("解析改密响应失败：%w", err)
	}
	if re.Code != 0 {
		return fmt.Errorf("security/modifyPwd failed with code %d: %s", re.Code, re.Message)
	}
	return nil
}

func atrustResolveLoginDomain(list []auth.AuthInfo, configured string) string {
	if strings.TrimSpace(configured) != "" {
		return strings.TrimSpace(configured)
	}
	for _, info := range list {
		if info.AuthType == "auth/psw" && strings.TrimSpace(info.LoginDomain) != "" {
			return strings.TrimSpace(info.LoginDomain)
		}
	}
	return "local"
}

func completeATrustForcedPasswordChange(
	ctx context.Context,
	baseHost string,
	settings Settings,
	dial func(context.Context, string, string) (net.Conn, error),
	ask func(context.Context, Challenge) (Answer, error),
) (changed bool, newPassword string, skipped bool, err error) {
	if ask == nil {
		return false, "", false, errors.New("aTrust 网关要求先修改密码，请通过应用内修改密码或前往网关门户处理")
	}
	sess := newATrustPwdSession(baseHost, dial, ask)
	if deviceID := aTrustDeviceIDFromClientData(settings.Resume); deviceID != "" {
		sess.deviceID = deviceID
		sess.env = atrustEnvHeader(deviceID)
	}
	defer sess.httpClient.CloseIdleConnections()

	infos, err := sess.authConfig(ctx)
	if err != nil {
		return false, "", false, localizeATrustError(err)
	}
	domain := atrustResolveLoginDomain(infos, settings.Domain)
	pwdData, err := sess.loginPassword(ctx, settings.Username, settings.Password, domain)
	if err != nil {
		return false, "", false, localizeATrustError(err)
	}
	if err := sess.reportEnv(ctx); err != nil {
		return false, "", false, localizeATrustError(err)
	}
	stepData := pwdData
	if stepData.NextService != "auth/modifyPwd" {
		checked, checkErr := sess.authCheck(ctx)
		if checkErr != nil {
			return false, "", false, localizeATrustError(checkErr)
		}
		if checked.NextService == "auth/modifyPwd" {
			stepData = checked
		}
	}
	if stepData.NextService != "auth/modifyPwd" {
		return false, "", false, errors.New("aTrust 网关要求先修改密码，但未能获取改密策略信息")
	}

	canSkip := int(stepData.ModifyPwdCode) == atrustCodePasswordChangeSkippable
	showAccount := int(stepData.ModifyPwdCode) == atrustCodePasswordAccountRename || canSkip
	strategy := decodeATrustPasswordStrategy(stepData.PswStrategy)
	hint := strings.TrimSpace(stepData.PwdRulePrompt)
	if hint == "" {
		hint = strategy.hint()
	}
	baseMsg := sanitizeDetail(stepData.ModifyPwdMessage, 200)
	if baseMsg == "" {
		baseMsg = "aTrust 网关要求先修改密码后才能继续登录。"
	}
	codeKind := "policy"
	if showAccount {
		codeKind = "rename"
	} else if strategy.ChangeFirstLogin {
		codeKind = "initial"
	}

	msg := baseMsg
	for attempt := 0; attempt < atrustMaxPwdChangeAttempts; attempt++ {
		ans, askErr := ask(ctx, Challenge{
			Kind:                  "password-change",
			CodeKind:              codeKind,
			Message:               msg,
			Username:              settings.Username,
			PolicyHint:            hint,
			CanSkipPasswordChange: canSkip,
			ShowNewUsername:       showAccount,
			RequireOldPassword:    false,
		})
		if askErr != nil {
			return false, "", false, askErr
		}
		if ans.SkipPasswordChange {
			if !canSkip {
				return false, "", false, errors.New("该网关不允许跳过修改密码")
			}
			if skipErr := sess.submitForcedModifyPwd(ctx, url.Values{"skip": {"true"}}); skipErr != nil {
				return false, "", false, localizeATrustError(skipErr)
			}
			return false, "", true, nil
		}
		if ans.NewPassword == "" {
			msg = "请输入新密码。"
			continue
		}
		if showAccount && strings.TrimSpace(ans.NewUsername) == "" {
			msg = "该网关要求同时设置新账号名。"
			continue
		}
		oldPwd := ans.OldPassword
		if oldPwd == "" {
			oldPwd = settings.Password
		}
		oldCipher, encErr := sess.encrypt(oldPwd)
		if encErr != nil {
			return false, "", false, encErr
		}
		newCipher, encErr := sess.encrypt(ans.NewPassword)
		if encErr != nil {
			return false, "", false, encErr
		}
		form := url.Values{
			"oldPassword": {oldCipher},
			"newPassword": {newCipher},
		}
		if showAccount {
			form.Set("newUserName", strings.TrimSpace(ans.NewUsername))
		}
		if submitErr := sess.submitForcedModifyPwd(ctx, form); submitErr != nil {
			if attempt+1 < atrustMaxPwdChangeAttempts && ctx.Err() == nil {
				msg = localizeATrustError(submitErr).Error() + "，请重新设置。"
				continue
			}
			return false, "", false, localizeATrustError(submitErr)
		}
		return true, ans.NewPassword, false, nil
	}
	return false, "", false, errors.New("修改密码失败次数过多，请稍后重试")
}

func changePasswordATrust(ctx context.Context, settings Settings, req PasswordChangeRequest, ask func(context.Context, Challenge) (Answer, error)) error {
	gateway, err := url.Parse(settings.Gateway)
	if err != nil || !isHTTPS(gateway) || gateway.Hostname() == "" {
		return errors.New("网关地址无效")
	}
	port, err := parseGatewayPort(gateway)
	if err != nil {
		return err
	}
	if strings.TrimSpace(settings.Username) == "" {
		return errors.New("请输入账号")
	}

	changeCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	spaSeed := normalizeSPACode(settings.SPA)
	deviceID := aTrustDeviceIDFromClientData(settings.Resume)
	var dial func(context.Context, string, string) (net.Conn, error)
	if spaSeed != "" {
		if err := ValidateSPACode(spaSeed); err != nil {
			return err
		}
		autoDetect := tun.Supported() && !isLoopbackHost(gateway.Hostname())
		transport, transportErr := underlay.New(underlay.Options{AutoDetect: autoDetect})
		if transportErr != nil {
			return errors.New("无法初始化网关网络连接")
		}
		defer transport.Close()
		if tun.Supported() {
			transport.ExcludeIP(tun.InterfaceAddress().AsSlice())
		}
		spa, spaErr := newSPADialer(spaSeed, deviceID, transport.DialContext)
		if spaErr != nil {
			return spaErr
		}
		deviceID = spa.deviceID
		spa.controllerAddr = net.JoinHostPort(gateway.Hostname(), strconv.Itoa(port))
		dial = spa.DialContext
	}

	sess := newATrustPwdSession(atrustAuthHost(gateway, port), dial, ask)
	if deviceID != "" {
		sess.deviceID = deviceID
		sess.env = atrustEnvHeader(deviceID)
	}
	defer sess.httpClient.CloseIdleConnections()

	infos, err := sess.authConfig(changeCtx)
	if err != nil {
		return localizeATrustError(err)
	}
	domain := atrustResolveLoginDomain(infos, settings.Domain)
	pwdData, err := sess.loginPassword(changeCtx, settings.Username, req.OldPassword, domain)
	if err != nil {
		return localizeATrustError(err)
	}
	if err := sess.reportEnv(changeCtx); err != nil {
		return localizeATrustError(err)
	}

	isForced := pwdData.NextService == "auth/modifyPwd"
	if !isForced {
		if checked, checkErr := sess.authCheck(changeCtx); checkErr == nil && checked.NextService == "auth/modifyPwd" {
			isForced = true
			pwdData = checked
		}
	}
	if isForced {
		oldCipher, encErr := sess.encrypt(req.OldPassword)
		if encErr != nil {
			return encErr
		}
		newCipher, encErr := sess.encrypt(req.NewPassword)
		if encErr != nil {
			return encErr
		}
		form := url.Values{
			"oldPassword": {oldCipher},
			"newPassword": {newCipher},
		}
		if err := sess.submitForcedModifyPwd(changeCtx, form); err != nil {
			return localizeATrustError(err)
		}
	} else {
		if err := sess.submitSecurityModifyPwd(changeCtx, req.OldPassword, req.NewPassword); err != nil {
			return localizeATrustError(err)
		}
	}
	if settings.OnPasswordChanged != nil {
		settings.OnPasswordChanged(req.NewPassword)
	}
	return nil
}
