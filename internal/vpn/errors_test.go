package vpn

import (
	"errors"
	"strings"
	"testing"
)

func TestGatewayDiagnosticsRedactAuthenticationValues(t *testing.T) {
	for _, raw := range []string{
		`Get "https://vpn.example.org/passport/v1/auth/cas?ticket=private-ticket&state=private-state": EOF`,
		`Get "https://vpn.example.org/passport/v1/auth/httpsOauth2?code=private-code&state=private-state": EOF`,
		`{"oldPassword":"a private value", "newPassword":"private-new", "spaSecret":"private-code"}`,
		`totpToken=private-otp&radiusToken=private-radius&csrfToken=private-csrf`,
		`Cookie: sid=private-sid; another=private-value`,
		`Authorization: Bearer private-authorization`,
		`refresh_token=private-refresh access_token=private-access`,
	} {
		for _, localize := range []func(error) error{localizeATrustError, localizeEasyConnectError} {
			got := localize(errors.New(raw)).Error()
			if strings.Contains(got, "private") || !strings.Contains(got, "[redacted]") {
				t.Errorf("sensitive diagnostic was not redacted: %s", got)
			}
		}
	}
	err := parseTCPTunnelAuthResponse(`{"code":10000004,"message":"session expired sid=private-sid"}`)
	if !errors.Is(err, ErrSessionExpired) || strings.Contains(err.Error(), "private") || !strings.Contains(err.Error(), "10000004") {
		t.Fatal("tunnel error must keep expiry and error code but omit the SID")
	}
}

func TestLocalizeEasyConnectErrorExtractsXMLReasonWithoutSecrets(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		wantSubs []string
		denySubs []string
	}{
		{
			name:     "password change required",
			err:      errors.New(`Login failed: <?xml version="1.0"?><Auth><Result>0</Result><ErrorCode>1002</ErrorCode><Message>密码已过期，请先修改密码</Message><TwfID>secret-twf-123</TwfID></Auth>`),
			wantSubs: []string{"EasyConnect 登录失败", "密码已过期，请先修改密码", "错误码 1002"},
			denySubs: []string{"secret-twf-123", "<Auth>", "<TwfID>"},
		},
		{
			name:     "cdata and note fallback",
			err:      errors.New(`Login failed: <Auth><Result>0</Result><Note><![CDATA[账号已被锁定 & 请联系管理员]]></Note><RSA_ENCRYPT_KEY>deadbeef</RSA_ENCRYPT_KEY></Auth>`),
			wantSubs: []string{"EasyConnect 登录失败", "账号已被锁定 & 请联系管理员"},
			denySubs: []string{"deadbeef", "<RSA_ENCRYPT_KEY>", "CDATA"},
		},
		{
			name:     "unsupported next auth",
			err:      errors.New(`Not implemented auth: <Auth><Result>1</Result><NextAuth>5</NextAuth><NextService>auth/psw</NextService><Message>需要修改密码</Message></Auth>`),
			wantSubs: []string{"暂不支持的认证步骤", "需要修改密码", "NextService=auth/psw", "NextAuth=5"},
			denySubs: []string{"<Auth>"},
		},
		{
			name:     "sms verification detail",
			err:      errors.New(`SMS code verification failed: <Auth><Message>验证码错误或已过期</Message><ErrorCode>201</ErrorCode></Auth>`),
			wantSubs: []string{"短信验证码校验失败", "验证码错误或已过期", "错误码 201"},
		},
		{
			name:     "totp verification detail",
			err:      errors.New(`TOTP verification failed: <Auth><ErrorMsg>动态口令不正确</ErrorMsg></Auth>`),
			wantSubs: []string{"动态口令（TOTP）校验失败", "动态口令不正确"},
		},
		{
			name:     "empty xml falls back cleanly",
			err:      errors.New(`Login failed: <Auth><Result>0</Result></Auth>`),
			wantSubs: []string{"EasyConnect 登录失败，请检查账号、密码或验证码"},
			denySubs: []string{"<Auth>"},
		},
		{
			name:     "plain error redacts secrets",
			err:      errors.New(`Post "https://vpn.example.com/por/login_psw.csp?twfid=abc123": EOF`),
			wantSubs: []string{"EasyConnect 登录失败", "twfid=[redacted]", "EOF"},
			denySubs: []string{"abc123"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := localizeEasyConnectError(tc.err).Error()
			for _, sub := range tc.wantSubs {
				if !strings.Contains(got, sub) {
					t.Fatalf("got %q, want substring %q", got, sub)
				}
			}
			for _, deny := range tc.denySubs {
				if strings.Contains(got, deny) {
					t.Fatalf("got %q, must not contain %q", got, deny)
				}
			}
		})
	}
}

func TestLocalizeATrustErrorPreservesGatewayReason(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		wantSubs []string
		denySubs []string
	}{
		{
			name:     "password failure with message and code",
			err:      errors.New("password authentication failed with code 75500001: 密码已过期，请修改密码"),
			wantSubs: []string{"aTrust 登录失败（密码认证）", "密码已过期，请修改密码", "错误码 75500001"},
		},
		{
			name:     "auth type mismatch",
			err:      errors.New("auth type/login domain combination not found: auth type: auth/psw, login domain: local"),
			wantSubs: []string{"网关未提供此认证方式和认证域的组合"},
		},
		{
			name:     "unsupported next auth step",
			err:      errors.New("unsupported next authentication service: auth/modifyPsw"),
			wantSubs: []string{"暂不支持的验证步骤", "auth/modifyPsw"},
		},
		{
			name:     "captcha attempts exhausted",
			err:      errors.New("captcha verification failed after 5 attempts"),
			wantSubs: []string{"图形验证码连续 5 次校验失败"},
		},
		{
			name:     "reportEnv code only",
			err:      errors.New("reportEnv failed with code 10000099"),
			wantSubs: []string{"上报环境信息", "错误码 10000099"},
		},
		{
			name:     "http status",
			err:      errors.New("aTrust server manifest returned HTTP status 502"),
			wantSubs: []string{"HTTP 502"},
		},
		{
			name:     "fallback redacts sid",
			err:      errors.New("request failed with sid=topsecret123"),
			wantSubs: []string{"aTrust 登录失败", "sid=[redacted]"},
			denySubs: []string{"topsecret123"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := localizeATrustError(tc.err).Error()
			for _, sub := range tc.wantSubs {
				if !strings.Contains(got, sub) {
					t.Fatalf("got %q, want substring %q", got, sub)
				}
			}
			for _, deny := range tc.denySubs {
				if strings.Contains(got, deny) {
					t.Fatalf("got %q, must not contain %q", got, deny)
				}
			}
		})
	}
}
