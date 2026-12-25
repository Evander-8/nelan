package vpn

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestHIDFormFromMAC(t *testing.T) {
	for _, mac := range []string{"02:ab:00:00:00:01", "02-AB-00-00-00-01", "02ab.0000.0001"} {
		t.Run(mac, func(t *testing.T) {
			form, macUsed, hostUsed, err := (easyConnectHIDOptions{MACAddress: mac, Hostname: "TEST-PC"}).form(nil)
			if err != nil {
				t.Fatal(err)
			}
			// MD5 of raw 6 address bytes, uppercased hex (not MD5 of formatted text).
			if macUsed != "02-ab-00-00-00-01" ||
				hostUsed != "TEST-PC" ||
				form.Get("hid") != "3EF96F2439D01059F419D5256CA4F037" ||
				form.Get("macaddress") != "02-ab-00-00-00-01" ||
				form.Get("hostname") != "VEVTVC1QQw==" {
				t.Fatalf("unexpected HID form: macUsed=%q hostUsed=%q form=%v", macUsed, hostUsed, form)
			}
		})
	}

	host, err := os.Hostname()
	if err != nil {
		t.Skip("cannot read local hostname")
	}
	form, _, _, err := (easyConnectHIDOptions{MACAddress: "02:ab:00:00:00:01"}).form(nil)
	if err != nil {
		t.Fatalf("default hostname form failed: %v", err)
	}
	if form.Get("hostname") == "" && host != "" {
		t.Fatal("expected base64 local hostname")
	}

	explicit, _, _, err := (easyConnectHIDOptions{
		HID:        " 0123456789abcdef0123456789abcdef ",
		MACAddress: "02:ab:00:00:00:01",
		Hostname:   "TEST-PC",
	}).form(nil)
	if err != nil {
		t.Fatalf("explicit HID form error: %v", err)
	}
	if explicit.Get("hid") != "0123456789ABCDEF0123456789ABCDEF" {
		t.Fatalf("explicit hid = %q, want 0123456789ABCDEF0123456789ABCDEF", explicit.Get("hid"))
	}
	if explicit.Get("macaddress") != "02-ab-00-00-00-01" {
		t.Fatalf("explicit macaddress = %q, want 02-ab-00-00-00-01", explicit.Get("macaddress"))
	}
	wideHID := strings.Repeat("码", 128)
	wideForm, _, _, err := (easyConnectHIDOptions{
		HID:        wideHID,
		MACAddress: "02:ab:00:00:00:01",
		Hostname:   "TEST-PC",
	}).form(nil)
	if err != nil || wideForm.Get("hid") != wideHID {
		t.Fatalf("128-rune explicit HID form = %q, %v", wideForm.Get("hid"), err)
	}

	for _, bad := range []easyConnectHIDOptions{
		{MACAddress: "not-a-mac"},
		{MACAddress: "02:ab:00:00:00:01:02:03"},
		{MACAddress: "02:ab:00:00:00:01", Hostname: "bad\nhost"},
		{MACAddress: "02:ab:00:00:00:01", Hostname: strings.Repeat("a", 256)},
		{MACAddress: "02:ab:00:00:00:01", HID: "bad hid"},
		{MACAddress: "02:ab:00:00:00:01", HID: "bad\nhid"},
		{MACAddress: "02:ab:00:00:00:01", HID: strings.Repeat("a", 129)},
		{MACAddress: "02:ab:00:00:00:01", HID: strings.Repeat("码", 129)},
	} {
		if _, _, _, err := bad.form(nil); err == nil {
			t.Fatalf("expected error for %+v", bad)
		}
	}
}

func TestPickLocalMAC(t *testing.T) {
	mustMAC := func(s string) net.HardwareAddr {
		m, err := net.ParseMAC(s)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	ifaces := []net.Interface{
		{Index: 1, Name: "Loopback", Flags: net.FlagUp | net.FlagLoopback, HardwareAddr: mustMAC("00:00:00:00:00:00")},
		{Index: 2, Name: "Ethernet-Down", Flags: 0, HardwareAddr: mustMAC("00:11:22:33:44:55")},
		{Index: 3, Name: "vEthernet (WSL)", Flags: net.FlagUp, HardwareAddr: mustMAC("00:15:5d:00:00:01")},
		{Index: 4, Name: "Local-MAC", Flags: net.FlagUp, HardwareAddr: mustMAC("02:aa:bb:cc:dd:ee")},
		{Index: 5, Name: "Multicast", Flags: net.FlagUp, HardwareAddr: mustMAC("01:aa:bb:cc:dd:ee")},
		{Index: 6, Name: "Wi-Fi", Flags: net.FlagUp, HardwareAddr: mustMAC("a4:5e:60:11:22:33")},
		{Index: 7, Name: "nelan-tun", Flags: net.FlagUp, HardwareAddr: mustMAC("00:ff:11:22:33:44")},
	}
	if got := pickLocalMAC(ifaces, nil); got != "a4-5e-60-11-22-33" {
		t.Fatalf("pickLocalMAC = %q, want a4-5e-60-11-22-33", got)
	}
	if got := pickLocalMAC(ifaces[:2], nil); got != "" {
		t.Fatalf("expected empty MAC when no active physical NIC, got %q", got)
	}
}

func TestEasyConnectAuthFactorDispatch(t *testing.T) {
	for _, tt := range []struct {
		name, result, service, next, code string
		want                              error
	}{
		{"HID service", "2", "auth/hid", "", "1", errECHIDRequired},
		{"HID number", "2", "", "4", "1", errECHIDRequired},
		{"SMS", "2", "auth/sms", "2", "1", errECSMSRequired},
		{"TOTP", "2", "auth/token", "7", "1", errECTOTPRequired},
		{"cert", "2", "", "0", "1", errECCertRequired},
		{"finished", "1", "", "-1", "1", nil},
		{"legacy finished", "1", "", "", "", nil},
		{"relogin finished", "1", "", "-1", "20021", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := &easyConnectAuthenticator{}
			err := a.handleAuthResponse(ecAuthResponse{
				Result: tt.result, ErrorCode: tt.code, NextService: tt.service, NextAuth: tt.next,
			})
			if !errors.Is(err, tt.want) {
				t.Fatalf("got err %v, want %v", err, tt.want)
			}
		})
	}

	for _, bad := range []ecAuthResponse{
		{Result: "0", NextService: "auth/hid", ErrorCode: "20046"},
		{Result: "0", ErrorCode: "20021"},
		{Result: "1", NextService: "auth/unknown", ErrorCode: "1"},
		{Result: "2", NextAuth: "-1", ErrorCode: "1"},
		{},
	} {
		a := &easyConnectAuthenticator{}
		if err := a.handleAuthResponse(bad); err == nil {
			t.Fatalf("expected error for %+v", bad)
		}
	}
}

func newTestECAuthServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return srv, u.Host
}

func TestEasyConnectAuthHIDAndSMSFlow(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	modulusHex := key.N.Text(16)

	var approve atomic.Bool
	var hidCode atomic.Value
	hidCode.Store("20046")
	var submitCount atomic.Int32
	var captchaAsked atomic.Bool
	var smsAsked atomic.Bool

	srv, serverHost := newTestECAuthServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != easyConnectUserAgent {
			t.Errorf("unexpected User-Agent: %q", r.Header.Get("User-Agent"))
		}
		switch r.URL.Path {
		case "/por/login_auth.csp":
			fmt.Fprintf(w, `<Auth><ErrorCode>1</ErrorCode><TwfID>init-sid</TwfID><RSA_ENCRYPT_KEY>%s</RSA_ENCRYPT_KEY><RSA_ENCRYPT_EXP>%d</RSA_ENCRYPT_EXP><CSRF_RAND_CODE>csrf123</CSRF_RAND_CODE><RndImg>1</RndImg></Auth>`, modulusHex, key.E)
		case "/por/rand_code.csp":
			if r.Header.Get("Cookie") != "TWFID=init-sid" {
				t.Errorf("captcha cookie = %q", r.Header.Get("Cookie"))
			}
			_, _ = w.Write([]byte("PNGDATA"))
		case "/por/login_psw.csp":
			if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
				t.Errorf("login_psw content-type = %q", r.Header.Get("Content-Type"))
			}
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse login_psw form: %v", err)
			}
			if r.FormValue("svpn_rand_code") != "ABCD" || r.FormValue("svpn_req_randcode") != "csrf123" {
				t.Errorf("unexpected login_psw fields: %v", r.Form)
			}
			cipher, decErr := hex.DecodeString(r.FormValue("svpn_password"))
			if decErr != nil {
				t.Errorf("decode password hex: %v", decErr)
			}
			plain, decErr := rsa.DecryptPKCS1v15(rand.Reader, key, cipher)
			if decErr != nil || string(plain) != "secret_csrf123" {
				t.Errorf("decrypted password = %q, err = %v", string(plain), decErr)
			}
			fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>2</Result><NextAuth>4</NextAuth><NextService><![CDATA[auth/hid]]></NextService><TwfID>hid-sid</TwfID></Auth>`)
		case "/por/hardid.csp":
			if r.Header.Get("Cookie") != "TWFID=hid-sid" {
				t.Errorf("hardid cookie = %q", r.Header.Get("Cookie"))
			}
			fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>2</Result></Auth>`)
		case "/por/login_hid.csp":
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse login_hid form: %v", err)
			}
			if r.FormValue("ignore") != "0" || r.FormValue("hid") != "3EF96F2439D01059F419D5256CA4F037" || r.FormValue("macaddress") != "02-ab-00-00-00-01" || r.FormValue("hostname") != "VEVTVC1QQw==" {
				t.Errorf("unexpected login_hid form: %v", r.Form)
			}
			if approve.Load() {
				fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>2</Result><NextService>auth/sms</NextService><TwfID>sms-sid</TwfID></Auth>`)
				return
			}
			fmt.Fprintf(w, `<Auth><ErrorCode>%s</ErrorCode><Result>0</Result><Note>device pending</Note><ADMIN_HINT>contact IT</ADMIN_HINT></Auth>`, hidCode.Load().(string))
		case "/por/submithid.csp":
			submitCount.Add(1)
			if r.URL.Query().Get("manual_submit") != "" {
				t.Errorf("submithid must not include manual_submit query: %s", r.URL.RawQuery)
			}
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse submithid form: %v", err)
			}
			if r.Form.Has("ignore") {
				t.Errorf("submithid must not include ignore field: %v", r.Form)
			}
			fmt.Fprint(w, `<Auth><ErrorCode>20200</ErrorCode><Result>0</Result><Note>submitted</Note></Auth>`)
		case "/por/login_sms.csp":
			if r.Header.Get("Cookie") != "TWFID=sms-sid" {
				t.Errorf("login_sms cookie = %q", r.Header.Get("Cookie"))
			}
			fmt.Fprint(w, `<Auth><USER_PHONE>138****8000</USER_PHONE></Auth>`)
		case "/por/login_sms1.csp":
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse login_sms1 form: %v", err)
			}
			if r.FormValue("svpn_inputsms") != "654321" {
				t.Errorf("unexpected sms code: %q", r.FormValue("svpn_inputsms"))
			}
			fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>1</Result><NextAuth>-1</NextAuth><TwfID>final-sid</TwfID></Auth>`)
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})

	var confirmResult atomic.Bool
	var confirmAsked atomic.Int32
	ask := func(_ context.Context, ch Challenge) (Answer, error) {
		switch ch.Kind {
		case "text-captcha":
			captchaAsked.Store(true)
			return Answer{Text: "ABCD"}, nil
		case "confirm":
			confirmAsked.Add(1)
			if ch.CodeKind != "hid-register" || !strings.Contains(ch.Message, "02-ab-00-00-00-01") || !strings.Contains(ch.Message, "TEST-PC") {
				t.Errorf("unexpected confirm challenge: %+v", ch)
			}
			return Answer{Confirm: confirmResult.Load()}, nil
		case "code":
			if ch.CodeKind == "sms" {
				smsAsked.Store(true)
				if !strings.Contains(ch.Message, "138****8000") {
					t.Errorf("expected masked phone in SMS challenge message, got %q", ch.Message)
				}
				return Answer{Text: "654321"}, nil
			}
		}
		return Answer{}, fmt.Errorf("unexpected challenge: %+v", ch)
	}

	makeAuth := func(register bool) *easyConnectAuthenticator {
		return &easyConnectAuthenticator{
			server:   serverHost,
			username: "alice",
			password: "secret",
			hid: easyConnectHIDOptions{
				MACAddress: "02:ab:00:00:00:01",
				Hostname:   "TEST-PC",
				Register:   register,
			},
			httpClient: srv.Client(),
			ask:        ask,
		}
	}

	// 1. Unregistered device with Register=false prompts confirmation; declining returns ErrHIDRegistrationRequired.
	a1 := makeAuth(false)
	if sid, err := a1.authenticate(context.Background()); !errors.Is(err, ErrHIDRegistrationRequired) || sid != "" || a1.twfID != "" {
		t.Fatalf("expected ErrHIDRegistrationRequired with empty sid, got sid=%q err=%v", sid, err)
	}
	if !captchaAsked.Load() || confirmAsked.Load() != 1 || submitCount.Load() != 0 {
		t.Fatalf("expected captcha+confirm without submit, captcha=%t confirm=%d submit=%d", captchaAsked.Load(), confirmAsked.Load(), submitCount.Load())
	}

	// 2. Register=false with user confirmation submits binding application and returns ErrHIDApprovalPending (20200).
	confirmResult.Store(true)
	a2 := makeAuth(false)
	if sid, err := a2.authenticate(context.Background()); !errors.Is(err, ErrHIDApprovalPending) || sid != "" || a2.twfID != "" {
		t.Fatalf("expected ErrHIDApprovalPending (20200), got sid=%q err=%v", sid, err)
	}
	if confirmAsked.Load() != 2 || submitCount.Load() != 1 {
		t.Fatalf("expected confirm=2 and exactly 1 submithid call, got confirm=%d submit=%d", confirmAsked.Load(), submitCount.Load())
	}

	// 2b. Register=true bypasses confirmation prompt directly.
	hidCode.Store("20046")
	a2b := makeAuth(true)
	if sid, err := a2b.authenticate(context.Background()); !errors.Is(err, ErrHIDApprovalPending) || sid != "" {
		t.Fatalf("expected ErrHIDApprovalPending (20200) for Register=true, got sid=%q err=%v", sid, err)
	}
	if confirmAsked.Load() != 2 || submitCount.Load() != 2 {
		t.Fatalf("Register=true should bypass confirm and submit, got confirm=%d submit=%d", confirmAsked.Load(), submitCount.Load())
	}

	// 3. Pending approval (20202) returns ErrHIDApprovalPending without re-submitting.
	hidCode.Store("20202")
	a3 := makeAuth(true)
	sid, err := a3.authenticate(context.Background())
	if !errors.Is(err, ErrHIDApprovalPending) || sid != "" || !strings.Contains(err.Error(), "20202") || !strings.Contains(err.Error(), "contact IT") {
		t.Fatalf("expected pending 20202 with admin hint, got sid=%q err=%v", sid, err)
	}
	if submitCount.Load() != 2 {
		t.Fatalf("expected no additional submithid call for 20202, got %d", submitCount.Load())
	}

	// 4. Approved device continues to SMS and returns the fully authorized session ID.
	approve.Store(true)
	a4 := makeAuth(false)
	sid, err = a4.authenticate(context.Background())
	if err != nil || sid != "final-sid" || !smsAsked.Load() {
		t.Fatalf("expected final-sid after HID->SMS, got sid=%q err=%v smsAsked=%t", sid, err, smsAsked.Load())
	}
}

func TestEasyConnectAuthHIDDirectRegistration(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	var submitHits atomic.Int32
	srv, serverHost := newTestECAuthServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/por/login_auth.csp":
			fmt.Fprintf(w, `<Auth><ErrorCode>1</ErrorCode><TwfID>s1</TwfID><RSA_ENCRYPT_KEY>%s</RSA_ENCRYPT_KEY><RSA_ENCRYPT_EXP>%d</RSA_ENCRYPT_EXP></Auth>`, key.N.Text(16), key.E)
		case "/por/login_psw.csp":
			fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>2</Result><NextService>auth/hid</NextService><TwfID>s2</TwfID></Auth>`)
		case "/por/hardid.csp":
			fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>1</Result><JS_AUTOSETUP>0</JS_AUTOSETUP><JS_IGNHID>0</JS_IGNHID><ISBEFORELOGIN>1</ISBEFORELOGIN><ENABLE_SMS_HID>0</ENABLE_SMS_HID><TwfID>s-hid-secret</TwfID></Auth>`)
		case "/por/submithid.csp":
			submitHits.Add(1)
			fmt.Fprint(w, `<Auth><ErrorCode>20200</ErrorCode><Result>0</Result><Note>awaiting approval</Note></Auth>`)
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})

	aNoReg := &easyConnectAuthenticator{
		server:     serverHost,
		username:   "alice",
		password:   "secret",
		hid:        easyConnectHIDOptions{MACAddress: "02:ab:00:00:00:01", Hostname: "PC", Register: false},
		httpClient: srv.Client(),
	}
	if _, err := aNoReg.authenticate(context.Background()); !errors.Is(err, ErrHIDRegistrationRequired) {
		t.Fatalf("expected ErrHIDRegistrationRequired, got %v", err)
	}
	if submitHits.Load() != 0 {
		t.Fatal("must not call submithid when Register=false")
	}

	var loginHIDHits atomic.Int32
	srvVerify, verifyHost := newTestECAuthServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/por/login_auth.csp":
			fmt.Fprintf(w, `<Auth><ErrorCode>1</ErrorCode><TwfID>s1</TwfID><RSA_ENCRYPT_KEY>%s</RSA_ENCRYPT_KEY><RSA_ENCRYPT_EXP>%d</RSA_ENCRYPT_EXP></Auth>`, key.N.Text(16), key.E)
		case "/por/login_psw.csp":
			fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>2</Result><NextService>auth/hid</NextService><TwfID>s2</TwfID></Auth>`)
		case "/por/hardid.csp":
			fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>2</Result></Auth>`)
		case "/por/login_hid.csp":
			loginHIDHits.Add(1)
			_ = r.ParseForm()
			if r.FormValue("hid") != "0123456789ABCDEF0123456789ABCDEF" {
				t.Errorf("hid = %q", r.FormValue("hid"))
			}
			fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>1</Result><TwfID>ok-sid</TwfID></Auth>`)
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	aVerify := &easyConnectAuthenticator{
		server:     verifyHost,
		username:   "alice",
		password:   "secret",
		hid:        easyConnectHIDOptions{HID: "0123456789ABCDEF0123456789ABCDEF", MACAddress: "02:ab:00:00:00:01", Hostname: "TEST-PC"},
		httpClient: srvVerify.Client(),
	}
	if sid, err := aVerify.authenticate(context.Background()); err != nil || sid != "ok-sid" || loginHIDHits.Load() != 1 {
		t.Fatalf("explicit HID on Result=2: sid=%q hits=%d err=%v", sid, loginHIDHits.Load(), err)
	}

	aReg := &easyConnectAuthenticator{
		server:     serverHost,
		username:   "alice",
		password:   "secret",
		hid:        easyConnectHIDOptions{MACAddress: "02:ab:00:00:00:01", Hostname: "PC", Register: true},
		httpClient: srv.Client(),
	}
	if _, err := aReg.authenticate(context.Background()); !errors.Is(err, ErrHIDApprovalPending) {
		t.Fatalf("expected ErrHIDApprovalPending, got %v", err)
	}
	if submitHits.Load() != 1 {
		t.Fatalf("expected 1 submithid hit, got %d", submitHits.Load())
	}
}

func TestEasyConnectSubmitHIDAcceptsSuccessWithoutResultOne(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name         string
		submitReply  string
		postSMSReply string
		wantSMS      bool
	}{
		{
			name:        "next sms with result 0",
			submitReply: `<Auth><ErrorCode>1</ErrorCode><Result>0</Result><NextService>auth/sms</NextService><Message>submit hardid success, next allow login!</Message></Auth>`,
			wantSMS:     true,
		},
		{
			name:         "next sms with plain text post_sms success",
			submitReply:  `<Auth><ErrorCode>1</ErrorCode><Result>0</Result><NextService>auth/sms</NextService><Message>submit hardid success, next allow login!</Message></Auth>`,
			postSMSReply: "验证码已发送到您的手机",
			wantSMS:      true,
		},
		{
			name:        "complete with empty result",
			submitReply: `<Auth><ErrorCode>1</ErrorCode><Message>submit hardid success, next allow login!</Message><TwfID>done-sid</TwfID></Auth>`,
			wantSMS:     false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var smsDone atomic.Bool
			var postSMSHits atomic.Int32
			srv, host := newTestECAuthServer(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/por/login_auth.csp":
					fmt.Fprintf(w, `<Auth><ErrorCode>1</ErrorCode><TwfID>s1</TwfID><RSA_ENCRYPT_KEY>%s</RSA_ENCRYPT_KEY><RSA_ENCRYPT_EXP>%d</RSA_ENCRYPT_EXP></Auth>`, key.N.Text(16), key.E)
				case "/por/login_psw.csp":
					fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>2</Result><NextService>auth/hid</NextService><TwfID>s2</TwfID></Auth>`)
				case "/por/hardid.csp":
					fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>1</Result></Auth>`)
				case "/por/submithid.csp":
					fmt.Fprint(w, tc.submitReply)
				case "/por/login_sms.csp":
					fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><USER_PHONE>138****0000</USER_PHONE><IS_IN_PERIOD>0</IS_IN_PERIOD></Auth>`)
				case "/por/post_sms.csp":
					postSMSHits.Add(1)
					if err := r.ParseForm(); err != nil {
						t.Errorf("parse post_sms form: %v", err)
					}
					if r.FormValue("phone_index") != "0" {
						t.Errorf("post_sms phone_index = %q, want 0", r.FormValue("phone_index"))
					}
					if tc.postSMSReply != "" {
						fmt.Fprint(w, tc.postSMSReply)
					} else {
						fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode></Auth>`)
					}
				case "/por/login_sms1.csp":
					smsDone.Store(true)
					fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>1</Result><TwfID>sms-sid</TwfID></Auth>`)
				default:
					t.Errorf("unexpected path: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			})
			a := &easyConnectAuthenticator{
				server:     host,
				username:   "alice",
				password:   "secret",
				hid:        easyConnectHIDOptions{HID: "0123456789ABCDEF0123456789ABCDEF", MACAddress: "02:ab:00:00:00:01", Hostname: "TEST-PC", Register: true},
				httpClient: srv.Client(),
				ask: func(context.Context, Challenge) (Answer, error) {
					return Answer{Text: "123456"}, nil
				},
			}
			sid, err := a.authenticate(context.Background())
			if err != nil {
				t.Fatalf("authenticate failed: %v", err)
			}
			wantSID := "done-sid"
			wantPostSMS := int32(0)
			if tc.wantSMS {
				wantSID = "sms-sid"
				wantPostSMS = 1
			}
			if sid != wantSID || smsDone.Load() != tc.wantSMS || postSMSHits.Load() != wantPostSMS {
				t.Fatalf("sid=%q smsDone=%t postSMS=%d, want sid=%q smsDone=%t postSMS=%d", sid, smsDone.Load(), postSMSHits.Load(), wantSID, tc.wantSMS, wantPostSMS)
			}
		})
	}
}

func TestEasyConnectAuthDisabledAndTOTPFallback(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	var mode atomic.Value
	mode.Store("disabled")
	srv, serverHost := newTestECAuthServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/por/login_auth.csp":
			fmt.Fprintf(w, `<Auth><ErrorCode>1</ErrorCode><TwfID>secret-twf-1</TwfID><RSA_ENCRYPT_KEY>%s</RSA_ENCRYPT_KEY><RSA_ENCRYPT_EXP>%d</RSA_ENCRYPT_EXP></Auth>`, key.N.Text(16), key.E)
		case "/por/login_psw.csp":
			switch mode.Load().(string) {
			case "disabled":
				fmt.Fprint(w, `<Auth><ErrorCode>20007</ErrorCode><Result>0</Result><Message>User account is disabled!</Message><TwfID>secret-twf-leak</TwfID></Auth>`)
			case "totp":
				fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>2</Result><NextService>auth/token</NextService><TwfID>totp-sid</TwfID></Auth>`)
			case "cert":
				fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>2</Result><NextAuth>0</NextAuth></Auth>`)
			}
		case "/por/login_token.csp":
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse login_token form: %v", err)
			}
			if r.FormValue("svpn_inputtoken") != "112233" {
				t.Errorf("unexpected totp: %q", r.FormValue("svpn_inputtoken"))
			}
			fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>1</Result><NextAuth>-1</NextAuth><TwfID>totp-final</TwfID></Auth>`)
		}
	})

	a := &easyConnectAuthenticator{
		server:     serverHost,
		username:   "alice",
		password:   "secret",
		httpClient: srv.Client(),
		ask: func(_ context.Context, ch Challenge) (Answer, error) {
			if ch.CodeKind != "totp" {
				t.Fatalf("unexpected challenge: %+v", ch)
			}
			return Answer{Text: "112233"}, nil
		},
	}

	if _, err := a.authenticate(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "User account is disabled!") ||
		!strings.Contains(err.Error(), "20007") ||
		strings.Contains(err.Error(), "secret-twf") {
		t.Fatalf("unexpected disabled account error: %v", err)
	}

	mode.Store("totp")
	sid, err := a.authenticate(context.Background())
	if err != nil || sid != "totp-final" {
		t.Fatalf("expected totp-final, got sid=%q err=%v", sid, err)
	}

	mode.Store("cert")
	if _, err := a.authenticate(context.Background()); err == nil || !strings.Contains(err.Error(), "客户端证书") {
		t.Fatalf("expected cert unsupported error, got %v", err)
	}
}

func TestEasyConnectPerinfoPolicyExtraction(t *testing.T) {
	// Exact shape returned by thvpn.nscc-tj.cn: ErrorCode=1 with perinfo.csp?pwp_errorcode=306.
	code, rawURL, required := extractECPerinfoPolicy(ecAuthResponse{
		ErrorCode: "1",
		Result:    "0",
		Message:   "Location=https://thvpn.nscc-tj.cn:443/por/perinfo.csp?pwp_errorcode=306",
	})
	if !required || code != 306 || rawURL != "https://thvpn.nscc-tj.cn:443/por/perinfo.csp?pwp_errorcode=306" {
		t.Fatalf("unexpected extraction: code=%d url=%q required=%v", code, rawURL, required)
	}
	msg := formatEasyConnectPWPMessage(code, "", rawURL)
	if !strings.Contains(msg, "密码已过期") || !strings.Contains(msg, "首次登录需修改初始密码") || !strings.Contains(msg, "pwp_errorcode=306") || strings.Contains(msg, "perinfo.csp") {
		t.Fatalf("unexpected formatted PWP message: %q", msg)
	}

	// Non-blocking warning (4) on successful Result must NOT trigger forced password change.
	if _, _, req := extractECPerinfoPolicy(ecAuthResponse{ErrorCode: "1", Result: "1", PWPErrorCode: "4"}); req {
		t.Fatal("pwpErrorCode=4 alone on Result=1 should not block login")
	}

	// Explicit mandatory bit without URL still triggers password change.
	if code, _, req := extractECPerinfoPolicy(ecAuthResponse{ErrorCode: "1", Result: "1", PWPErrorCode: "16"}); !req || code != 16 {
		t.Fatalf("expected forced change for pwpErrorCode=16, got code=%d req=%v", code, req)
	}
}

func TestEasyConnectForcedPasswordChangeAndRetry(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	var loginCount atomic.Int32
	var changeCount atomic.Int32
	var serverHost string
	var srv *httptest.Server

	srv, serverHost = newTestECAuthServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/por/login_auth.csp":
			fmt.Fprintf(w, `<Auth><ErrorCode>1</ErrorCode><TwfID>init-sid</TwfID><RSA_ENCRYPT_KEY>%s</RSA_ENCRYPT_KEY><RSA_ENCRYPT_EXP>%d</RSA_ENCRYPT_EXP></Auth>`, key.N.Text(16), key.E)
		case "/por/login_psw.csp":
			if loginCount.Add(1) == 1 {
				fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>0</Result><Message>Location=https://`+serverHost+`/por/perinfo.csp?pwp_errorcode=306</Message><TwfID>pwp-sid</TwfID></Auth>`)
				return
			}
			fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>1</Result><NextAuth>-1</NextAuth><TwfID>final-sid</TwfID></Auth>`)
		case "/por/perinfo.csp":
			if r.URL.Query().Get("apitype") != "0" {
				t.Errorf("expected apitype=0 on perinfo.csp, got %q", r.URL.RawQuery)
			}
			fmt.Fprint(w, `<script>var CSRF_RAND_CODE = "csrf-pwp"; var MINLEN = 10;</script>`)
		case "/por/changepwd.csp":
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse changepwd form: %v", err)
			}
			if r.FormValue("svpn_req_randcode") != "csrf-pwp" || r.FormValue("apitype") != "0" {
				t.Errorf("unexpected csrf/apitype: %v", r.Form)
			}
			if r.FormValue("pripsw") != "" {
				t.Errorf("forced change should omit pripsw, got %q", r.FormValue("pripsw"))
			}
			if changeCount.Add(1) == 1 {
				fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>0</Result><PswMask>65</PswMask></Auth>`)
				return
			}
			if r.FormValue("newpsw") != "StrongPass123!" {
				t.Errorf("unexpected newpsw: %q", r.FormValue("newpsw"))
			}
			fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>1</Result></Auth>`)
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})

	var asked int
	var notified string
	a := &easyConnectAuthenticator{
		server:     serverHost,
		username:   "alice",
		password:   "oldpass",
		httpClient: srv.Client(),
		onPasswordChanged: func(next string) {
			notified = next
		},
		ask: func(_ context.Context, ch Challenge) (Answer, error) {
			asked++
			if ch.Kind != "password-change" {
				t.Fatalf("unexpected challenge: %+v", ch)
			}
			if asked == 1 {
				if !strings.Contains(ch.PolicyHint, "10") || !strings.Contains(ch.Message, "密码已过期") {
					t.Errorf("unexpected initial challenge: %+v", ch)
				}
				return Answer{NewPassword: "short"}, nil
			}
			if !strings.Contains(ch.Message, "至少 10 位") || !strings.Contains(ch.Message, "需包含数字") {
				t.Errorf("expected PswMask guidance on retry, got %q", ch.Message)
			}
			return Answer{NewPassword: "StrongPass123!"}, nil
		},
	}

	sid, err := a.authenticate(context.Background())
	if err != nil || sid != "final-sid" {
		t.Fatalf("expected final-sid after password change, got sid=%q err=%v", sid, err)
	}
	if notified != "StrongPass123!" || loginCount.Load() != 2 || changeCount.Load() != 2 {
		t.Fatalf("unexpected state: notified=%q logins=%d changes=%d", notified, loginCount.Load(), changeCount.Load())
	}
}

func TestEasyConnectManualPasswordChange(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	var loggedOut atomic.Bool
	var serverHost string
	var srv *httptest.Server
	srv, serverHost = newTestECAuthServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/por/login_auth.csp":
			fmt.Fprintf(w, `<Auth><ErrorCode>1</ErrorCode><TwfID>init-sid</TwfID><RSA_ENCRYPT_KEY>%s</RSA_ENCRYPT_KEY><RSA_ENCRYPT_EXP>%d</RSA_ENCRYPT_EXP></Auth>`, key.N.Text(16), key.E)
		case "/por/login_psw.csp":
			fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>0</Result><Message>Location=https://`+serverHost+`/por/perinfo.csp?pwp_errorcode=306</Message><TwfID>pwp-sid</TwfID></Auth>`)
		case "/por/perinfo.csp":
			fmt.Fprint(w, `<Auth><CSRF_RAND_CODE>csrf-manual</CSRF_RAND_CODE><MINLEN>8</MINLEN></Auth>`)
		case "/por/changepwd.csp":
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse changepwd: %v", err)
			}
			if r.FormValue("pripsw") != "oldpass" || r.FormValue("newpsw") != "NewPass!23" || r.FormValue("svpn_req_randcode") != "csrf-manual" {
				t.Errorf("unexpected manual changepwd form: %v", r.Form)
			}
			fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>1</Result></Auth>`)
		case "/por/logout.csp":
			loggedOut.Store(true)
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	})

	var notified string
	err = changePasswordEasyConnect(context.Background(), Settings{
		Gateway:  srv.URL,
		Username: "alice",
		OnPasswordChanged: func(next string) {
			notified = next
		},
	}, PasswordChangeRequest{OldPassword: "oldpass", NewPassword: "NewPass!23"}, nil)
	if err != nil {
		t.Fatalf("changePasswordEasyConnect failed: %v", err)
	}
	if notified != "NewPass!23" || !loggedOut.Load() {
		t.Fatalf("expected notified=NewPass!23 and logout, got notified=%q loggedOut=%v", notified, loggedOut.Load())
	}
}

func TestEasyConnectChangePasswordNonStandardResponses(t *testing.T) {
	var body atomic.Value
	var contentType atomic.Value
	var gotTypeParam atomic.Value
	var gotReferer atomic.Value
	body.Store(`<ChangePwd><ErrorCode>1</ErrorCode><Result>1</Result></ChangePwd>`)
	contentType.Store("text/xml; charset=utf-8")

	srv, serverHost := newTestECAuthServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotTypeParam.Store(r.URL.Query().Get("type"))
		gotReferer.Store(r.Header.Get("Referer"))
		w.Header().Set("Content-Type", contentType.Load().(string))
		fmt.Fprint(w, body.Load().(string))
	})
	a := &easyConnectAuthenticator{server: serverHost, httpClient: srv.Client()}
	policy := ecPerinfoPolicy{ErrorCode: "1", CSRFRandCode: "csrf", MinLen: 8}

	// Non-<Auth> root element XML succeeds and sends Referer without type=cs.
	if err := a.submitPasswordChange(context.Background(), "old", "new", policy); err != nil {
		t.Fatalf("expected non-<Auth> XML success, got %v", err)
	}
	if gotTypeParam.Load().(string) != "" {
		t.Fatalf("expected empty type query param, got %q", gotTypeParam.Load().(string))
	}
	if !strings.HasSuffix(gotReferer.Load().(string), "/por/perinfo.csp") {
		t.Fatalf("expected perinfo Referer, got %q", gotReferer.Load().(string))
	}

	// Non-UTF-8 XML declaration with PswMask still extracts policy message.
	body.Store(`<?xml version="1.0" encoding="gb2312"?><Response><ErrorCode>1</ErrorCode><Result>0</Result><PswMask>512</PswMask></Response>`)
	if err := a.submitPasswordChange(context.Background(), "old", "old", policy); err == nil || !strings.Contains(err.Error(), "不能与旧密码相同") {
		t.Fatalf("expected PswMask 512 error, got %v", err)
	}

	// Official changepwd.csp error codes translate to Chinese.
	body.Store(`<Auth><ErrorCode>20239</ErrorCode></Auth>`)
	if err := a.submitPasswordChange(context.Background(), "bad", "new", policy); err == nil || !strings.Contains(err.Error(), "当前密码不正确") {
		t.Fatalf("expected 20239 translation, got %v", err)
	}

	// HTML JS alert failure surfaces sanitized alert text.
	contentType.Store("text/html; charset=utf-8")
	body.Store(`<html><script>alert("原密码错误");</script></html>`)
	if err := a.submitPasswordChange(context.Background(), "bad", "new", policy); err == nil || !strings.Contains(err.Error(), "原密码错误") {
		t.Fatalf("expected alert failure message, got %v", err)
	}

	// HTML page with title surfaces diagnostic path/content-type/title without raw tags.
	body.Store(`<html><head><title>Portal Error</title></head><body>TWFID=secret123</body></html>`)
	if err := a.submitPasswordChange(context.Background(), "old", "new", policy); err == nil ||
		!strings.Contains(err.Error(), "/por/changepwd.csp") ||
		!strings.Contains(err.Error(), "title=Portal Error") ||
		strings.Contains(err.Error(), "secret123") {
		t.Fatalf("unexpected diagnostic error: %v", err)
	}

	// XML attributes on arbitrary root tag succeed.
	contentType.Store("text/plain")
	body.Store(`<ChangePwd ErrorCode="1" Result="1"/>`)
	if err := a.submitPasswordChange(context.Background(), "old", "new", policy); err != nil {
		t.Fatalf("expected attribute-based XML success, got %v", err)
	}

	// JSON response succeeds and surfaces PswMask.
	body.Store(`{"ErrorCode":1,"Result":0,"PswMask":64}`)
	if err := a.submitPasswordChange(context.Background(), "old", "weak", policy); err == nil || !strings.Contains(err.Error(), "需包含数字") {
		t.Fatalf("expected JSON PswMask error, got %v", err)
	}

	// Empty text/plain response includes len=0 and perinfo/csrf state without English prefix.
	body.Store(``)
	if err := a.submitPasswordChange(context.Background(), "old", "new", policy); err == nil ||
		!errors.Is(err, errECUnparsedResponse) ||
		!strings.Contains(err.Error(), "len=0") ||
		!strings.Contains(err.Error(), "perinfo_code=1") ||
		!strings.Contains(err.Error(), "csrf=present") ||
		strings.Contains(err.Error(), "unparsed gateway response") {
		t.Fatalf("unexpected empty response error: %v", err)
	}

	// Unknown XML tags surface safe tag names and redacted text without leaking secrets.
	body.Store(`<Custom><TwfID>secret-twf</TwfID><Info>denied</Info></Custom>`)
	if err := a.submitPasswordChange(context.Background(), "old", "new", policy); err == nil ||
		!strings.Contains(err.Error(), "tags=custom,twfid,info") ||
		!strings.Contains(err.Error(), "text=denied") ||
		strings.Contains(err.Error(), "secret-twf") {
		t.Fatalf("unexpected unknown XML error: %v", err)
	}

	// Plain-text "0\n\n" with apitype=0 (verified against real EasyConnect gateway) means success.
	contentType.Store("text/plain; charset=utf-8")
	body.Store("0\n\n")
	if err := a.submitPasswordChange(context.Background(), "old", "new", policy); err != nil {
		t.Fatalf("expected plain-text 0 success, got %v", err)
	}

	// Non-zero plain text must NOT be treated as success.
	body.Store("20239\n")
	if err := a.submitPasswordChange(context.Background(), "old", "new", policy); err == nil ||
		!errors.Is(err, errECUnparsedResponse) {
		t.Fatalf("expected non-zero plain text to fail, got %v", err)
	}
}

func TestEasyConnectPerinfoErrorAndPolicyHint(t *testing.T) {
	srv, serverHost := newTestECAuthServer(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<Auth><Message><![CDATA[unexpected user service]]></Message><ErrorCode>20026</ErrorCode></Auth>`)
	})
	a := &easyConnectAuthenticator{server: serverHost, httpClient: srv.Client()}
	if _, err := a.fetchPerinfoPolicy(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "unexpected user service") ||
		!strings.Contains(err.Error(), "20026") {
		t.Fatalf("expected perinfo 20026 error, got %v", err)
	}

	policy := parseECPerinfo([]byte(`<Auth><ErrorCode>1</ErrorCode><ALL_ENABLE_PWP>737</ALL_ENABLE_PWP><MINLEN>8</MINLEN><CSRF_RAND_CODE>tok</CSRF_RAND_CODE></Auth>`))
	hint := policy.hint()
	if !strings.Contains(hint, "至少 8 位") || !strings.Contains(hint, "需包含数字") || !strings.Contains(hint, "需包含字母") || !strings.Contains(hint, "不能与旧密码相同") {
		t.Fatalf("unexpected policy hint: %q", hint)
	}
}
