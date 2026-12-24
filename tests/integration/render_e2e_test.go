//go:build e2e

package integration_test

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"nelan/internal/app"
	"nelan/internal/network"
	"nelan/internal/network/routing"
	"nelan/internal/network/tun"
	"nelan/internal/store"
	workspace "nelan/internal/ui"
	"nelan/internal/vpn"
	"nelan/tests/testutil"
)

func saveImageIfConfigured(t *testing.T, name string, img image.Image) {
	t.Helper()
	if img == nil || img.Bounds().Dx() <= 0 || img.Bounds().Dy() <= 0 {
		t.Fatalf("截图 %s 图像为空", name)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("编码截图 %s 失败：%v", name, err)
	}
	testutil.SavePNGIfConfigured(t, name, buf.Bytes())
}

func makeRichCaptchaPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			r := uint8(226 + (x*18)/w)
			g := uint8(233 + (y*14)/h)
			b := uint8(245)
			if x%32 == 0 || y%32 == 0 {
				r -= 14
				g -= 14
				b -= 10
			}
			img.Set(x, y, color.RGBA{R: r, G: g, B: b, A: 255})
		}
	}
	// Draw subtle target blocks where markers will be placed.
	targets := []image.Rectangle{
		image.Rect(46, 44, 78, 76),
		image.Rect(142, 74, 174, 106),
		image.Rect(236, 38, 268, 70),
	}
	palette := []color.RGBA{
		{R: 79, G: 70, B: 229, A: 255},
		{R: 16, G: 140, B: 96, A: 255},
		{R: 217, G: 119, B: 6, A: 255},
	}
	for i, rect := range targets {
		c := palette[i%len(palette)]
		for y := rect.Min.Y; y < rect.Max.Y; y++ {
			for x := rect.Min.X; x < rect.Max.X; x++ {
				if x == rect.Min.X || x == rect.Max.X-1 || y == rect.Min.Y || y == rect.Max.Y-1 {
					img.Set(x, y, c)
				} else {
					img.Set(x, y, color.RGBA{R: 255, G: 255, B: 255, A: 255})
				}
			}
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestRenderAllScreensAndStates(t *testing.T) {
	secrets := newMemSecrets()
	captchaPNG := makeRichCaptchaPNG(t, 320, 160)

	var gotPoints [][2]int
	var gotCode string

	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), secrets, func(ctx context.Context, settings vpn.Settings, ask func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		if strings.Contains(settings.Gateway, "vpn.hq.example.com") {
			return &fakeSession{
				resources: []routing.Resource{
					{
						AppID:     "app-gitlab",
						AppName:   "内部 GitLab",
						Domain:    "gitlab.corp.example.com",
						FirstPort: 443,
						LastPort:  443,
						Protocol:  "tcp",
					},
					{
						AppID:     "app-wiki",
						AppName:   "研发文档 Wiki",
						Domain:    "wiki.corp.example.com",
						FirstPort: 443,
						LastPort:  443,
						Protocol:  "tcp",
					},
					{
						AppID:     "app-grafana",
						AppName:   "运维监控 Grafana",
						Domain:    "grafana.ops.example.com",
						FirstPort: 3000,
						LastPort:  3000,
						Protocol:  "tcp",
					},
					{
						AppID:     "app-ssh",
						AppName:   "跳板机 SSH",
						First:     netip.MustParseAddr("10.20.0.10"),
						Last:      netip.MustParseAddr("10.20.0.10"),
						FirstPort: 22,
						LastPort:  22,
						Protocol:  "tcp",
					},
				},
			}, nil
		}

		a1, err := ask(ctx, vpn.Challenge{
			Kind:    "click-captcha",
			Message: "请依次点击图中目标位置完成图形验证",
			Image:   captchaPNG,
		})
		if err != nil {
			return nil, err
		}
		gotPoints = a1.Points

		a2, err := ask(ctx, vpn.Challenge{
			Kind:     "code",
			CodeKind: "sms",
			Message:  "已向尾号 8000 发送短信验证码，请输入 6 位数字",
		})
		if err != nil {
			return nil, err
		}
		gotCode = a2.Text
		return &fakeSession{
			resources: []routing.Resource{
				{
					AppID:     "app-jenkins",
					AppName:   "CI 构建平台 Jenkins",
					Domain:    "ci.dev.example.com",
					FirstPort: 8080,
					LastPort:  8080,
					Protocol:  "tcp",
				},
			},
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	service.SetDetector(func(_ context.Context, _ string) (vpn.GatewayAuth, error) {
		return vpn.GatewayAuth{DefaultDomain: "corp.example.com", Options: []vpn.AuthOption{
			{AuthType: "auth/psw", AuthName: "本地密码认证", LoginDomain: "local", Supported: true},
			{AuthType: "auth/psw", AuthName: "企业统一身份认证", LoginDomain: "corp.example.com", Supported: true},
			{AuthType: "auth/smsCheckCode", AuthName: "手机短信登录", LoginDomain: "sms", Supported: true},
			{AuthType: "auth/wxwork", AuthName: "企业微信", Supported: false},
		}}, nil
	})

	if err := service.SaveProfileWithPassword(store.Profile{
		ID:        "hq",
		Name:      "总部办公网",
		Gateway:   "vpn.hq.example.com",
		Method:    "auth/psw",
		Username:  "alice",
		Domain:    "corp.example.com",
		Remember:  true,
		AutoLogin: true,
	}, "hq-pass"); err != nil {
		t.Fatal(err)
	}
	if err := service.SaveProfileWithPassword(store.Profile{
		ID:        "dev",
		Name:      "研发内网",
		Gateway:   "vpn.dev.example.com",
		Method:    "auth/psw",
		Username:  "bob",
		Domain:    "dev.example.com",
		Remember:  true,
		AutoLogin: true,
	}, "dev-pass"); err != nil {
		t.Fatal(err)
	}

	if err := service.Connect("hq", ""); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st := service.State(); len(st.Profiles) > 0 && st.Profiles[0].Status == app.Online {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := service.SetEnabled("hq", "app-ssh", false); err != nil {
		t.Fatal(err)
	}

	// Populate rich INFO / WARN / ERROR logs.
	service.Log(app.LogInfo, "统一入口 SOCKS5 已监听在 127.0.0.1:1080")
	service.Log(app.LogInfo, "已开启系统代理模式，正在按应用分流内网流量")
	service.Log(app.LogInfo, "接入点「总部办公网」会话保活检查通过（耗时 38ms）")
	service.Log(app.LogWarn, "网关「研发内网」尚未建立连接，匹配目标 ci.dev.example.com 将直连或等待登录")
	service.Log(app.LogWarn, "应用「跳板机 SSH」已被用户禁用，跳过代理转发")
	service.Log(app.LogError, "TUN 驱动探测失败：当前测试环境未授予管理员权限（已回退为系统代理）")

	proxyMode := app.NewProxyMode(&fakeProxySys{}, service.DialHTTPContext)
	tunMode := app.NewTunMode(func() []netip.Prefix {
		return []netip.Prefix{netip.MustParsePrefix("10.10.0.0/16")}
	}, service.DialContext, func(context.Context, []netip.Prefix, tun.Dial) (app.TunDevice, error) {
		return &fakeTunDev{name: "NelanTest"}, nil
	})
	app.LinkModes(proxyMode, tunMode)
	defer proxyMode.Close(context.Background())
	defer tunMode.Close(context.Background())

	if err := proxyMode.Set(context.Background(), true); err != nil {
		t.Fatal(err)
	}

	ctrl := &workspace.Controller{}
	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{
		Proxy:      proxyMode,
		TUN:        tunMode,
		Controller: ctrl,
	}), 1080, 700)
	defer tt.Close()
	tt.Advance(300 * time.Millisecond)

	// 1. Populated Home (Light)
	saveImageIfConfigured(t, "state_01_home_light.png", tt.Image())

	// 2. Populated Home (Dark)
	tt.SetDark(true)
	tt.Advance(300 * time.Millisecond)
	saveImageIfConfigured(t, "state_02_home_dark.png", tt.Image())

	// 3. Collapsed Sidebar (Light)
	tt.SetDark(false)
	tt.Advance(300 * time.Millisecond)
	if err := tt.Click("收起侧边栏"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(300 * time.Millisecond)
	saveImageIfConfigured(t, "state_03_sidebar_collapsed.png", tt.Image())

	// Expand sidebar back
	if err := tt.Click("展开侧边栏"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(300 * time.Millisecond)

	// 4. Add/Edit Profile Modal with detected options & password field
	if err := tt.Click("添加接入点"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(300 * time.Millisecond)
	if err := tt.Click("名称"); err != nil {
		t.Fatal(err)
	}
	tt.Type("测试环境")
	if err := tt.Click("网关地址"); err != nil {
		t.Fatal(err)
	}
	tt.Type("vpn.test.example.com")
	if err := tt.Click("检测"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "detected options shown", func() bool {
		return tt.HasText("企业统一身份认证") && tt.HasText("corp.example.com")
	})
	if err := tt.Click("账号"); err != nil {
		t.Fatal(err)
	}
	tt.Type("chenwei")
	if err := tt.Click("密码"); err != nil {
		t.Fatal(err)
	}
	tt.Type("s3cr3t-pw")
	tt.Advance(4200 * time.Millisecond) // Let toast auto-dismiss so modal is clean
	saveImageIfConfigured(t, "state_04_profile_modal_detected.png", tt.Image())

	// Verify clicking "取消" in the detected Add Profile modal succeeds (never off-screen).
	if err := tt.Click("取消"); err != nil {
		t.Fatalf("点击检测展开后的添加接入点弹窗「取消」按钮失败：%v", err)
	}
	tt.Advance(300 * time.Millisecond)
	if tt.HasText("保存接入点") {
		t.Fatalf("点击「取消」后添加接入点弹窗未关闭")
	}

	// 5. Apps Page (Light)
	if err := tt.Click("应用"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(300 * time.Millisecond)
	for _, want := range []string{"内部 GitLab", "研发文档 Wiki", "运维监控 Grafana", "跳板机 SSH"} {
		if !tt.HasText(want) {
			t.Fatalf("应用页面缺少 %q", want)
		}
	}
	saveImageIfConfigured(t, "state_05_apps_light.png", tt.Image())

	// 6. Apps Page (Dark)
	tt.SetDark(true)
	tt.Advance(300 * time.Millisecond)
	saveImageIfConfigured(t, "state_06_apps_dark.png", tt.Image())

	// 7. Logs Page (Light)
	tt.SetDark(false)
	if err := tt.Click("日志"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(300 * time.Millisecond)
	saveImageIfConfigured(t, "state_07_logs_light.png", tt.Image())

	// 7b. Logs Page Filtered (Dark)
	tt.SetDark(true)
	if err := tt.Click("WARN"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(300 * time.Millisecond)
	saveImageIfConfigured(t, "state_07b_logs_filtered_dark.png", tt.Image())
	if err := tt.Click("全部"); err != nil {
		t.Fatal(err)
	}
	tt.SetDark(false)
	tt.Advance(200 * time.Millisecond)

	// 8. Settings Page (Light)
	if err := tt.Click("设置"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(300 * time.Millisecond)
	saveImageIfConfigured(t, "state_08_settings_light.png", tt.Image())

	// 8b. Settings Page scrolled down to show About nelan card
	tt.Scroll(ui.Point{X: 600, Y: 400}, 0, 500)
	tt.Advance(300 * time.Millisecond)
	saveImageIfConfigured(t, "state_08b_settings_about.png", tt.Image())

	// Scroll back up before Dark capture
	tt.Scroll(ui.Point{X: 600, Y: 400}, 0, -500)
	tt.Advance(300 * time.Millisecond)

	// 9. Settings Page (Dark)
	tt.SetDark(true)
	tt.Advance(300 * time.Millisecond)
	saveImageIfConfigured(t, "state_09_settings_dark.png", tt.Image())

	// Return to Home in Light mode for challenge & quit modals
	tt.SetDark(false)
	if err := tt.Click("首页"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(300 * time.Millisecond)

	// 10. Unified Challenge Modal: Click-Captcha with 3 numbered markers
	if err := tt.Click("登录 研发内网"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "click-captcha modal shown", func() bool {
		return tt.HasText("图形点选验证") && tt.HasText("已选 0 处")
	})
	imgRect, ok := tt.Find("点选验证码图片")
	if !ok {
		t.Fatal("未找到点选验证码图片")
	}
	tt.ClickAt(ui.Point{X: imgRect.X + 62, Y: imgRect.Y + 60})
	tt.ClickAt(ui.Point{X: imgRect.X + 158, Y: imgRect.Y + 90})
	tt.ClickAt(ui.Point{X: imgRect.X + 252, Y: imgRect.Y + 54})
	tt.Advance(300 * time.Millisecond)
	if !tt.HasText("已选 3 处") {
		t.Fatalf("点击 3 次后应显示已选 3 处：%v", tt.Texts())
	}
	saveImageIfConfigured(t, "state_10_challenge_click_markers.png", tt.Image())

	// 11. Same Challenge Modal transitioned to SMS code step
	if err := tt.Click("提交验证"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "challenge transitioned to SMS code", func() bool {
		return tt.HasText("短信验证码") && tt.HasText("已向尾号 8000 发送短信验证码，请输入 6 位数字")
	})
	if err := tt.Click("短信验证码"); err != nil {
		t.Fatal(err)
	}
	tt.Type("839201")
	tt.Advance(300 * time.Millisecond)
	saveImageIfConfigured(t, "state_11_challenge_code_step.png", tt.Image())

	if err := tt.Click("提交验证"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "dev profile online and challenge closed", func() bool {
		st := service.State()
		return len(st.Profiles) > 1 && st.Profiles[1].Status == app.Online && !tt.HasText("短信验证码")
	})
	if len(gotPoints) != 3 || gotCode != "839201" {
		t.Fatalf("挑战验证回传不匹配：points=%v, code=%q", gotPoints, gotCode)
	}
	tt.Advance(4200 * time.Millisecond) // Dismiss connection success toast

	// 12. Quit Confirmation Modal warning about active connections
	ctrl.RequestQuit()
	waitUntil(t, tt, "quit confirm modal shown", func() bool {
		return tt.HasText("确认退出 nelan？") && tt.HasText("当前有 2 个接入点在线")
	})
	tt.Advance(300 * time.Millisecond)
	saveImageIfConfigured(t, "state_12_quit_confirm.png", tt.Image())

	if err := tt.Click("取消"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(300 * time.Millisecond)

	// 14. Override Page (YAML + Route Tester matched in Light mode)
	if err := tt.Click("覆写"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(300 * time.Millisecond)
	if err := tt.Click("YAML 覆写"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(300 * time.Millisecond)
	if err := tt.Click("路由测试目标"); err != nil {
		t.Fatal(err)
	}
	tt.Type("gitlab.corp.example.com")
	if err := tt.Click("测试路由"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(300 * time.Millisecond)
	if !tt.HasText("已命中") || !tt.HasText("proxies:") || !tt.HasText("rules:") {
		t.Fatalf("YAML 覆写预览或路由测试结果不正确：%v", tt.Texts())
	}
	saveImageIfConfigured(t, "state_14_override_yaml_light.png", tt.Image())

	// 15. Override Page (JS script + saved conflict choice in Dark mode)
	tt.SetDark(true)
	if err := tt.Click("JS 脚本"); err != nil {
		t.Fatal(err)
	}
	if err := service.SetChoice(routing.Target{Network: "tcp", Host: "gitlab.corp.example.com", Port: 443}, "hq"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "saved choice pill shown on override page", func() bool {
		return tt.HasText("function main(config) {") && tt.HasText("已固定归属：") && tt.HasText("gitlab.corp.example.com:443 → 总部办公网 ×")
	})
	tt.Advance(300 * time.Millisecond)
	saveImageIfConfigured(t, "state_15_override_js_dark.png", tt.Image())

	assertCleanUI(t, tt)

	// 13. Worst-case break-ui stress render at minimum 840x560 window size.
	stressRes := make([]routing.Resource, 0, 120)
	for i := 1; i <= 120; i++ {
		stressRes = append(stressRes, routing.Resource{
			AppID:     fmt.Sprintf("app-%03d", i),
			AppName:   fmt.Sprintf("企业核心业务应用服务平台-%03d", i),
			Domain:    fmt.Sprintf("svc-%03d.internal.corp.example.com", i),
			FirstPort: 443,
			LastPort:  443,
			Protocol:  "tcp",
		})
	}
	stressSvc, err := app.Open(filepath.Join(t.TempDir(), "stress.json"), newMemSecrets(), func(_ context.Context, _ vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return &fakeSession{resources: stressRes}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stressSvc.Close()

	_ = stressSvc.SaveProfileWithPassword(store.Profile{
		ID:        "stress-1",
		Name:      "超长接入点名称测试-华东零信任核心办公接入网关节点-生产环境集群-01",
		Gateway:   "enterprise-zero-trust-gateway-east-01.corp.example.com:8443",
		Method:    "auth/psw",
		Username:  "zhang.san.long.account@corp.example.com",
		Remember:  true,
		AutoLogin: true,
	}, "pw")
	_ = stressSvc.SaveProfileWithPassword(store.Profile{
		ID:       "stress-2",
		Name:     "容灾备用网关接入点-02",
		Gateway:  "dr-gateway-west.corp.example.com:8443",
		Method:   "auth/psw",
		Username: "alice",
		Remember: true,
	}, "pw")
	_ = stressSvc.Connect("stress-1", "")
	waitDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDeadline) {
		if st := stressSvc.State(); len(st.Profiles) > 0 && st.Profiles[0].Status == app.Online {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	stressTT := ui.NewTester(workspace.View(stressSvc, network.DefaultSOCKSAddress, workspace.NetworkOptions{
		Proxy: proxyMode,
		TUN:   tunMode,
	}), 840, 560)
	defer stressTT.Close()
	stressTT.Advance(4300 * time.Millisecond)
	saveImageIfConfigured(t, "state_13_worst_case_840x560.png", stressTT.Image())
	assertCleanUI(t, stressTT)
}
