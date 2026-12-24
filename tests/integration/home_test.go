package integration_test

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"io"
	"math"
	"net"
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
	"nelan/internal/ui"
	"nelan/internal/vpn"
)

func TestHomeControlCardsModesAndProfileAddDetect(t *testing.T) {
	secrets := newMemSecrets()
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), secrets, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	service.SetDetector(func(_ context.Context, gw string) (vpn.GatewayAuth, error) {
		return vpn.GatewayAuth{DefaultDomain: "corp.example.com", Options: []vpn.AuthOption{
			{AuthType: "auth/psw", AuthName: "其他认证源", LoginDomain: "other", Supported: true},
			{AuthType: "auth/psw", AuthName: "密码登录", LoginDomain: "corp.example.com", Supported: true},
			{AuthType: "auth/wxwork", AuthName: "企业微信", LoginDomain: "", Supported: false},
		}}, nil
	})

	proxyMode := app.NewProxyMode(&fakeProxySys{}, service.DialHTTPContext)
	tunMode := app.NewTunMode(func() []netip.Prefix {
		return []netip.Prefix{netip.MustParsePrefix("10.10.0.0/16")}
	}, service.DialContext, func(context.Context, []netip.Prefix, tun.Dial) (app.TunDevice, error) {
		return &fakeTunDev{name: "NelanTest"}, nil
	})
	app.LinkModes(proxyMode, tunMode)
	defer proxyMode.Close(context.Background())
	defer tunMode.Close(context.Background())

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{
		Proxy: proxyMode,
		TUN:   tunMode,
	}), 1080, 700)
	defer tt.Close()

	// Fixed top Bento Hero Deck (no "全部连接" button in header)
	if tt.HasText("全部连接") {
		t.Fatalf("首页不应再展示「全部连接」按钮：%v", tt.Texts())
	}
	for _, want := range []string{"首页", "0 / 0 在线", "暂无接入点", "系统代理", "TUN 模式", "统一入口 (SOCKS5)", "socks5://127.0.0.1:1080"} {
		if !tt.HasText(want) {
			t.Fatalf("首页缺少文本 %q，当前文本：%v", want, tt.Texts())
		}
	}
	for _, forbidden := range []string{"运行状态", "待机", "在线运行", "正在连接", "0 活跃连接", "↑ 0 B", "↓ 0 B"} {
		if tt.HasText(forbidden) {
			t.Fatalf("Hero 卡片不应再渲染 %q，当前文本：%v", forbidden, tt.Texts())
		}
	}

	// Copy SOCKS5 address + toast + 1.5s morph to 已复制 and back
	if err := tt.Click("复制"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(50 * time.Millisecond)
	if got := tt.Clipboard(); got != "socks5://127.0.0.1:1080" {
		t.Fatalf("复制的 SOCKS5 地址 = %q, want socks5://127.0.0.1:1080", got)
	}
	if !tt.HasText("已复制") || !tt.HasText("已复制统一入口地址") {
		t.Fatalf("未显示复制 morph 或成功 toast，当前文本：%v", tt.Texts())
	}
	tt.Advance(1600 * time.Millisecond)
	if !tt.HasText("复制") {
		t.Fatalf("1.5s 后复制按钮未恢复为「复制」，当前文本：%v", tt.Texts())
	}

	// Toggle System Proxy switch ON
	if err := tt.Click("系统代理"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "system proxy enabled", func() bool {
		return proxyMode.Active() && switchChecked(tt, "系统代理")
	})

	// Toggle TUN switch ON -> should automatically turn System Proxy OFF
	if err := tt.Click("TUN 模式"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "tun enabled and proxy disabled", func() bool {
		return tunMode.Active() && !proxyMode.Active() && switchChecked(tt, "TUN 模式") && !switchChecked(tt, "系统代理")
	})
	if !tt.HasText("TUN 正在转发 IPv4 TCP 流量，变更应用后请重开 TUN 更新路由。") {
		t.Fatalf("TUN 开启提示未显示：%v", tt.Texts())
	}

	// Add profile modal + gateway detection + auto-save password + AutoLogin
	if err := tt.Click("添加接入点"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)
	if !tt.HasText("保存接入点") {
		t.Fatalf("添加接入点弹窗未打开：%v", tt.Texts())
	}
	if tt.HasText("删除接入点") {
		t.Fatalf("新建接入点弹窗不应显示「删除接入点」按钮：%v", tt.Texts())
	}

	if err := tt.Click("名称"); err != nil {
		t.Fatal(err)
	}
	tt.Type("总部内网")
	if err := tt.Click("网关地址"); err != nil {
		t.Fatal(err)
	}
	tt.Type("vpn.corp.example.com")

	if err := tt.Click("检测"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "gateway detection finished", func() bool {
		return tt.HasText("密码登录") && tt.HasText("corp.example.com")
	})
	if tt.HasText("企业微信") || tt.HasText("其他认证源") {
		t.Fatalf("未按默认域选择认证源：%v", tt.Texts())
	}

	if err := tt.Click("账号"); err != nil {
		t.Fatal(err)
	}
	tt.Type("alice")
	if err := tt.Click("密码"); err != nil {
		t.Fatal(err)
	}
	tt.Type("s3cr3t")
	if err := tt.Click("应用启动时自动登录"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("保存接入点"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "profile saved", func() bool {
		return tt.HasText("总部内网") && !tt.HasText("保存接入点")
	})

	profiles := service.State().Profiles
	if len(profiles) != 1 {
		t.Fatalf("接入点数量 = %d, want 1", len(profiles))
	}
	p := profiles[0]
	if !p.AutoLogin || p.Domain != "corp.example.com" || p.Username != "alice" {
		t.Fatalf("保存的接入点字段不符：%+v", p.Profile)
	}
	if !service.HasSavedPassword(p.ID) {
		t.Fatal("保存接入点后 HasSavedPassword 应为 true")
	}
	if !tt.HasText("启动自启") {
		t.Fatalf("首页卡片未展示启动自启徽章：%v", tt.Texts())
	}

	// Verify no card-level delete icon exists on Home
	if _, found := tt.Find("删除接入点 总部内网"); found {
		t.Fatal("首页接入点卡片不应再展示卡片级删除按钮")
	}

	// Delete profile via Edit -> 删除接入点 -> 确认删除
	if err := tt.Click("编辑 总部内网"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)
	if !tt.HasText("编辑接入点") || !tt.HasText("删除接入点") {
		t.Fatalf("编辑接入点弹窗应展示「编辑接入点」与「删除接入点」：%v", tt.Texts())
	}
	if err := tt.Click("删除接入点"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "delete confirm modal opened", func() bool {
		return tt.HasText("删除接入点？") && tt.HasText("确认删除")
	})
	if err := tt.Click("确认删除"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "profile deleted", func() bool {
		return len(service.State().Profiles) == 0 && tt.HasText("还没有配置接入点")
	})

	assertCleanUI(t, tt)
}

func TestHomeTopRightCardsAligned(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	proxyMode := app.NewProxyMode(&fakeProxySys{}, service.DialHTTPContext)
	tunMode := app.NewTunMode(func() []netip.Prefix {
		return []netip.Prefix{netip.MustParsePrefix("10.10.0.0/16")}
	}, service.DialContext, func(context.Context, []netip.Prefix, tun.Dial) (app.TunDevice, error) {
		return &fakeTunDev{name: "NelanTest"}, nil
	})
	app.LinkModes(proxyMode, tunMode)
	defer proxyMode.Close(context.Background())
	defer tunMode.Close(context.Background())

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{
		Proxy: proxyMode,
		TUN:   tunMode,
	}), 1080, 700)
	defer tt.Close()

	checkAtSize := func(w, h float32) {
		t.Helper()
		socksIcon, ok := tt.Find("home-socks-icon")
		if !ok {
			t.Fatal("未找到 home-socks-icon")
		}
		proxyIcon, ok := tt.Find("home-proxy-icon")
		if !ok {
			t.Fatal("未找到 home-proxy-icon")
		}
		tunIcon, ok := tt.Find("home-tun-icon")
		if !ok {
			t.Fatal("未找到 home-tun-icon")
		}
		if socksIcon.X != proxyIcon.X || socksIcon.W != proxyIcon.W || socksIcon.H != proxyIcon.H {
			t.Fatalf("%.0fx%.0f 下 home-socks-icon (%+v) 与 home-proxy-icon (%+v) X/尺寸未对齐", w, h, socksIcon, proxyIcon)
		}
		if tunIcon.Y != proxyIcon.Y || tunIcon.W != proxyIcon.W || tunIcon.H != proxyIcon.H {
			t.Fatalf("%.0fx%.0f 下 home-tun-icon (%+v) 与 home-proxy-icon (%+v) Y/尺寸未对齐", w, h, tunIcon, proxyIcon)
		}

		// Verify labels and switches do not overlap or get squeezed to 0/truncated.
		proxyLabelInfo, ok := tt.AccessByRole(ui.RoleText, "系统代理")
		if !ok {
			t.Fatal("未找到系统代理标题")
		}
		proxyLabel := proxyLabelInfo.Bounds
		proxySwitch, ok := tt.AccessByRole(ui.RoleSwitch, "系统代理")
		if !ok || math.Abs(float64(proxySwitch.Bounds.W-40)) > 0.5 {
			t.Fatalf("%.0fx%.0f 下系统代理开关异常: ok=%v info=%+v", w, h, ok, proxySwitch)
		}
		if proxyLabel.X < proxyIcon.X+proxyIcon.W || proxyLabel.X+proxyLabel.W > proxySwitch.Bounds.X || proxyLabel.W < 58 {
			t.Fatalf("%.0fx%.0f 下系统代理文本空间不足或越界: label=%+v icon=%+v switch=%+v", w, h, proxyLabel, proxyIcon, proxySwitch.Bounds)
		}

		tunLabelInfo, ok := tt.AccessByRole(ui.RoleText, "TUN 模式")
		if !ok {
			t.Fatal("未找到 TUN 模式标题")
		}
		tunLabel := tunLabelInfo.Bounds
		tunSwitch, ok := tt.AccessByRole(ui.RoleSwitch, "TUN 模式")
		if !ok || math.Abs(float64(tunSwitch.Bounds.W-40)) > 0.5 {
			t.Fatalf("%.0fx%.0f 下 TUN 模式开关异常: ok=%v info=%+v", w, h, ok, tunSwitch)
		}
		if tunLabel.X < tunIcon.X+tunIcon.W || tunLabel.X+tunLabel.W > tunSwitch.Bounds.X || tunLabel.W < 58 {
			t.Fatalf("%.0fx%.0f 下 TUN 模式文本空间不足或越界: label=%+v icon=%+v switch=%+v", w, h, tunLabel, tunIcon, tunSwitch.Bounds)
		}

		t.Logf("%.0fx%.0f icons: socks=%+v proxy=%+v tun=%+v; labels: proxyW=%.1f tunW=%.1f",
			w, h, socksIcon, proxyIcon, tunIcon, proxyLabel.W, tunLabel.W)
	}

	checkAtSize(1080, 700)
	tt.Resize(840, 560)
	checkAtSize(840, 560)

	assertCleanUI(t, tt)
}

func TestHomeEmptyStateWithoutRedundantAddButton(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
	defer tt.Close()

	for _, want := range []string{
		"还没有配置接入点",
		"添加一个 aTrust 或 EasyConnect 网关接入点，即可连接内网应用并使用统一 SOCKS5 / 系统代理 / TUN。",
		"添加接入点",
	} {
		if !tt.HasText(want) {
			t.Fatalf("首页空状态缺少文本 %q，当前文本：%v", want, tt.Texts())
		}
	}
	if tt.HasText("添加第一个接入点") {
		t.Fatalf("首页空状态不应再渲染「添加第一个接入点」按钮：%v", tt.Texts())
	}
	if _, found := tt.AccessByRole(ui.RoleButton, "添加第一个接入点"); found {
		t.Fatal("首页空状态不应再包含「添加第一个接入点」按钮控件")
	}
	if btn, found := tt.AccessByRole(ui.RoleButton, "添加接入点"); !found || btn.Disabled {
		t.Fatalf("首页接入点分组标题栏应保留可用「添加接入点」按钮：found=%v info=%+v", found, btn)
	}

	if err := tt.Click("添加接入点"); err != nil {
		t.Fatalf("点击「添加接入点」失败：%v", err)
	}
	tt.Advance(240 * time.Millisecond)
	if !tt.HasText("保存接入点") {
		t.Fatalf("点击 btn-add-profile 后添加接入点弹窗未打开：%v", tt.Texts())
	}

	assertCleanUI(t, tt)
}

func TestHomeHeroCardOnlinePortalGlow(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(_ context.Context, _ vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return &fakeSession{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	if err := service.SaveProfile(store.Profile{
		ID:       "p-office",
		Name:     "办公网",
		Gateway:  "office.example.com",
		Method:   "auth/psw",
		Username: "alice",
	}); err != nil {
		t.Fatal(err)
	}

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
	defer tt.Close()

	heroRect, ok := tt.Find("home-hero-card")
	if !ok {
		t.Fatal("未找到 home-hero-card")
	}

	const markScale = 1.24
	tx := heroRect.X + heroRect.W - 100*markScale + 14
	ty := heroRect.Y + heroRect.H - 100*markScale + 18
	portalPt := image.Pt(int(tx+50*markScale), int(ty+54*markScale))

	lumaAt := func(img *image.RGBA, pt image.Point) float64 {
		c := img.RGBAAt(pt.X, pt.Y)
		return 0.2126*float64(c.R) + 0.7152*float64(c.G) + 0.0722*float64(c.B)
	}
	waitFrameUntil := func(desc string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			tt.Frame()
			if cond() {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("等待超时（%s），当前文本：%v", desc, tt.Texts())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	for _, forbidden := range []string{"在线运行", "待机", "运行状态", "正在连接"} {
		if tt.HasText(forbidden) {
			t.Fatalf("Hero 卡片不应渲染 %q：%v", forbidden, tt.Texts())
		}
	}

	restImg := tt.Image()
	restRGBA := restImg.RGBAAt(portalPt.X, portalPt.Y)
	restLuma := lumaAt(restImg, portalPt)

	// Standby: hovering over home-hero-card must NOT trigger portal glow or change any pixel.
	if err := tt.Hover("home-hero-card"); err != nil {
		t.Fatalf("悬停 home-hero-card 失败：%v", err)
	}
	tt.Advance(260 * time.Millisecond)
	hoverImg := tt.Image()
	minX := max(0, int(heroRect.X))
	minY := max(0, int(heroRect.Y))
	maxX := min(restImg.Bounds().Max.X, int(heroRect.X+heroRect.W))
	maxY := min(restImg.Bounds().Max.Y, int(heroRect.Y+heroRect.H))
	for y := minY; y < maxY; y++ {
		for x := minX; x < maxX; x++ {
			c1 := restImg.RGBAAt(x, y)
			c2 := hoverImg.RGBAAt(x, y)
			if c1 != c2 {
				t.Fatalf("待机状态下悬停 home-hero-card 不应改变外观：pixel(%d,%d) rest=%+v hover=%+v", x, y, c1, c2)
			}
		}
	}
	tt.MoveTo(ui.Point{X: 4, Y: 4})
	tt.Frame()

	// Connect profile -> portal smoothly brightens across animation frames and settles at full glow.
	if err := service.Connect("p-office", "pw"); err != nil {
		t.Fatal(err)
	}
	waitFrameUntil("p-office online", func() bool {
		return tt.HasText("1 / 1 在线")
	})
	tt.Advance(48 * time.Millisecond)
	midOnlineLuma := lumaAt(tt.Image(), portalPt)
	if midOnlineLuma <= restLuma+5 {
		t.Fatalf("在线状态点亮中段应明显提亮：rest=%.1f mid=%.1f", restLuma, midOnlineLuma)
	}

	tt.Advance(240 * time.Millisecond)
	fullImg := tt.Image()
	fullRGBA := fullImg.RGBAAt(portalPt.X, portalPt.Y)
	fullLuma := lumaAt(fullImg, portalPt)
	if fullLuma <= midOnlineLuma+2 || fullLuma <= restLuma+80 {
		t.Fatalf("在线状态点亮完成时门洞应呈现明亮白蓝辉光：rest=%+v(%.1f) mid=%.1f full=%+v(%.1f)", restRGBA, restLuma, midOnlineLuma, fullRGBA, fullLuma)
	}
	// Advance further and confirm the portal glow has settled cleanly.
	tt.Advance(64 * time.Millisecond)
	if settledLuma := lumaAt(tt.Image(), portalPt); math.Abs(settledLuma-fullLuma) > 0.5 {
		t.Fatalf("在线点亮动画完成后门洞亮度应保持稳定：full=%.2f settled=%.2f", fullLuma, settledLuma)
	}

	// Disconnect profile -> portal smoothly dims back to the calm watermark.
	if err := service.Disconnect("p-office", false); err != nil {
		t.Fatal(err)
	}
	waitFrameUntil("p-office offline", func() bool {
		return tt.HasText("0 / 1 在线")
	})
	tt.Advance(48 * time.Millisecond)
	midOfflineLuma := lumaAt(tt.Image(), portalPt)
	if midOfflineLuma >= fullLuma-5 || midOfflineLuma <= restLuma+5 {
		t.Fatalf("离线回落中段应平滑变暗：rest=%.1f midOffline=%.1f full=%.1f", restLuma, midOfflineLuma, fullLuma)
	}

	tt.Advance(240 * time.Millisecond)
	restoredLuma := lumaAt(tt.Image(), portalPt)
	if math.Abs(restoredLuma-restLuma) > 1.0 {
		t.Fatalf("离线后门洞未恢复静息亮度：rest=%.1f restored=%.1f", restLuma, restoredLuma)
	}
	if tt.FrameRequested() {
		t.Fatal("离线回落动画完成后不应继续请求动画帧")
	}

	// Reduced motion: snaps cleanly without multi-frame tweening.
	tt.SetReduceMotion(true)
	if err := service.Connect("p-office", "pw"); err != nil {
		t.Fatal(err)
	}
	waitFrameUntil("p-office online (reduce motion)", func() bool {
		return tt.HasText("1 / 1 在线")
	})
	reducedOnlineLuma := lumaAt(tt.Image(), portalPt)
	if math.Abs(reducedOnlineLuma-fullLuma) > 2.0 {
		t.Fatalf("ReduceMotion 下在线应立即到达终态亮度：want=%.1f got=%.1f", fullLuma, reducedOnlineLuma)
	}

	if err := service.Disconnect("p-office", false); err != nil {
		t.Fatal(err)
	}
	waitFrameUntil("p-office offline (reduce motion)", func() bool {
		return tt.HasText("0 / 1 在线")
	})
	reducedRestLuma := lumaAt(tt.Image(), portalPt)
	if math.Abs(reducedRestLuma-restLuma) > 2.0 {
		t.Fatalf("ReduceMotion 下离线应立即恢复静息亮度：want=%.1f got=%.1f", restLuma, reducedRestLuma)
	}

	assertCleanUI(t, tt)
}

func TestHomeHeroCardLayoutAvoidsPortalGlow(t *testing.T) {
	for _, size := range []struct {
		name string
		w, h float32
	}{
		{name: "1080x700", w: 1080, h: 700},
		{name: "840x560", w: 840, h: 560},
	} {
		t.Run(size.name, func(t *testing.T) {
			service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(_ context.Context, _ vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
				return &fakeSession{
					resources: []routing.Resource{
						{
							AppID:     "app-oa",
							AppName:   "OA 系统",
							Domain:    "oa.example.com",
							FirstPort: 443,
							LastPort:  443,
							Protocol:  "tcp",
						},
					},
					dial: func(context.Context, string, string) (net.Conn, error) {
						c, peer := net.Pipe()
						go func() {
							defer peer.Close()
							_, _ = io.Copy(peer, peer)
						}()
						return c, nil
					},
				}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer service.Close()

			tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), size.w, size.h)
			defer tt.Close()

			heroRect, ok := tt.Find("home-hero-card")
			if !ok {
				t.Fatalf("[%s] 未找到 home-hero-card", size.name)
			}
			const markScale = 1.24
			portalLeftX := heroRect.X + heroRect.W - 100*markScale + 14 + 32*markScale

			// Idle with no profiles: no zero traffic counters, shows idle summary strictly left of portal glow.
			for _, forbidden := range []string{"在线运行", "待机", "运行状态", "正在连接", "0 活跃连接", "↑ 0 B", "↓ 0 B"} {
				if tt.HasText(forbidden) {
					t.Fatalf("[%s] 闲置无流量时 Hero 卡片不应渲染 %q：%v", size.name, forbidden, tt.Texts())
				}
			}
			emptySummaryRect, ok := tt.Find("暂无接入点")
			if !ok {
				t.Fatalf("[%s] 闲置无接入点时应显示「暂无接入点」：%v", size.name, tt.Texts())
			}
			if emptySummaryRect.X+emptySummaryRect.W >= portalLeftX {
				t.Fatalf("[%s] 闲置摘要右边界 %.2f 侵入右侧门洞辉光区 %.2f (hero=%+v)", size.name, emptySummaryRect.X+emptySummaryRect.W, portalLeftX, heroRect)
			}

			// Save profile (offline) -> shows prompt summary strictly left of portal glow, still no zero traffic counters.
			if err := service.SaveProfile(store.Profile{
				ID:       "p-office",
				Name:     "办公网",
				Gateway:  "office.example.com",
				Method:   "auth/psw",
				Username: "alice",
			}); err != nil {
				t.Fatal(err)
			}
			waitUntil(t, tt, "profile saved idle summary", func() bool {
				return tt.HasText("添加并登录接入点以启用分流")
			})
			if savedSummaryRect, ok := tt.Find("添加并登录接入点以启用分流"); !ok || savedSummaryRect.X+savedSummaryRect.W >= portalLeftX {
				t.Fatalf("[%s] 接入点未登录摘要异常或侵入辉光区：ok=%v rect=%+v portalLeftX=%.2f", size.name, ok, savedSummaryRect, portalLeftX)
			}

			// Connect profile -> online idle shows enabled app summary, still no zero traffic counters.
			if err := service.Connect("p-office", "pw"); err != nil {
				t.Fatal(err)
			}

			waitUntil(t, tt, "hero online", func() bool {
				return tt.HasText("1 / 1 在线") && tt.HasText("1 个已启用应用")
			})
			tt.Advance(300 * time.Millisecond)

			for _, forbidden := range []string{"在线运行", "待机", "运行状态", "正在连接", "0 活跃连接", "↑ 0 B", "↓ 0 B"} {
				if tt.HasText(forbidden) {
					t.Fatalf("[%s] 在线无流量时 Hero 卡片不应渲染 %q：%v", size.name, forbidden, tt.Texts())
				}
			}
			onlineIdleRect, ok := tt.Find("1 / 1 在线")
			if !ok {
				t.Fatalf("[%s] 未找到主在线计数文本：%v", size.name, tt.Texts())
			}
			if onlineIdleRect.Y-heroRect.Y > 24 {
				t.Fatalf("[%s] 闲置状态下主在线计数(%+v)未贴近卡片顶部(%+v)，顶部间距 %.2f > 24", size.name, onlineIdleRect, heroRect, onlineIdleRect.Y-heroRect.Y)
			}
			summaryRect, ok := tt.Find("1 个已启用应用")
			if !ok {
				t.Fatalf("[%s] 在线无流量时应显示摘要文本：%v", size.name, tt.Texts())
			}
			if onlineIdleRect.Y+onlineIdleRect.H > summaryRect.Y {
				t.Fatalf("[%s] 在线计数(%+v)应位于摘要文本(%+v)上方", size.name, onlineIdleRect, summaryRect)
			}
			if summaryRect.X+summaryRect.W >= portalLeftX {
				t.Fatalf("[%s] 在线摘要右边界 %.2f 侵入右侧门洞辉光区 %.2f (hero=%+v)", size.name, summaryRect.X+summaryRect.W, portalLeftX, heroRect)
			}

			// Establish a real tunneled connection and transfer bytes -> shows active flow + stacked traffic metrics.
			conn, err := service.DialContext(context.Background(), "tcp", "oa.example.com:443")
			if err != nil {
				t.Fatalf("[%s] DialContext 失败：%v", size.name, err)
			}
			payload := bytes.Repeat([]byte("n"), 1536)
			if _, err := conn.Write(payload); err != nil {
				_ = conn.Close()
				t.Fatalf("[%s] Write 失败：%v", size.name, err)
			}
			echoBuf := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, echoBuf); err != nil {
				_ = conn.Close()
				t.Fatalf("[%s] ReadFull 失败：%v", size.name, err)
			}

			waitUntil(t, tt, "hero traffic visible", func() bool {
				return tt.HasText("1 活跃连接") && tt.HasText("↑ 1.5 KB") && tt.HasText("↓ 1.5 KB")
			})

			if tt.HasText("1 个已启用应用") {
				t.Fatalf("[%s] 有流量时应隐藏闲置摘要文本：%v", size.name, tt.Texts())
			}

			flowsRect, ok := tt.Find("1 活跃连接")
			if !ok {
				t.Fatalf("[%s] 未找到活跃连接文本：%v", size.name, tt.Texts())
			}
			onlineActiveRect, ok := tt.Find("1 / 1 在线")
			if !ok {
				t.Fatalf("[%s] 未找到主在线计数文本：%v", size.name, tt.Texts())
			}
			upRect, ok := tt.Find("↑ 1.5 KB")
			if !ok {
				t.Fatalf("[%s] 未找到上传流量文本：%v", size.name, tt.Texts())
			}
			downRect, ok := tt.Find("↓ 1.5 KB")
			if !ok {
				t.Fatalf("[%s] 未找到下载流量文本：%v", size.name, tt.Texts())
			}

			if math.Abs(float64(onlineActiveRect.Y-onlineIdleRect.Y)) > 1.0 {
				t.Fatalf("[%s] 出现流量前后主在线计数不应产生垂直位移：idle=%+v active=%+v", size.name, onlineIdleRect, onlineActiveRect)
			}
			if flowsRect.Y < onlineActiveRect.Y+onlineActiveRect.H {
				t.Fatalf("[%s] 活跃连接(%+v)应紧跟在在线计数(%+v)下方", size.name, flowsRect, onlineActiveRect)
			}
			if flowsRect.Y+flowsRect.H > upRect.Y {
				t.Fatalf("[%s] 活跃连接(%+v)应位于上传流量(%+v)上方", size.name, flowsRect, upRect)
			}
			if downRect.Y <= upRect.Y {
				t.Fatalf("[%s] 下载流量(%+v)应垂直堆叠在上传流量(%+v)下方", size.name, downRect, upRect)
			}
			if math.Abs(float64(downRect.X-upRect.X)) > 1.0 {
				t.Fatalf("[%s] 上传与下载流量应左对齐：up=%+v down=%+v", size.name, upRect, downRect)
			}
			if flowsRect.X+flowsRect.W >= portalLeftX {
				t.Fatalf("[%s] 活跃连接右边界 %.2f 侵入右侧门洞辉光区 %.2f (hero=%+v)", size.name, flowsRect.X+flowsRect.W, portalLeftX, heroRect)
			}
			if upRect.X+upRect.W >= portalLeftX {
				t.Fatalf("[%s] 上传流量右边界 %.2f 侵入右侧门洞辉光区 %.2f (hero=%+v)", size.name, upRect.X+upRect.W, portalLeftX, heroRect)
			}
			if downRect.X+downRect.W >= portalLeftX {
				t.Fatalf("[%s] 下载流量右边界 %.2f 侵入右侧门洞辉光区 %.2f (hero=%+v)", size.name, downRect.X+downRect.W, portalLeftX, heroRect)
			}

			// Close connection -> ActiveFlows returns to 0, traffic totals remain displayed and clear of portal.
			if err := conn.Close(); err != nil {
				t.Fatalf("[%s] 关闭连接失败：%v", size.name, err)
			}
			waitUntil(t, tt, "active flows dropped after close", func() bool {
				return tt.HasText("0 活跃连接")
			})
			if tt.HasText("1 个已启用应用") {
				t.Fatalf("[%s] 存在累计流量时不应切回闲置摘要：%v", size.name, tt.Texts())
			}
			if closedFlowsRect, ok := tt.Find("0 活跃连接"); !ok || closedFlowsRect.X+closedFlowsRect.W >= portalLeftX {
				t.Fatalf("[%s] 连接关闭后活跃连接文本异常：ok=%v rect=%+v portalLeftX=%.2f", size.name, ok, closedFlowsRect, portalLeftX)
			}
			if closedUpRect, ok := tt.Find("↑ 1.5 KB"); !ok || closedUpRect.X+closedUpRect.W >= portalLeftX {
				t.Fatalf("[%s] 连接关闭后上传流量应保持显示且不侵入辉光区：ok=%v rect=%+v portalLeftX=%.2f", size.name, ok, closedUpRect, portalLeftX)
			}
			if closedDownRect, ok := tt.Find("↓ 1.5 KB"); !ok || closedDownRect.X+closedDownRect.W >= portalLeftX {
				t.Fatalf("[%s] 连接关闭后下载流量应保持显示且不侵入辉光区：ok=%v rect=%+v portalLeftX=%.2f", size.name, ok, closedDownRect, portalLeftX)
			}

			t.Logf("[%s] hero=%+v portalLeftX=%.2f summary=%+v flows=%+v online=%+v up=%+v down=%+v",
				size.name, heroRect, portalLeftX, summaryRect, flowsRect, onlineActiveRect, upRect, downRect)

			assertCleanUI(t, tt)

			t.Run("stacked_idle_summary", func(t *testing.T) {
				resources := make([]routing.Resource, 0, 11)
				for i := 1; i <= 11; i++ {
					resources = append(resources, routing.Resource{
						AppID:     fmt.Sprintf("app-%02d", i),
						AppName:   fmt.Sprintf("应用 %02d", i),
						Domain:    fmt.Sprintf("app%02d.example.com", i),
						FirstPort: 443,
						LastPort:  443,
						Protocol:  "tcp",
					})
				}
				stackedService, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(_ context.Context, _ vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
					return &fakeSession{resources: resources}, nil
				})
				if err != nil {
					t.Fatal(err)
				}
				defer stackedService.Close()

				stackedTT := ui.NewTester(workspace.View(stackedService, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), size.w, size.h)
				defer stackedTT.Close()

				stackedHeroRect, ok := stackedTT.Find("home-hero-card")
				if !ok {
					t.Fatalf("[%s] 未找到 home-hero-card", size.name)
				}
				stackedPortalLeftX := stackedHeroRect.X + stackedHeroRect.W - 100*markScale + 14 + 32*markScale

				if err := stackedService.SaveProfile(store.Profile{
					ID:        "p-auto",
					Name:      "校园网",
					Gateway:   "vpn.example.com",
					Method:    "auth/psw",
					Username:  "alice",
					AutoLogin: true,
				}); err != nil {
					t.Fatal(err)
				}
				waitUntil(t, stackedTT, "offline auto-login idle summary", func() bool {
					return stackedTT.HasText("1 个启动自动登录")
				})
				if offlineAutoRect, ok := stackedTT.Find("1 个启动自动登录"); !ok || offlineAutoRect.X+offlineAutoRect.W >= stackedPortalLeftX {
					t.Fatalf("[%s] 离线自动登录摘要异常或侵入辉光区：ok=%v rect=%+v portalLeftX=%.2f", size.name, ok, offlineAutoRect, stackedPortalLeftX)
				}

				if err := stackedService.Connect("p-auto", "pw"); err != nil {
					t.Fatal(err)
				}
				waitUntil(t, stackedTT, "stacked idle summary", func() bool {
					return stackedTT.HasText("1 / 1 在线") && stackedTT.HasText("11 个已启用应用") && stackedTT.HasText("1 个自动登录")
				})
				stackedTT.Advance(300 * time.Millisecond)

				for _, txt := range stackedTT.Texts() {
					if (strings.Contains(txt, "已启用应用") || strings.Contains(txt, "自动登录")) && strings.Contains(txt, "·") {
						t.Fatalf("[%s] 闲置摘要不应使用点号拼接单行：%q (%v)", size.name, txt, stackedTT.Texts())
					}
				}
				if stackedTT.HasText("11 个已启用应用 · 1 个自动登录") {
					t.Fatalf("[%s] 闲置摘要不应合并为单行：%v", size.name, stackedTT.Texts())
				}

				appsRect, ok := stackedTT.Find("11 个已启用应用")
				if !ok {
					t.Fatalf("[%s] 未找到「11 个已启用应用」：%v", size.name, stackedTT.Texts())
				}
				autoRect, ok := stackedTT.Find("1 个自动登录")
				if !ok {
					t.Fatalf("[%s] 未找到「1 个自动登录」：%v", size.name, stackedTT.Texts())
				}
				if autoRect.Y <= appsRect.Y {
					t.Fatalf("[%s] 「1 个自动登录」(%+v) 应垂直堆叠在「11 个已启用应用」(%+v) 下方", size.name, autoRect, appsRect)
				}
				if math.Abs(float64(autoRect.X-appsRect.X)) > 1.0 {
					t.Fatalf("[%s] 两行闲置摘要应左对齐：apps=%+v auto=%+v", size.name, appsRect, autoRect)
				}
				if appsRect.X+appsRect.W >= stackedPortalLeftX {
					t.Fatalf("[%s] 「11 个已启用应用」右边界 %.2f 侵入右侧门洞辉光区 %.2f (hero=%+v)", size.name, appsRect.X+appsRect.W, stackedPortalLeftX, stackedHeroRect)
				}
				if autoRect.X+autoRect.W >= stackedPortalLeftX {
					t.Fatalf("[%s] 「1 个自动登录」右边界 %.2f 侵入右侧门洞辉光区 %.2f (hero=%+v)", size.name, autoRect.X+autoRect.W, stackedPortalLeftX, stackedHeroRect)
				}

				assertCleanUI(t, stackedTT)
			})
		})
	}
}
