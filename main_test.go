package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"math"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"nelan/internal/app"
	"nelan/internal/assets"
	"nelan/internal/network"
	"nelan/internal/routing"
	"nelan/internal/store"
	"nelan/internal/tun"
	"nelan/internal/ui"
	"nelan/internal/ui/kit"
	"nelan/internal/updater"
	"nelan/internal/vpn"
)

type memSecrets struct {
	mu   sync.Mutex
	data map[string][]byte
}

func newMemSecrets() *memSecrets {
	return &memSecrets{data: make(map[string][]byte)}
}

func (m *memSecrets) Get(key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[key]
	if !ok {
		return nil, mygo.ErrSecretNotFound
	}
	return slices.Clone(v), nil
}

func (m *memSecrets) Set(key string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[key] = slices.Clone(value)
	return nil
}

func (m *memSecrets) Delete(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, key)
	return nil
}

type fakeProxySys struct {
	mu      sync.Mutex
	address string
}

func (f *fakeProxySys) Enable(_ context.Context, addr string) error {
	f.mu.Lock()
	f.address = addr
	f.mu.Unlock()
	return nil
}

func (f *fakeProxySys) Disable(_ context.Context) error {
	f.mu.Lock()
	f.address = ""
	f.mu.Unlock()
	return nil
}

type fakeTunDev struct {
	name string
}

func (f *fakeTunDev) InterfaceName() string { return f.name }
func (f *fakeTunDev) Close() error          { return nil }

type fakeSession struct {
	resources []routing.Resource
	dial      func(context.Context, string, string) (net.Conn, error)
}

func (f *fakeSession) Resources() []routing.Resource { return slices.Clone(f.resources) }
func (f *fakeSession) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if f.dial != nil {
		return f.dial(ctx, network, address)
	}
	return nil, errors.New("not implemented in test")
}
func (f *fakeSession) Close() error { return nil }

func switchChecked(tt *ui.Tester, name string) bool {
	info, ok := tt.AccessByRole(ui.RoleSwitch, name)
	return ok && info.Checked
}

func assertCleanUI(t *testing.T, tt *ui.Tester) {
	t.Helper()
	if got := tt.Untracked(); len(got) > 0 {
		t.Errorf("发现未跟踪的信号读取: %v", got)
	}
	if got := tt.StaticEffects(); len(got) > 0 {
		t.Errorf("发现无依赖的 effect: %v", got)
	}
	if got := tt.OwnedWrites(); len(got) > 0 {
		t.Errorf("发现越界信号写入: %v", got)
	}
}

func waitUntil(t *testing.T, tt *ui.Tester, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待超时（%s），当前文本：%v", desc, tt.Texts())
		}
		tt.Advance(20 * time.Millisecond)
		time.Sleep(5 * time.Millisecond)
	}
}

func makeCaptchaPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.RGBA{R: 230, G: 236, B: 245, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func reserveFreeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func testPasswordGateway(context.Context, string) (vpn.GatewayAuth, error) {
	return vpn.GatewayAuth{Options: []vpn.AuthOption{
		{AuthType: "auth/psw", AuthName: "密码登录", LoginDomain: "local", Supported: true},
	}}, nil
}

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

func TestSidebarCollapseAndNavigation(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
	defer tt.Close()

	if !tt.HasText("nelan") {
		t.Fatalf("展开状态应显示 nelan 标题：%v", tt.Texts())
	}

	// Collapse sidebar
	if err := tt.Click("收起侧边栏"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)
	if wm, ok := tt.AccessNamed("nelan"); !ok || !wm.Offscreen || wm.Bounds.W != 0 {
		t.Fatalf("折叠状态应裁剪隐藏 nelan 文字：ok=%v info=%+v", ok, wm)
	}

	// Navigate while collapsed via aria-label
	if err := tt.Click("应用"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("暂无接入点") {
		t.Fatalf("未能切换到应用页面：%v", tt.Texts())
	}

	if err := tt.Click("覆写"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("YAML 覆写") {
		t.Fatalf("未能切换到覆写页面：%v", tt.Texts())
	}

	if err := tt.Click("日志"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("暂无运行日志") {
		t.Fatalf("未能切换到日志页面：%v", tt.Texts())
	}

	if err := tt.Click("设置"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("网络与代理") {
		t.Fatalf("未能切换到设置页面：%v", tt.Texts())
	}

	// Expand sidebar back by clicking the bottom toggle button ("展开侧边栏").
	if err := tt.Click("展开侧边栏"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)
	if wm, ok := tt.AccessNamed("nelan"); !ok || wm.Offscreen || wm.Bounds.W <= 0 {
		t.Fatalf("展开后应恢复 nelan wordmark 可见：ok=%v info=%+v", ok, wm)
	}
	if toggleBtn, ok := tt.AccessByRole(ui.RoleButton, "收起侧边栏"); !ok || toggleBtn.Offscreen || toggleBtn.Bounds.W <= 0 {
		t.Fatalf("展开后应恢复「收起侧边栏」按钮：ok=%v info=%+v", ok, toggleBtn)
	}

	if err := tt.Click("首页"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("暂无接入点") || !tt.HasText("0 / 0 在线") || tt.HasText("0 活跃连接") || tt.HasText("↑ 0 B") || tt.HasText("↓ 0 B") {
		t.Fatalf("未能切换回首页：%v", tt.Texts())
	}

	assertCleanUI(t, tt)
}

func TestAppsPageTabsAndSwitch(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(_ context.Context, _ vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return &fakeSession{
			resources: []routing.Resource{
				{
					AppID:     "app-oa",
					AppName:   "OA 审批系统",
					Domain:    "oa.example.com",
					FirstPort: 443,
					LastPort:  443,
					Protocol:  "tcp",
				},
				{
					AppID:     "app-git",
					AppName:   "内网 Git",
					First:     netip.MustParseAddr("10.20.1.5"),
					Last:      netip.MustParseAddr("10.20.1.5"),
					FirstPort: 22,
					LastPort:  22,
					Protocol:  "tcp",
				},
			},
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	_ = service.SaveProfile(store.Profile{ID: "p-office", Name: "办公网", Gateway: "office.example.com", Method: "auth/psw", Username: "u1"})
	_ = service.SaveProfile(store.Profile{ID: "p-lab", Name: "实验室", Gateway: "lab.example.com", Method: "auth/psw", Username: "u2"})
	if err := service.Connect("p-office", "pw"); err != nil {
		t.Fatal(err)
	}

	// Wait until p-office is online before inspecting Apps page
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st := service.State(); len(st.Profiles) > 0 && st.Profiles[0].Status == app.Online {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
	defer tt.Close()

	if err := tt.Click("应用"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()

	// Both profile tabs and real AppNames should be visible
	for _, want := range []string{"办公网", "实验室", "OA 审批系统", "app-oa", "内网 Git", "oa.example.com · 443 tcp"} {
		if !tt.HasText(want) {
			t.Fatalf("应用页面缺少 %q，当前文本：%v", want, tt.Texts())
		}
	}

	// Toggle OA 审批系统 switch OFF
	if !switchChecked(tt, "OA 审批系统") {
		t.Fatal("OA 审批系统开关初始应为开启")
	}
	if err := tt.Click("OA 审批系统"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "app-oa disabled", func() bool {
		st := service.State()
		return st.Profiles[0].Disabled["app-oa"] && !switchChecked(tt, "OA 审批系统")
	})

	// Switch tab to 实验室 (offline)
	if err := tt.Click("实验室"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)
	if !tt.HasText("接入点未连接") {
		t.Fatalf("切换到离线接入点标签应展示未连接提示：%v", tt.Texts())
	}

	assertCleanUI(t, tt)
}

func cropRGBABytes(img *image.RGBA, r ui.Rect) []byte {
	b := img.Bounds()
	x0 := max(b.Min.X, int(math.Floor(float64(r.X)))-2)
	y0 := max(b.Min.Y, int(math.Floor(float64(r.Y)))-2)
	x1 := min(b.Max.X, int(math.Ceil(float64(r.X+r.W)))+2)
	y1 := min(b.Max.Y, int(math.Ceil(float64(r.Y+r.H)))+2)
	var out []byte
	for y := y0; y < y1; y++ {
		off := (y-b.Min.Y)*img.Stride + (x0-b.Min.X)*4
		out = append(out, img.Pix[off:off+(x1-x0)*4]...)
	}
	return out
}

func TestAppsPageUniformHeightExpandAndSmoothSwitch(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(_ context.Context, _ vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return &fakeSession{
			resources: []routing.Resource{
				{
					AppID:     "app-alpha",
					AppName:   "多端点门户",
					Domain:    "portal.corp.example.com",
					FirstPort: 443,
					LastPort:  443,
					Protocol:  "tcp",
				},
				{
					AppID:     "app-alpha",
					AppName:   "多端点门户",
					First:     netip.MustParseAddr("10.10.1.10"),
					Last:      netip.MustParseAddr("10.10.1.10"),
					FirstPort: 8080,
					LastPort:  8080,
					Protocol:  "tcp",
				},
				{
					AppID:     "app-alpha",
					AppName:   "多端点门户",
					First:     netip.MustParseAddr("10.10.1.11"),
					Last:      netip.MustParseAddr("10.10.1.11"),
					FirstPort: 8443,
					LastPort:  8443,
					Protocol:  "tcp",
				},
				{
					AppID:     "app-alpha",
					AppName:   "多端点门户",
					Domain:    "sso.corp.example.com",
					FirstPort: 443,
					LastPort:  443,
					Protocol:  "tcp",
				},
				{
					AppID:     "app-alpha",
					AppName:   "多端点门户",
					First:     netip.MustParseAddr("10.10.2.20"),
					Last:      netip.MustParseAddr("10.10.2.25"),
					FirstPort: 22,
					LastPort:  22,
					Protocol:  "tcp",
				},
				{
					AppID:     "app-beta",
					AppName:   "单端点文档",
					Domain:    "docs.corp.example.com",
					FirstPort: 443,
					LastPort:  443,
					Protocol:  "tcp",
				},
			},
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	_ = service.SaveProfile(store.Profile{ID: "p-corp", Name: "研发内网", Gateway: "vpn.corp.example.com", Method: "auth/psw", Username: "u1"})
	if err := service.Connect("p-corp", "pw"); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st := service.State(); len(st.Profiles) > 0 && st.Profiles[0].Status == app.Online {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
	defer tt.Close()

	if err := tt.Click("应用"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()

	// 1. Both 5-endpoint and 1-endpoint cards start collapsed with identical height.
	if !tt.HasText("portal.corp.example.com · 443 tcp") || !tt.HasText("+4 条") {
		t.Fatalf("多端点应用折叠状态应展示首条端点和 +4 条按钮：%v", tt.Texts())
	}
	if tt.HasText("10.10.1.10 · 8080 tcp") || tt.HasText("10.10.2.20 – 10.10.2.25 · 22 tcp") {
		t.Fatalf("折叠状态下不应提前显示其余端点：%v", tt.Texts())
	}

	cardAlpha, ok := tt.Find("app-card-app-alpha")
	if !ok {
		t.Fatal("未找到 app-card-app-alpha")
	}
	cardBeta, ok := tt.Find("app-card-app-beta")
	if !ok {
		t.Fatal("未找到 app-card-app-beta")
	}
	if math.Abs(float64(cardAlpha.H-cardBeta.H)) > 0.5 {
		t.Fatalf("折叠状态下两张应用卡片高度应一致：alpha=%v beta=%v", cardAlpha.H, cardBeta.H)
	}
	if cardBeta.Y < cardAlpha.Y+cardAlpha.H {
		t.Fatalf("折叠状态下第二张卡片不应与第一张重叠：alpha=%+v beta=%+v", cardAlpha, cardBeta)
	}

	ep0Rect, ok := tt.Find("portal.corp.example.com · 443 tcp")
	if !ok {
		t.Fatal("未找到首条端点文本")
	}
	expandRect, ok := tt.Find("展开 多端点门户")
	if !ok {
		t.Fatal("未找到展开按钮")
	}
	if gap := expandRect.X - (ep0Rect.X + ep0Rect.W); gap < 0 || gap > 16 {
		t.Fatalf("展开按钮应紧邻首条端点右侧：ep0=%+v expand=%+v gap=%v", ep0Rect, expandRect, gap)
	}
	imgCollapsed := tt.Image()
	cardBgSample := imgCollapsed.RGBAAt(int(math.Round(float64(expandRect.X-4))), int(math.Round(float64(expandRect.Y+expandRect.H/2))))
	for _, pt := range []struct {
		name string
		x, y int
	}{
		{"top-edge", int(math.Round(float64(expandRect.X + expandRect.W/2))), int(math.Floor(float64(expandRect.Y)))},
		{"bottom-edge", int(math.Round(float64(expandRect.X + expandRect.W/2))), int(math.Ceil(float64(expandRect.Y+expandRect.H))) - 1},
		{"left-edge", int(math.Floor(float64(expandRect.X))), int(math.Round(float64(expandRect.Y + expandRect.H/2)))},
		{"top-left-inset", int(math.Floor(float64(expandRect.X))) + 1, int(math.Floor(float64(expandRect.Y))) + 1},
	} {
		if got := imgCollapsed.RGBAAt(pt.x, pt.y); got != cardBgSample {
			t.Fatalf("展开按钮静止态应为无边框透明文本按钮（%s 处像素 %v != 卡片背景 %v）", pt.name, got, cardBgSample)
		}
	}

	swCollapsed, ok := tt.AccessByRole(ui.RoleSwitch, "多端点门户")
	if !ok {
		t.Fatal("未找到多端点门户开关")
	}
	collapsedCenterDiff := math.Abs(float64((swCollapsed.Bounds.Y + swCollapsed.Bounds.H/2) - (cardAlpha.Y + cardAlpha.H/2)))
	if collapsedCenterDiff > 1.5 {
		t.Fatalf("折叠状态下开关未在卡片内垂直居中：switch=%+v card=%+v diff=%v", swCollapsed.Bounds, cardAlpha, collapsedCenterDiff)
	}

	// 2. Expanding reveals all 5 endpoints with uniform vertical spacing, pushes card below cleanly, and keeps the switch pinned at the top.
	if err := tt.Click("+4 条"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)

	if !tt.HasExactText("收起") || tt.HasText("+4 条") {
		t.Fatalf("展开后按钮应切换为「收起」：%v", tt.Texts())
	}
	if btn, ok := tt.AccessByRole(ui.RoleButton, "展开 多端点门户"); !ok || !btn.Expanded {
		t.Fatalf("展开后按钮无障碍 Expanded 状态应为 true：ok=%v btn=%+v", ok, btn)
	}
	wantEndpoints := []string{
		"portal.corp.example.com · 443 tcp",
		"10.10.1.10 · 8080 tcp",
		"10.10.1.11 · 8443 tcp",
		"sso.corp.example.com · 443 tcp",
		"10.10.2.20 – 10.10.2.25 · 22 tcp",
	}
	for _, ep := range wantEndpoints {
		if !tt.HasText(ep) {
			t.Fatalf("展开后缺少端点 %q：%v", ep, tt.Texts())
		}
	}

	ep0Expanded, ok := tt.Find(wantEndpoints[0])
	if !ok {
		t.Fatal("展开后未找到第 1 条端点")
	}
	ep1Expanded, ok := tt.Find(wantEndpoints[1])
	if !ok {
		t.Fatal("展开后未找到第 2 条端点")
	}
	ep2Expanded, ok := tt.Find(wantEndpoints[2])
	if !ok {
		t.Fatal("展开后未找到第 3 条端点")
	}
	step01 := ep1Expanded.Y - ep0Expanded.Y
	step12 := ep2Expanded.Y - ep1Expanded.Y
	gap01 := ep1Expanded.Y - (ep0Expanded.Y + ep0Expanded.H)
	gap12 := ep2Expanded.Y - (ep1Expanded.Y + ep1Expanded.H)
	if math.Abs(float64(step01-step12)) > 1.0 || math.Abs(float64(gap01-gap12)) > 1.0 {
		t.Fatalf("展开后第 1->2 与第 2->3 条端点垂直间距应一致：step01=%v step12=%v gap01=%v gap12=%v", step01, step12, gap01, gap12)
	}
	collapseRect, ok := tt.Find("展开 多端点门户")
	if !ok {
		t.Fatal("展开后未找到收起按钮")
	}
	if gap := collapseRect.X - (ep0Expanded.X + ep0Expanded.W); gap < 0 || gap > 16 {
		t.Fatalf("展开后收起按钮应仍紧邻首条端点右侧：ep0=%+v collapse=%+v gap=%v", ep0Expanded, collapseRect, gap)
	}

	expandedAlpha, ok := tt.Find("app-card-app-alpha")
	if !ok {
		t.Fatal("展开后未找到 app-card-app-alpha")
	}
	pushedBeta, ok := tt.Find("app-card-app-beta")
	if !ok {
		t.Fatal("展开后未找到 app-card-app-beta")
	}
	if expandedAlpha.H <= cardAlpha.H+40 {
		t.Fatalf("展开后多端点卡片高度应明显增加：before=%v after=%v", cardAlpha.H, expandedAlpha.H)
	}
	if pushedBeta.Y <= cardBeta.Y+40 || pushedBeta.Y < expandedAlpha.Y+expandedAlpha.H {
		t.Fatalf("展开后下方卡片应顺畅下移且无重叠：expandedAlpha=%+v pushedBeta=%+v prevBeta=%+v", expandedAlpha, pushedBeta, cardBeta)
	}

	swExpanded, ok := tt.AccessByRole(ui.RoleSwitch, "多端点门户")
	if !ok {
		t.Fatal("展开后未找到多端点门户开关")
	}
	// 展开后开关固定在顶部头部位置：不随端点列表下移，仍居中于卡片顶部
	// 48px 头部区块内（卡片边框 1 + 上内边距 12 + (48-22)/2）。
	if moved := math.Abs(float64(swExpanded.Bounds.Y - swCollapsed.Bounds.Y)); moved > 0.5 {
		t.Fatalf("展开后开关应固定在顶部位置不动：collapsed=%+v expanded=%+v moved=%v", swCollapsed.Bounds, swExpanded.Bounds, moved)
	}
	if wantY := expandedAlpha.Y + 13 + (48-swExpanded.Bounds.H)/2; math.Abs(float64(swExpanded.Bounds.Y-wantY)) > 1.5 {
		t.Fatalf("展开后开关应位于卡片顶部头部区块内居中：switch=%+v card=%+v wantY=%v", swExpanded.Bounds, expandedAlpha, wantY)
	}
	if math.Abs(float64(swExpanded.Bounds.X-swCollapsed.Bounds.X)) > 0.5 {
		t.Fatalf("展开后开关 X 坐标偏移：before=%v after=%v", swCollapsed.Bounds.X, swExpanded.Bounds.X)
	}

	// 3. Collapsing restores the exact original uniform height and card position.
	if err := tt.Click("收起"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)

	if !tt.HasText("+4 条") || tt.HasExactText("收起") || tt.HasText("10.10.1.10 · 8080 tcp") {
		t.Fatalf("收起后应恢复单行端点显示：%v", tt.Texts())
	}
	if btn, ok := tt.AccessByRole(ui.RoleButton, "展开 多端点门户"); !ok || btn.Expanded {
		t.Fatalf("收起后按钮无障碍 Expanded 状态应为 false：ok=%v btn=%+v", ok, btn)
	}
	recollapsedAlpha, ok := tt.Find("app-card-app-alpha")
	if !ok {
		t.Fatal("收起后未找到 app-card-app-alpha")
	}
	restoredBeta, ok := tt.Find("app-card-app-beta")
	if !ok {
		t.Fatal("收起后未找到 app-card-app-beta")
	}
	if math.Abs(float64(recollapsedAlpha.H-cardAlpha.H)) > 0.5 || math.Abs(float64(restoredBeta.Y-cardBeta.Y)) > 0.5 {
		t.Fatalf("收起后未恢复初始高度与位置：alpha=(%v->%v) betaY=(%v->%v)", cardAlpha.H, recollapsedAlpha.H, cardBeta.Y, restoredBeta.Y)
	}

	// 4. Toggling switch animates smoothly across intermediate frames without row remount.
	swBefore, ok := tt.AccessByRole(ui.RoleSwitch, "多端点门户")
	if !ok || !swBefore.Checked {
		t.Fatalf("切换前开关应处于开启状态：ok=%v info=%+v", ok, swBefore)
	}
	beforePixels := cropRGBABytes(tt.Image(), swBefore.Bounds)

	if err := tt.Click("多端点门户"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "backend disabled app-alpha", func() bool {
		return service.State().Profiles[0].Disabled["app-alpha"]
	})
	// 开关状态经 service 变更通道异步传回 UI 线程，慢速 runner 上 5 帧预算不够，
	// 改为轮询等待翻转；行重建丢失动画仍由后续 Animating 断言把关。
	waitUntil(t, tt, "点击后多端点门户开关状态变为关闭", func() bool {
		return !switchChecked(tt, "多端点门户")
	})

	tt.Advance(60 * time.Millisecond)
	if !tt.Animating() {
		t.Fatal("开关切换 60ms 时应仍在执行过渡动画（若为 false 说明行被重建丢失了动画）")
	}
	midPixels := cropRGBABytes(tt.Image(), swBefore.Bounds)

	tt.Advance(240 * time.Millisecond)
	afterPixels := cropRGBABytes(tt.Image(), swBefore.Bounds)

	if bytes.Equal(beforePixels, afterPixels) {
		t.Fatal("开关切换前后渲染像素完全一致，未正确绘制状态变化")
	}
	if bytes.Equal(midPixels, beforePixels) || bytes.Equal(midPixels, afterPixels) {
		t.Fatal("开关切换 60ms 中间帧像素与初始或终态相同，说明缺少平滑过渡动画")
	}

	// Filter pills still work accurately with Disabled state outside appSummary.
	if err := tt.Click("已停用"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("多端点门户") || tt.HasText("单端点文档") {
		t.Fatalf("「已停用」筛选结果错误：%v", tt.Texts())
	}
	if err := tt.Click("已启用"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("单端点文档") || tt.HasText("多端点门户") {
		t.Fatalf("「已启用」筛选结果错误：%v", tt.Texts())
	}
	if err := tt.Click("全部"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()

	// 5. Reactive graph remains completely clean.
	assertCleanUI(t, tt)
}

func TestAppsListScrollbarEdgeAndPaddingGeometry(t *testing.T) {
	const totalApps = 18
	resources := make([]routing.Resource, 0, totalApps)
	for i := 1; i <= totalApps; i++ {
		id := fmt.Sprintf("app-%02d", i)
		resources = append(resources, routing.Resource{
			AppID:     id,
			AppName:   fmt.Sprintf("企业应用 %02d", i),
			Domain:    fmt.Sprintf("app%02d.corp.example.com", i),
			FirstPort: 443,
			LastPort:  443,
			Protocol:  "tcp",
		})
	}

	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(_ context.Context, _ vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return &fakeSession{resources: resources}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	_ = service.SaveProfile(store.Profile{ID: "p-corp", Name: "企业内网", Gateway: "vpn.corp.example.com", Method: "auth/psw", Username: "u1"})
	if err := service.Connect("p-corp", "pw"); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st := service.State(); len(st.Profiles) > 0 && st.Profiles[0].Status == app.Online {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
	defer tt.Close()

	if err := tt.Click("应用"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()

	mainCard, ok := tt.Find("main-card")
	if !ok {
		t.Fatal("未找到 main-card")
	}
	appsList, ok := tt.Find("应用列表")
	if !ok {
		t.Fatal("未找到 应用列表 (apps-list)")
	}
	searchInput, ok := tt.Find("搜索应用")
	if !ok {
		t.Fatal("未找到 搜索应用 (input-apps-search)")
	}

	// apps-list must span the full inner width of main-card (1px border on each side).
	if got := math.Abs(float64(appsList.X - (mainCard.X + 1))); got > 1.5 {
		t.Fatalf("apps-list 左边缘未贴合 main-card 内边缘: appsList=%+v mainCard=%+v diff=%.2f", appsList, mainCard, got)
	}
	appsListRight := appsList.X + appsList.W
	mainInnerRight := mainCard.X + mainCard.W - 1
	if got := math.Abs(float64(appsListRight - mainInnerRight)); got > 1.5 {
		t.Fatalf("apps-list 右边缘未贴合 main-card 内边缘: appsListRight=%.2f mainInnerRight=%.2f diff=%.2f", appsListRight, mainInnerRight, got)
	}

	assertVisibleCardsGeometry := func(phase string) int {
		t.Helper()
		visible := 0
		for i := 1; i <= totalApps; i++ {
			id := fmt.Sprintf("app-%02d", i)
			appName := fmt.Sprintf("企业应用 %02d", i)
			card, found := tt.Find("app-card-" + id)
			if !found || card.W <= 0 || card.H <= 0 {
				continue
			}
			// Only check cards whose vertical bounds intersect the list viewport.
			if card.Y+card.H <= appsList.Y || card.Y >= appsList.Y+appsList.H {
				continue
			}
			visible++
			if diff := math.Abs(float64(card.X - searchInput.X)); diff > 1.0 {
				t.Fatalf("[%s] 卡片 %s 左边缘未与工具栏对齐: card.X=%.2f searchInput.X=%.2f", phase, id, card.X, searchInput.X)
			}
			if leftInset := card.X - appsList.X; math.Abs(float64(leftInset-24)) > 1.5 {
				t.Fatalf("[%s] 卡片 %s 左侧内边距应为 24px: got=%.2f", phase, id, leftInset)
			}
			if rightClear := appsListRight - (card.X + card.W); rightClear < 22 {
				t.Fatalf("[%s] 卡片 %s 右侧距 apps-list 右边缘不足 22px（可能被滚动条遮挡）: rightClear=%.2f card=%+v appsList=%+v", phase, id, rightClear, card, appsList)
			}
			sw, ok := tt.AccessByRole(ui.RoleSwitch, appName)
			if !ok {
				t.Fatalf("[%s] 未找到卡片 %s 的开关 %q", phase, id, appName)
			}
			if swClear := appsListRight - (sw.Bounds.X + sw.Bounds.W); swClear < 22 {
				t.Fatalf("[%s] 卡片 %s 开关右侧距 apps-list 右边缘不足 22px: swClear=%.2f sw=%+v appsList=%+v", phase, id, swClear, sw.Bounds, appsList)
			}
		}
		if visible == 0 {
			t.Fatalf("[%s] 未找到任何可见应用卡片", phase)
		}
		return visible
	}

	firstCardBefore, ok := tt.Find("app-card-app-01")
	if !ok {
		t.Fatal("初始未找到第一张应用卡片 app-card-app-01")
	}
	if topInset := firstCardBefore.Y - appsList.Y; math.Abs(float64(topInset-14)) > 1.5 {
		t.Fatalf("首张应用卡片顶部内边距应为 14px: got=%.2f (card.Y=%.2f, list.Y=%.2f)", topInset, firstCardBefore.Y, appsList.Y)
	}
	initialVisible := assertVisibleCardsGeometry("initial")
	t.Logf("initial geometry: mainCard=%+v appsList=%+v searchInput=%+v firstCard=%+v visible=%d", mainCard, appsList, searchInput, firstCardBefore, initialVisible)

	// Scroll down sufficiently to verify scrolling works and later cards keep identical padding/clearance.
	tt.Scroll(ui.Point{X: appsList.X + appsList.W/2, Y: appsList.Y + appsList.H/2}, 0, 800)
	tt.Frame()

	lastCard, ok := tt.Find("app-card-app-18")
	if !ok || lastCard.Y+lastCard.H > appsList.Y+appsList.H {
		// Scroll once more if needed to reach the bottom of the 18-card list.
		tt.Scroll(ui.Point{X: appsList.X + appsList.W/2, Y: appsList.Y + appsList.H/2}, 0, 800)
		tt.Frame()
		lastCard, ok = tt.Find("app-card-app-18")
	}
	if !ok {
		t.Fatal("向下滚动后未渲染末尾应用卡片 app-card-app-18")
	}
	if firstAfter, found := tt.Find("app-card-app-01"); found && firstAfter.Y >= firstCardBefore.Y {
		t.Fatalf("列表滚动未生效: beforeY=%.2f afterY=%.2f", firstCardBefore.Y, firstAfter.Y)
	}
	if lastCard.Y+lastCard.H > appsList.Y+appsList.H-14 {
		t.Fatalf("滚动到底部后末尾卡片未保留底部内边距: lastBottom=%.2f listBottom=%.2f", lastCard.Y+lastCard.H, appsList.Y+appsList.H)
	}
	scrolledVisible := assertVisibleCardsGeometry("scrolled")
	t.Logf("scrolled geometry: lastCard=%+v listBottom=%.2f visible=%d", lastCard, appsList.Y+appsList.H, scrolledVisible)

	assertCleanUI(t, tt)
}

func TestLogsPageCopyClearAndAutoScroll(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	for i := range 30 {
		service.Logf(app.LogInfo, "测试运行日志条目 #%02d", i+1)
	}
	service.Log(app.LogWarn, "测试告警信息")

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
	defer tt.Close()

	if err := tt.Click("日志"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()

	if !tt.HasText("31 条") || !tt.HasText("测试告警信息") {
		t.Fatalf("日志页面未正确展示日志，当前文本：%v", tt.Texts())
	}

	if err := tt.Click("复制全部"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(50 * time.Millisecond)
	if got := tt.Clipboard(); got == "" || !tt.HasText("已复制全部日志") {
		t.Fatalf("复制全部日志失败，clipboard=%q, texts=%v", got, tt.Texts())
	}

	// Toggle auto-scroll switch
	if err := tt.Click("自动滚动"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(200 * time.Millisecond)

	// Clear logs
	if err := tt.Click("清空"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "清空日志后更新界面", func() bool {
		return tt.HasText("暂无运行日志") && tt.HasText("日志已清空")
	})

	assertCleanUI(t, tt)
}

func TestSettingsPageSOCKSManagerAndAbout(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	initialPort := reserveFreeLoopbackPort(t)
	nextPort := reserveFreeLoopbackPort(t)
	_ = service.UpdateSettings(store.Settings{
		ListenAddress:              "127.0.0.1",
		SOCKSPort:                  initialPort,
		SOCKSEnabled:               store.BoolPtr(true),
		HealthCheckIntervalSeconds: 60,
		AutoReconnect:              store.BoolPtr(true),
	})

	socksMgr := app.NewSOCKSManager(service)
	if err := socksMgr.Apply(service.Settings()); err != nil {
		t.Fatal(err)
	}
	defer socksMgr.Close()

	tt := ui.NewTester(workspace.View(service, socksMgr.Address(), workspace.NetworkOptions{
		SOCKS: socksMgr,
	}), 1080, 700)
	defer tt.Close()

	if err := tt.Click("设置"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()

	if tt.HasText("保存设置") || tt.HasText("重置") {
		t.Fatalf("设置页面不应再显示「保存设置」或「重置」按钮：%v", tt.Texts())
	}
	if tt.HasText("分流模式") {
		t.Fatalf("设置页面不应再显示「分流模式」：%v", tt.Texts())
	}

	// Edit SOCKS port -> auto-saves after 350ms debounce without clicking any Save button
	if err := tt.Click("统一入口端口"); err != nil {
		t.Fatal(err)
	}
	tt.Key(ui.Cmd, ui.KeyA)
	tt.Type(strconv.Itoa(nextPort))
	tt.Advance(400 * time.Millisecond)

	if saved := service.Settings(); saved.SOCKSPort != nextPort {
		t.Fatalf("编辑统一入口端口后应自动保存：got=%d, want=%d", saved.SOCKSPort, nextPort)
	}
	wantAddr := "127.0.0.1:" + strconv.Itoa(nextPort)
	if socksMgr.Address() != wantAddr {
		t.Fatalf("SOCKSManager 地址 = %q, want %q", socksMgr.Address(), wantAddr)
	}

	// Edit listen address -> auto-saves after 350ms debounce, then restore 127.0.0.1
	if err := tt.Click("监听地址"); err != nil {
		t.Fatal(err)
	}
	tt.Key(ui.Cmd, ui.KeyA)
	tt.Type("localhost")
	tt.Advance(400 * time.Millisecond)
	if saved := service.Settings(); saved.ListenAddress != "localhost" {
		t.Fatalf("编辑监听地址后应自动保存：got=%q, want=localhost", saved.ListenAddress)
	}
	if err := tt.Click("监听地址"); err != nil {
		t.Fatal(err)
	}
	tt.Key(ui.Cmd, ui.KeyA)
	tt.Type("127.0.0.1")
	tt.Advance(400 * time.Millisecond)
	if saved := service.Settings(); saved.ListenAddress != "127.0.0.1" {
		t.Fatalf("恢复监听地址后应自动保存：got=%q, want=127.0.0.1", saved.ListenAddress)
	}

	// Toggle SOCKS5 switch OFF then ON -> persists immediately and updates SOCKSManager
	if err := tt.Click("开启统一入口 SOCKS5 代理"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if saved := service.Settings(); saved.IsSOCKSEnabled() || socksMgr.Address() != "" {
		t.Fatalf("关闭 SOCKS5 开关后应立即持久化并停止监听：settings=%+v, addr=%q", saved, socksMgr.Address())
	}
	if err := tt.Click("开启统一入口 SOCKS5 代理"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if saved := service.Settings(); !saved.IsSOCKSEnabled() || socksMgr.Address() != wantAddr {
		t.Fatalf("重新开启 SOCKS5 开关后应立即持久化并恢复监听：settings=%+v, addr=%q, want=%q", saved, socksMgr.Address(), wantAddr)
	}

	// Quick-fill health check interval preset -> persists immediately (0ms delay)
	if err := tt.Click("120秒"); err != nil {
		t.Fatal(err)
	}
	if saved := service.Settings(); saved.HealthCheckIntervalSeconds != 120 {
		t.Fatalf("点击 120秒 预设后应立即持久化：got=%d, want=120", saved.HealthCheckIntervalSeconds)
	}

	// Toggle auto reconnect OFF -> persists immediately
	if err := tt.Click("连接断开时自动重连"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if saved := service.Settings(); saved.IsAutoReconnect() {
		t.Fatalf("关闭自动重连后应立即持久化：%+v", saved)
	}

	// Toggle disconnect notification OFF -> persists immediately and independently
	if err := tt.Click("连接断开时发送通知"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if saved := service.Settings(); saved.IsNotifyOnDisconnect() {
		t.Fatalf("关闭断开通知后应立即持久化：%+v", saved)
	}
	if err := tt.Click("连接断开时发送通知"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if saved := service.Settings(); !saved.IsNotifyOnDisconnect() || saved.IsAutoReconnect() {
		t.Fatalf("重新开启断开通知后应立即持久化且不影响自动重连开关：%+v", saved)
	}

	// Invalid port shows inline error without clobbering previously saved valid port
	if err := tt.Click("统一入口端口"); err != nil {
		t.Fatal(err)
	}
	tt.Key(ui.Cmd, ui.KeyA)
	tt.Type("99999")
	tt.Advance(400 * time.Millisecond)
	if !tt.HasText("统一入口端口必须是 1 到 65535 之间的整数") {
		t.Fatalf("无效端口应显示行内校验错误：%v", tt.Texts())
	}
	if saved := service.Settings(); saved.SOCKSPort != nextPort {
		t.Fatalf("无效端口不应覆盖已保存端口：got=%d, want=%d", saved.SOCKSPort, nextPort)
	}

	// Toggling discrete setting while port is invalid still saves the valid toggle
	if err := tt.Click("连接断开时自动重连"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if saved := service.Settings(); !saved.IsAutoReconnect() || saved.SOCKSPort != nextPort {
		t.Fatalf("端口无效时切换自动重连应独立持久化且保留原端口：%+v", saved)
	}

	// Restore valid port and clear inline error
	if err := tt.Click("统一入口端口"); err != nil {
		t.Fatal(err)
	}
	tt.Key(ui.Cmd, ui.KeyA)
	tt.Type(strconv.Itoa(nextPort))
	tt.Advance(400 * time.Millisecond)
	if tt.HasText("统一入口端口必须是 1 到 65535 之间的整数") {
		t.Fatalf("恢复有效端口后应清除行内错误：%v", tt.Texts())
	}
	if socksMgr.Address() != wantAddr {
		t.Fatalf("SOCKSManager 地址 = %q, want %q", socksMgr.Address(), wantAddr)
	}

	// Scroll down to About card, verify Export Config is gone and Check Update is shown, then open repo URL
	tt.Scroll(ui.Point{X: 600, Y: 400}, 0, 500)
	tt.Frame()
	if tt.HasText("导出配置") {
		t.Fatalf("设置关于区域不应再显示「导出配置」按钮：%v", tt.Texts())
	}
	if !tt.HasText("检查更新") {
		t.Fatalf("设置关于区域缺少「检查更新」按钮：%v", tt.Texts())
	}
	if err := tt.Click("访问开源仓库"); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(tt.OpenedURLs(), "https://github.com/Voemp/nelan") {
		t.Fatalf("未打开开源仓库链接：%v", tt.OpenedURLs())
	}

	// Editing health interval and leaving page immediately (<350ms) flushes valid edit on cleanup
	if err := tt.Click("健康检查间隔（秒）"); err != nil {
		t.Fatal(err)
	}
	tt.Key(ui.Cmd, ui.KeyA)
	tt.Type("180")
	tt.Advance(50 * time.Millisecond)

	// Switch to Home and confirm dynamic SOCKS5 address updated AND pending healthInterval flushed on leave
	if err := tt.Click("首页"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("socks5://" + wantAddr) {
		t.Fatalf("首页统一入口地址未随设置更新：%v", tt.Texts())
	}
	if saved := service.Settings(); saved.HealthCheckIntervalSeconds != 180 {
		t.Fatalf("离开设置页时未刷新待提交的有效健康检查间隔：got=%d, want=180", saved.HealthCheckIntervalSeconds)
	}

	assertCleanUI(t, tt)
}

func TestUnifiedChallengeModalClickThenCode(t *testing.T) {
	captchaPNG := makeCaptchaPNG(t, 240, 120)

	var gotPoints [][2]int
	var gotCode string

	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(ctx context.Context, _ vpn.Settings, ask func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		a1, err := ask(ctx, vpn.Challenge{
			Kind:    "click-captcha",
			Message: "请依次点击图中目标文字",
			Image:   captchaPNG,
		})
		if err != nil {
			return nil, err
		}
		gotPoints = a1.Points

		a2, err := ask(ctx, vpn.Challenge{
			Kind:     "code",
			CodeKind: "sms",
			Message:  "请输入短信验证码",
		})
		if err != nil {
			return nil, err
		}
		gotCode = a2.Text
		return &fakeSession{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	if err := service.SaveProfileWithPassword(store.Profile{
		ID:       "office",
		Name:     "办公网",
		Gateway:  "vpn.office.com",
		Method:   "auth/psw",
		Username: "bob",
	}, "pw123"); err != nil {
		t.Fatal(err)
	}

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
	defer tt.Close()

	if err := tt.Click("登录 办公网"); err != nil {
		t.Fatal(err)
	}

	waitUntil(t, tt, "click-captcha modal shown", func() bool {
		return tt.HasText("图形点选验证") && tt.HasText("已选 0 处")
	})

	imgRect, ok := tt.Find("点选验证码图片")
	if !ok {
		t.Fatal("未找到点选验证码图片元素")
	}
	tt.ClickAt(ui.Point{X: imgRect.X + 40, Y: imgRect.Y + 35})
	tt.ClickAt(ui.Point{X: imgRect.X + 120, Y: imgRect.Y + 70})
	tt.Frame()
	if !tt.HasText("已选 2 处") {
		t.Fatalf("点击两次后应显示已选 2 处：%v", tt.Texts())
	}

	// Undo one point, then click another
	if err := tt.Click("撤销"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("已选 1 处") {
		t.Fatalf("撤销后应显示已选 1 处：%v", tt.Texts())
	}
	tt.ClickAt(ui.Point{X: imgRect.X + 160, Y: imgRect.Y + 80})
	tt.Frame()
	if !tt.HasText("已选 2 处") {
		t.Fatalf("再次点击后应显示已选 2 处：%v", tt.Texts())
	}

	// Render frame with numbered markers drawn over image
	if img := tt.Image(); img == nil || img.Bounds().Dx() == 0 {
		t.Fatal("点选验证码渲染图像为空")
	}

	// Submit click-captcha -> transitions in SAME modal to SMS code
	if err := tt.Click("提交验证"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "same modal transitioned to SMS code", func() bool {
		return tt.HasText("短信验证码") && tt.HasText("请输入短信验证码")
	})

	if err := tt.Click("短信验证码"); err != nil {
		t.Fatal(err)
	}
	tt.Type("654321")
	if err := tt.Click("提交验证"); err != nil {
		t.Fatal(err)
	}

	waitUntil(t, tt, "profile online and modal closed", func() bool {
		st := service.State()
		return len(st.Profiles) > 0 && st.Profiles[0].Status == app.Online && !tt.HasText("短信验证码")
	})

	if len(gotPoints) != 2 || gotCode != "654321" {
		t.Fatalf("验证回答不匹配：points=%v, code=%q", gotPoints, gotCode)
	}
	if !tt.HasText("接入点「办公网」已连接") {
		t.Fatalf("未展示连接成功 toast：%v", tt.Texts())
	}

	assertCleanUI(t, tt)
}

func TestQuitConfirmationAndThemeSwitching(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	ctrl := &workspace.Controller{}
	quitConfirmed := false

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{
		Controller: ctrl,
		OnConfirmQuit: func() {
			quitConfirmed = true
		},
	}), 1080, 700)
	defer tt.Close()

	// Switch Dark and Light mode
	tt.SetDark(true)
	tt.Frame()
	if img := tt.Image(); img == nil || img.Bounds().Dx() == 0 {
		t.Fatal("深色模式渲染失败")
	}
	tt.SetDark(false)
	tt.Frame()
	if img := tt.Image(); img == nil || img.Bounds().Dx() == 0 {
		t.Fatal("浅色模式渲染失败")
	}

	// RequestQuit -> Cancel
	ctrl.RequestQuit()
	waitUntil(t, tt, "quit modal opened", func() bool {
		return tt.HasText("确认退出 nelan？")
	})
	if err := tt.Click("取消"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)
	if tt.HasText("确认退出 nelan？") || quitConfirmed {
		t.Fatalf("取消退出后弹窗未关闭或误触发退出")
	}

	// RequestQuit -> Confirm
	ctrl.RequestQuit()
	waitUntil(t, tt, "quit modal reopened", func() bool {
		return tt.HasText("确认退出 nelan？")
	})
	if err := tt.Click("确认退出"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)
	if !quitConfirmed {
		t.Fatal("点击确认退出未触发 OnConfirmQuit")
	}

	assertCleanUI(t, tt)
}

func TestQuitModalHeaderIconAndActions(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(_ context.Context, _ vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return &fakeSession{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	if err := service.SaveProfile(store.Profile{
		ID:       "p-online",
		Name:     "总部内网",
		Gateway:  "vpn.example.com",
		Method:   "auth/psw",
		Username: "alice",
	}); err != nil {
		t.Fatal(err)
	}
	if err := service.Connect("p-online", "pw"); err != nil {
		t.Fatal(err)
	}

	ctrl := &workspace.Controller{}
	confirmCalls := 0

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{
		Controller: ctrl,
		OnConfirmQuit: func() {
			confirmCalls++
		},
	}), 1080, 700)
	defer tt.Close()

	waitUntil(t, tt, "profile online", func() bool {
		for _, p := range service.State().Profiles {
			if p.ID == "p-online" && p.Status == app.Online {
				return true
			}
		}
		return false
	})

	ctrl.RequestQuit()
	waitUntil(t, tt, "quit modal opened with online badge", func() bool {
		return tt.HasText("确认退出 nelan？") && tt.HasText("当前有 1 个接入点在线")
	})
	tt.Advance(300 * time.Millisecond)

	modalInfo, ok := tt.AccessByRole(ui.RoleDialog, "确认退出 nelan？")
	if !ok {
		t.Fatalf("未找到退出确认弹窗：%v", tt.Texts())
	}
	modalRect := modalInfo.Bounds
	if modalRect.W < 400 || modalRect.W > 460 {
		t.Fatalf("退出弹窗宽度异常：bounds=%+v", modalRect)
	}

	iconRect, ok := tt.Find("modal-quit-icon")
	if !ok {
		t.Fatalf("未找到 modal-quit-icon：%v", tt.Texts())
	}
	if math.Abs(float64(iconRect.W-36)) > 0.5 || math.Abs(float64(iconRect.H-36)) > 0.5 {
		t.Fatalf("modal-quit-icon 尺寸应为 36x36，实际为 %+v", iconRect)
	}

	titleInfo, ok := tt.AccessByRole(ui.RoleText, "确认退出 nelan？")
	if !ok {
		t.Fatal("未找到弹窗标题文本")
	}
	bodyInfo, ok := tt.AccessByRole(ui.RoleText, "退出后将断开所有已连接的接入点，并停止统一入口代理与 TUN 隧道。")
	if !ok {
		t.Fatal("未找到弹窗正文文本")
	}
	badgeRect, ok := tt.Find("当前有 1 个接入点在线")
	if !ok {
		t.Fatal("未找到在线接入点警告徽章")
	}

	insideModal := func(r ui.Rect) bool {
		return r.X >= modalRect.X && r.Y >= modalRect.Y &&
			r.X+r.W <= modalRect.X+modalRect.W && r.Y+r.H <= modalRect.Y+modalRect.H
	}
	if !insideModal(iconRect) || !insideModal(titleInfo.Bounds) || !insideModal(bodyInfo.Bounds) || !insideModal(badgeRect) {
		t.Fatalf("弹窗头部元素越界：modal=%+v icon=%+v title=%+v body=%+v badge=%+v",
			modalRect, iconRect, titleInfo.Bounds, bodyInfo.Bounds, badgeRect)
	}

	// Icon tile anchored at top-left of modal content (padding=22).
	if math.Abs(float64(iconRect.X-(modalRect.X+22))) > 1.5 || math.Abs(float64(iconRect.Y-(modalRect.Y+22))) > 1.5 {
		t.Fatalf("modal-quit-icon 未对齐弹窗左上内边距：icon=%+v modal=%+v", iconRect, modalRect)
	}
	// Title/body/badge column sits to the right of the 36x36 icon tile and is top-aligned with it.
	if titleInfo.Bounds.X <= iconRect.X+iconRect.W {
		t.Fatalf("弹窗标题应位于图标右侧：icon=%+v title=%+v", iconRect, titleInfo.Bounds)
	}
	if math.Abs(float64(titleInfo.Bounds.Y-iconRect.Y)) > 4 {
		t.Fatalf("弹窗标题应与图标顶部对齐：icon=%+v title=%+v", iconRect, titleInfo.Bounds)
	}
	if math.Abs(float64(bodyInfo.Bounds.X-titleInfo.Bounds.X)) > 1.5 || bodyInfo.Bounds.Y < titleInfo.Bounds.Y+titleInfo.Bounds.H {
		t.Fatalf("弹窗正文应与标题左对齐并位于标题下方：title=%+v body=%+v", titleInfo.Bounds, bodyInfo.Bounds)
	}
	// StatusBadge has 1px border + 8px left padding + 7px dot + 5px gap = 21px before the text node.
	if math.Abs(float64((badgeRect.X-21)-bodyInfo.Bounds.X)) > 1.5 || badgeRect.Y < bodyInfo.Bounds.Y+bodyInfo.Bounds.H {
		t.Fatalf("在线状态徽章应与正文左对齐并位于正文下方：body=%+v badgeText=%+v", bodyInfo.Bounds, badgeRect)
	}

	// Verify soft danger background tint and centered IconLogOut ink inside modal-quit-icon.
	img := tt.Image()
	bgPx := img.RGBAAt(int(iconRect.X)+5, int(iconRect.Y)+5)
	if int(bgPx.R)-int(bgPx.G) < 12 || int(bgPx.R)-int(bgPx.B) < 12 {
		t.Fatalf("modal-quit-icon 背景缺少柔和危险底色：pixel=%+v", bgPx)
	}
	absDiff := func(a, b uint8) int {
		if a > b {
			return int(a - b)
		}
		return int(b - a)
	}
	minInkX, maxInkX := int(iconRect.X+iconRect.W), int(iconRect.X)
	minInkY, maxInkY := int(iconRect.Y+iconRect.H), int(iconRect.Y)
	inkCount := 0
	for y := int(iconRect.Y) + 3; y < int(iconRect.Y+iconRect.H)-3; y++ {
		for x := int(iconRect.X) + 3; x < int(iconRect.X+iconRect.W)-3; x++ {
			px := img.RGBAAt(x, y)
			if absDiff(px.R, bgPx.R)+absDiff(px.G, bgPx.G)+absDiff(px.B, bgPx.B) > 40 {
				inkCount++
				if x < minInkX {
					minInkX = x
				}
				if x > maxInkX {
					maxInkX = x
				}
				if y < minInkY {
					minInkY = y
				}
				if y > maxInkY {
					maxInkY = y
				}
			}
		}
	}
	if inkCount < 30 {
		t.Fatalf("modal-quit-icon 内未检测到足够的图标像素：inkCount=%d bg=%+v", inkCount, bgPx)
	}
	leftMargin := float64(minInkX) - float64(iconRect.X)
	rightMargin := float64(iconRect.X+iconRect.W) - float64(maxInkX+1)
	topMargin := float64(minInkY) - float64(iconRect.Y)
	bottomMargin := float64(iconRect.Y+iconRect.H) - float64(maxInkY+1)
	if math.Abs(leftMargin-rightMargin) > 2.5 || math.Abs(topMargin-bottomMargin) > 2.5 {
		t.Fatalf("modal-quit-icon 图标像素未居中：margins=(L=%.1f R=%.1f T=%.1f B=%.1f) icon=%+v",
			leftMargin, rightMargin, topMargin, bottomMargin, iconRect)
	}

	t.Logf("modal=%+v icon=%+v title=%+v body=%+v badge=%+v inkMargins=(L=%.1f R=%.1f T=%.1f B=%.1f) bg=%+v",
		modalRect, iconRect, titleInfo.Bounds, bodyInfo.Bounds, badgeRect,
		leftMargin, rightMargin, topMargin, bottomMargin, bgPx)

	// Clicking "取消" closes modal without invoking OnConfirmQuit.
	if err := tt.Click("取消"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)
	if tt.HasText("确认退出 nelan？") || confirmCalls != 0 {
		t.Fatalf("点击取消后弹窗未关闭或误触发 OnConfirmQuit：confirmCalls=%d", confirmCalls)
	}

	// Reopen and click "确认退出" -> closes modal and invokes OnConfirmQuit once.
	ctrl.RequestQuit()
	waitUntil(t, tt, "quit modal reopened", func() bool {
		return tt.HasText("确认退出 nelan？")
	})
	tt.Advance(240 * time.Millisecond)
	if err := tt.Click("确认退出"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)
	if tt.HasText("确认退出 nelan？") || confirmCalls != 1 {
		t.Fatalf("点击确认退出后弹窗未关闭或未触发 OnConfirmQuit：confirmCalls=%d", confirmCalls)
	}

	assertCleanUI(t, tt)
}

func TestShortcutsAppsFilterLogsFilterAndWorstCase(t *testing.T) {
	secrets := newMemSecrets()

	// Build 120 apps for stress & virtualization verification.
	resources := make([]routing.Resource, 0, 120)
	for i := 1; i <= 120; i++ {
		appID := fmt.Sprintf("app-%03d", i)
		appName := fmt.Sprintf("企业核心业务应用服务平台-%03d", i)
		domain := fmt.Sprintf("svc-%03d.internal.corp.example.com", i)
		if i == 1 {
			appName = "OA 门户核心系统"
			domain = "oa-portal.corp.example.com"
		}
		resources = append(resources, routing.Resource{
			AppID:     appID,
			AppName:   appName,
			Domain:    domain,
			FirstPort: 443,
			LastPort:  443,
			Protocol:  "tcp",
		})
	}

	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), secrets, func(_ context.Context, _ vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return &fakeSession{resources: resources}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	longName := "超长接入点名称测试-华东零信任核心办公接入网关节点-生产环境集群-01"
	longGW := "enterprise-zero-trust-gateway-east-01.corp.example.com:8443"
	if err := service.SaveProfileWithPassword(store.Profile{
		ID:        "p-long",
		Name:      longName,
		Gateway:   longGW,
		Method:    "auth/psw",
		Username:  "super.long.username@corp.example.com",
		Remember:  true,
		AutoLogin: true,
	}, "pw1"); err != nil {
		t.Fatal(err)
	}
	if err := service.SaveProfileWithPassword(store.Profile{
		ID:       "p-backup",
		Name:     "备援节点",
		Gateway:  "vpn-dr.corp.example.com",
		Method:   "auth/psw",
		Username: "alice",
		Remember: true,
	}, "pw2"); err != nil {
		t.Fatal(err)
	}

	// Populate 500 logs across INFO / WARN / ERROR.
	for i := 1; i <= 496; i++ {
		service.Logf(app.LogInfo, "健康检查流水日志 #%03d: 连接通道稳定", i)
	}
	service.Log(app.LogWarn, "告警事件: 备用链路延迟升高至 210ms")
	service.Log(app.LogWarn, "告警事件: DNS 缓存命中超时")
	service.Log(app.LogError, "严重错误: TUN 网卡初始化失败 (errno=5)")
	service.Log(app.LogError, "严重错误: 网关心跳握手被重置")

	// Render directly at minimum window size 840x560 (break-ui stress check).
	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 840, 560)
	defer tt.Close()

	// Verify long profile buttons remain unclipped inside 840x560 viewport.
	loginRect, ok := tt.Find("登录 " + longName)
	if !ok || loginRect.W <= 0 || loginRect.X+loginRect.W > 840 {
		t.Fatalf("窄窗口下长名称卡片登录按钮被裁剪或越界: ok=%v rect=%+v", ok, loginRect)
	}

	// Connect both profiles individually (Home header no longer has "全部连接").
	if tt.HasText("全部连接") {
		t.Fatalf("首页不应展示「全部连接」按钮：%v", tt.Texts())
	}
	if err := tt.Click("登录 " + longName); err != nil {
		t.Fatalf("点击登录长名称节点失败：%v", err)
	}
	waitUntil(t, tt, "first profile connected", func() bool {
		return tt.HasText("1 / 2 在线")
	})
	tt.Advance(4200 * time.Millisecond) // Dismiss toast before clicking lower card at 840x560
	tt.Scroll(ui.Point{X: 500, Y: 400}, 0, 120)
	tt.Frame()
	if err := tt.Click("登录 备援节点"); err != nil {
		t.Fatalf("点击登录备援节点失败：%v", err)
	}
	waitUntil(t, tt, "all profiles connected", func() bool {
		return tt.HasText("2 / 2 在线") && !tt.HasText("在线运行")
	})

	// Ctrl+B toggles sidebar collapse & expand.
	tt.Key(ui.Cmd, ui.KeyB)
	tt.Advance(240 * time.Millisecond)
	if wm, ok := tt.AccessNamed("nelan"); !ok || !wm.Offscreen || wm.Bounds.W != 0 {
		t.Fatalf("Ctrl+B 应折叠侧边栏并裁剪隐藏 nelan：ok=%v info=%+v", ok, wm)
	}
	tt.Key(ui.Cmd, ui.KeyB)
	tt.Advance(240 * time.Millisecond)
	if wm, ok := tt.AccessNamed("nelan"); !ok || wm.Offscreen || wm.Bounds.W <= 0 {
		t.Fatalf("再次按 Ctrl+B 应展开侧边栏：ok=%v info=%+v", ok, wm)
	}
	if toggleBtn, ok := tt.AccessByRole(ui.RoleButton, "收起侧边栏"); !ok || toggleBtn.Offscreen {
		t.Fatalf("再次按 Ctrl+B 应恢复「收起侧边栏」按钮：ok=%v info=%+v", ok, toggleBtn)
	}

	// Ctrl+N opens Add Profile modal, Escape closes it.
	tt.Key(ui.Cmd, ui.KeyN)
	tt.Advance(240 * time.Millisecond)
	if !tt.HasText("保存接入点") {
		t.Fatalf("Ctrl+N 应打开添加接入点弹窗：%v", tt.Texts())
	}
	tt.Key(0, ui.KeyEscape)
	tt.Advance(240 * time.Millisecond)
	if tt.HasText("保存接入点") {
		t.Fatalf("Escape 应关闭添加接入点弹窗：%v", tt.Texts())
	}

	// Ctrl+2 -> Apps page (120 virtualized apps), Ctrl+F focuses search, filter pills & batch actions.
	tt.Key(ui.Cmd, ui.Key2)
	tt.Frame()
	if !tt.HasText("已启用 120 / 120") {
		t.Fatalf("应用页面应显示 已启用 120 / 120：%v", tt.Texts())
	}

	// Atomic disable all, then enable all.
	if err := tt.Click("全部停用"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "all 120 apps disabled", func() bool {
		return tt.HasText("已启用 0 / 120")
	})
	if err := tt.Click("全部启用"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "all 120 apps enabled", func() bool {
		return tt.HasText("已启用 120 / 120")
	})

	// Disable app-001 so we can test 已停用 filter.
	if err := service.SetEnabled("p-long", "app-001", false); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "app-001 disabled", func() bool {
		return tt.HasText("已启用 119 / 120")
	})

	if err := tt.Click("已停用"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("OA 门户核心系统") {
		t.Fatalf("筛选「已停用」后应展示 OA 门户核心系统：%v", tt.Texts())
	}
	if err := tt.Click("全部"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()

	// Ctrl+F focuses app search input -> filter by keyword.
	tt.Key(ui.Cmd, ui.KeyF)
	tt.Type("oa-portal")
	tt.Frame()
	if !tt.HasText("OA 门户核心系统") || tt.HasText("企业核心业务应用服务平台-002") {
		t.Fatalf("应用关键字搜索结果不正确：%v", tt.Texts())
	}

	// Ctrl+3 -> Override page.
	tt.Key(ui.Cmd, ui.Key3)
	tt.Frame()
	if !tt.HasText("YAML 覆写") || !tt.HasText("复制覆写") {
		t.Fatalf("Ctrl+3 未切换到覆写页面：%v", tt.Texts())
	}

	// Ctrl+4 -> Logs page (500+ virtualized logs), level filter & Ctrl+F keyword search.
	tt.Key(ui.Cmd, ui.Key4)
	tt.Frame()
	totalLogs := len(service.Logs().Entries())
	if totalLogs < 500 || !tt.HasText(fmt.Sprintf("%d 条", totalLogs)) {
		t.Fatalf("日志页面应显示 %d 条：%v", totalLogs, tt.Texts())
	}
	if err := tt.Click("ERROR"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText(fmt.Sprintf("2 / %d 条", totalLogs)) || !tt.HasText("TUN 网卡初始化失败") {
		t.Fatalf("ERROR 级别筛选结果不正确：%v", tt.Texts())
	}
	tt.Key(ui.Cmd, ui.KeyF)
	tt.Type("心跳握手")
	tt.Frame()
	if !tt.HasText(fmt.Sprintf("1 / %d 条", totalLogs)) || !tt.HasText("网关心跳握手被重置") {
		t.Fatalf("日志 Ctrl+F 搜索结果不正确：%v", tt.Texts())
	}

	// Ctrl+5 -> Settings page, Ctrl+1 -> Home page & DisconnectAll.
	tt.Key(ui.Cmd, ui.Key5)
	tt.Frame()
	if !tt.HasText("网络与代理") {
		t.Fatalf("Ctrl+5 未切换到设置页面：%v", tt.Texts())
	}
	tt.Key(ui.Cmd, ui.Key1)
	tt.Advance(4200 * time.Millisecond) // Let earlier stacked toasts auto-dismiss at 840x560
	tt.Scroll(ui.Point{X: 500, Y: 400}, 0, -200)
	tt.Frame()
	if err := tt.Click("断开 " + longName); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "first profile disconnected", func() bool {
		return tt.HasText("1 / 2 在线")
	})
	tt.Scroll(ui.Point{X: 500, Y: 400}, 0, 120)
	tt.Frame()
	if err := tt.Click("断开 备援节点"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "all profiles disconnected", func() bool {
		return tt.HasText("0 / 2 在线") && !tt.HasText("0 活跃连接") && !tt.HasText("↑ 0 B") && !tt.HasText("↓ 0 B") && !tt.HasText("待机")
	})

	assertCleanUI(t, tt)
}

func TestOverridePageAndRouteTester(t *testing.T) {
	secrets := newMemSecrets()
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), secrets, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		if strings.Contains(settings.Gateway, "office.example.com") {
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
						AppID:     "app-cidr",
						AppName:   "办公内网网段",
						First:     netip.MustParseAddr("10.30.0.0"),
						Last:      netip.MustParseAddr("10.30.0.255"),
						FirstPort: 443,
						LastPort:  443,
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
					{
						AppID:     "app-shared",
						AppName:   "统一认证平台",
						Domain:    "shared.corp.example.com",
						FirstPort: 443,
						LastPort:  443,
						Protocol:  "tcp",
					},
				},
			}, nil
		}
		return &fakeSession{
			resources: []routing.Resource{
				{
					AppID:     "app-shared-dev",
					AppName:   "研发统一认证",
					Domain:    "shared.corp.example.com",
					FirstPort: 443,
					LastPort:  443,
					Protocol:  "tcp",
				},
			},
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	_ = service.SaveProfileWithPassword(store.Profile{
		ID:       "p-office",
		Name:     "办公网",
		Gateway:  "office.example.com",
		Method:   "auth/psw",
		Username: "alice",
		Remember: true,
	}, "pw1")
	_ = service.SaveProfileWithPassword(store.Profile{
		ID:       "p-dev",
		Name:     "研发网",
		Gateway:  "dev.example.com",
		Method:   "auth/psw",
		Username: "bob",
		Remember: true,
	}, "pw2")

	if err := service.Connect("p-office", ""); err != nil {
		t.Fatal(err)
	}
	if err := service.Connect("p-dev", ""); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := service.State()
		if len(st.Profiles) == 2 && st.Profiles[0].Status == app.Online && st.Profiles[1].Status == app.Online {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := service.SetEnabled("p-office", "app-ssh", false); err != nil {
		t.Fatal(err)
	}

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
	defer tt.Close()

	// Switch to Override page via Ctrl+3
	tt.Key(ui.Cmd, ui.Key3)
	tt.Frame()
	if !tt.HasText("覆写") || !tt.HasText("JS 脚本") || !tt.HasText("YAML 覆写") || !tt.HasText("2 域名 · 1 CIDR") {
		t.Fatalf("覆写页面初始渲染不正确：%v", tt.Texts())
	}
	if !tt.HasText("function main(config) {") {
		t.Fatalf("覆写页面应默认显示 JS 脚本：%v", tt.Texts())
	}

	// Switch to YAML tab for YAML-specific checks.
	if err := tt.Click("YAML 覆写"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)
	tt.Frame()
	if !tt.HasText("'IP-CIDR,10.30.0.0/24,nelan,no-resolve'") {
		t.Fatalf("YAML 默认应包含 no-resolve CIDR 规则：%v", tt.Texts())
	}

	// Toggle no-resolve OFF -> rule loses ,no-resolve
	if err := tt.Click("no-resolve"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("'IP-CIDR,10.30.0.0/24,nelan'") || tt.HasText(",no-resolve") {
		t.Fatalf("关闭 no-resolve 后规则未更新：%v", tt.Texts())
	}
	if err := tt.Click("no-resolve"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()

	// Change proxy node name
	if err := tt.Click("代理节点名称"); err != nil {
		t.Fatal(err)
	}
	tt.Key(ui.Cmd, ui.KeyA)
	tt.Type("CorpProxy")
	tt.Frame()
	if !tt.HasText("'DOMAIN,gitlab.corp.example.com,CorpProxy'") {
		t.Fatalf("修改代理名称后 YAML 规则未更新：%v", tt.Texts())
	}

	// Switch to JS 脚本 tab
	if err := tt.Click("JS 脚本"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)
	if !tt.HasText("function main(config) {") || !tt.HasText(`"DOMAIN,gitlab.corp.example.com,CorpProxy",`) {
		t.Fatalf("JS 覆写脚本内容不正确：%v", tt.Texts())
	}

	// Switch to 规则集 tab
	if err := tt.Click("规则集"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)
	if !tt.HasText("payload:") || !tt.HasText("'DOMAIN,gitlab.corp.example.com'") {
		t.Fatalf("规则集内容不正确：%v", tt.Texts())
	}

	// Click 复制覆写 -> copies to clipboard, morphs to 已复制, fires toast, restores after 1.5s
	if err := tt.Click("复制覆写"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(50 * time.Millisecond)
	clip := tt.Clipboard()
	if !strings.Contains(clip, "payload:") || !strings.Contains(clip, "'DOMAIN,gitlab.corp.example.com'") {
		t.Fatalf("复制的规则集内容不正确：%q", clip)
	}
	if !tt.HasText("已复制") || !tt.HasText("已复制 Rule-Provider 规则集") {
		t.Fatalf("复制后未展示 morph 或成功 toast：%v", tt.Texts())
	}
	tt.Advance(1600 * time.Millisecond)
	if !tt.HasText("复制覆写") {
		t.Fatalf("1.5s 后复制按钮未恢复：%v", tt.Texts())
	}
	tt.Advance(3000 * time.Millisecond) // Let copy toast auto-dismiss before clicking bottom-right 测试路由

	// Route Tester: Ctrl+F focuses input -> matched case
	tt.Key(ui.Cmd, ui.KeyF)
	tt.Type("gitlab.corp.example.com")
	if err := tt.Click("测试路由"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("已命中") || !tt.HasText("办公网 · 内部 GitLab · gitlab.corp.example.com · 443 tcp") {
		t.Fatalf("路由测试 matched 结果不正确：%v", tt.Texts())
	}

	// Route Tester: disabled case + 立即启用 -> becomes matched
	if err := tt.Click("路由测试目标"); err != nil {
		t.Fatal(err)
	}
	tt.Key(ui.Cmd, ui.KeyA)
	tt.Type("10.20.0.10:22")
	if err := tt.Click("测试路由"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("应用已停用") || !tt.HasText("立即启用") {
		t.Fatalf("路由测试 disabled 结果不正确：%v", tt.Texts())
	}
	if err := tt.Click("立即启用"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "disabled app re-enabled and route matched", func() bool {
		return tt.HasText("已命中") && tt.HasText("跳板机 SSH")
	})

	// Route Tester: unmatched case (click input first so pointer leaves bottom-right toast, allowing auto-dismiss)
	if err := tt.Click("路由测试目标"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(4500 * time.Millisecond)
	tt.Key(ui.Cmd, ui.KeyA)
	tt.Type("unknown.public.com")
	if err := tt.Click("测试路由"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("未匹配") {
		t.Fatalf("路由测试 unmatched 结果不正确：%v", tt.Texts())
	}

	// Route Tester: conflict case -> pin choice -> delete choice
	if err := tt.Click("路由测试目标"); err != nil {
		t.Fatal(err)
	}
	tt.Key(ui.Cmd, ui.KeyA)
	tt.Type("shared.corp.example.com")
	if err := tt.Click("测试路由"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("路由冲突") {
		t.Fatalf("路由测试 conflict 结果不正确：%v", tt.Texts())
	}
	if err := tt.Click("固定归属到 研发网"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "choice pinned and route matched", func() bool {
		return tt.HasText("已命中") && tt.HasText("shared.corp.example.com:443 → 研发网 ×")
	})

	// 成功提示 toast 自动消失需 4 秒且可能遮挡胶囊，胶囊入场折叠过渡也未完成；
	// 先按虚拟时钟推过 toast 生命周期并等过渡动画结束，再点击。
	tt.Advance(4200 * time.Millisecond)
	waitUntil(t, tt, "过渡动画结束", func() bool { return !tt.Animating() })

	// Delete saved choice via pill
	if err := tt.Click("移除路由归属 shared.corp.example.com:443"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "choice deleted and conflict restored", func() bool {
		return !tt.HasText("已固定归属：") && tt.HasText("路由冲突")
	})

	assertCleanUI(t, tt)
}

func TestPageHeadersAligned(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(_ context.Context, _ vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return &fakeSession{
			resources: []routing.Resource{
				{
					AppID:     "app-oa",
					AppName:   "OA 审批系统",
					Domain:    "oa.example.com",
					FirstPort: 443,
					LastPort:  443,
					Protocol:  "tcp",
				},
			},
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	_ = service.SaveProfile(store.Profile{
		ID:       "p-office",
		Name:     "办公网",
		Gateway:  "office.example.com",
		Method:   "auth/psw",
		Username: "u1",
	})
	if err := service.Connect("p-office", "pw"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st := service.State(); len(st.Profiles) > 0 && st.Profiles[0].Status == app.Online {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
	defer tt.Close()

	assertAlignedMode := func(mode string, wantSidebarY float32) {
		t.Helper()
		sb, ok := tt.Find("sidebar")
		if !ok || sb.Y != wantSidebarY {
			t.Fatalf("%s 下 sidebar.Y = %v (ok=%v), want %.1f", mode, sb.Y, ok, wantSidebarY)
		}
		mainCard, ok := tt.Find("main-card")
		if !ok || mainCard.Y != wantSidebarY {
			t.Fatalf("%s 下 main-card.Y = %v (ok=%v), want %.1f", mode, mainCard.Y, ok, wantSidebarY)
		}
		if _, hasHeader := tt.Find("page-header"); hasHeader {
			t.Fatalf("%s 下不应再存在 page-header", mode)
		}
		if _, hasTitle := tt.Find("page-title"); hasTitle {
			t.Fatalf("%s 下不应再存在 page-title", mode)
		}
		t.Logf("%s: sidebar=%+v main-card=%+v", mode, sb, mainCard)
	}

	// 1. Fullscreen / default headless TitleBar{} (Height=0): titlebar collapses cleanly to 12px outer margin.
	assertAlignedMode("Fullscreen(initial)", 12)
	if !tt.DragRegionAt(ui.Point{X: 500, Y: 6}) || !tt.DragRegionAt(ui.Point{X: 100, Y: 38}) {
		t.Fatal("全屏顶部边距与侧边栏品牌区应支持拖拽窗口")
	}

	// 2. Windowed Windows TitleBarHeight=32 inset titlebar (Right=138 for caption buttons).
	tt.SetTitleBar(ui.TitleBar{Height: 32, Right: 138, Bottom: 32})
	tt.Frame()
	assertAlignedMode("Windowed-Windows(32px)", 32)
	if !tt.DragRegionAt(ui.Point{X: 500, Y: 16}) || !tt.DragRegionAt(ui.Point{X: 100, Y: 58}) {
		t.Fatal("Windows 32px 标题栏条带及侧边栏品牌拖拽区域未生效")
	}

	pages := []struct {
		nav      string
		controls []string
	}{
		{nav: "首页", controls: []string{"添加接入点"}},
		{nav: "应用", controls: []string{"全部启用", "全部停用"}},
		{nav: "覆写", controls: []string{"复制覆写"}},
		{nav: "日志", controls: []string{"清空"}},
		{nav: "设置", controls: []string{"监听地址", "统一入口端口"}},
	}

	verifyPagesAt := func(w, h float32) {
		t.Helper()
		for _, pg := range pages {
			if err := tt.Click(pg.nav); err != nil {
				t.Fatalf("%.0fx%.0f 切换到 %s 失败: %v", w, h, pg.nav, err)
			}
			tt.Frame()
			if _, hasHeader := tt.Find("page-header"); hasHeader {
				t.Fatalf("%.0fx%.0f 页面 %s 不应存在 page-header", w, h, pg.nav)
			}
			if _, hasTitle := tt.Find("page-title"); hasTitle {
				t.Fatalf("%.0fx%.0f 页面 %s 不应存在 page-title", w, h, pg.nav)
			}
			mainCard, ok := tt.Find("main-card")
			if !ok {
				t.Fatalf("%.0fx%.0f 页面 %s 未找到 main-card", w, h, pg.nav)
			}
			checkCtrl := func(ctrl string) {
				t.Helper()
				r, ok := tt.Find(ctrl)
				if !ok || r.W <= 0 || r.H <= 0 {
					t.Fatalf("%.0fx%.0f 页面 %s 未找到或隐藏了控件 %q: ok=%v rect=%+v", w, h, pg.nav, ctrl, ok, r)
				}
				if r.Y < 32 {
					t.Fatalf("%.0fx%.0f 页面 %s 控件 %q 顶边 %.1f 侵入 Windows 32px 标题栏控件区", w, h, pg.nav, ctrl, r.Y)
				}
				if r.X < mainCard.X || r.Y < mainCard.Y || r.X+r.W > mainCard.X+mainCard.W || r.Y+r.H > mainCard.Y+mainCard.H {
					t.Fatalf("%.0fx%.0f 页面 %s 控件 %q 越出 main-card (%+v): rect=%+v", w, h, pg.nav, ctrl, mainCard, r)
				}
				t.Logf("%.0fx%.0f page %s control %q bounds=(%.1f, %.1f, %.1fx%.1f)",
					w, h, pg.nav, ctrl, r.X, r.Y, r.W, r.H)
			}
			for _, ctrl := range pg.controls {
				checkCtrl(ctrl)
			}
			if pg.nav == "设置" {
				if r, ok := tt.Find("检查更新"); !ok || r.Y+r.H > mainCard.Y+mainCard.H {
					tt.Scroll(ui.Point{X: mainCard.X + mainCard.W/2, Y: mainCard.Y + mainCard.H/2}, 0, 500)
					tt.Frame()
				}
				checkCtrl("检查更新")
			}
		}
	}

	verifyPagesAt(1080, 700)

	// Verify minimum window width 840x560 keeps all relocated controls below 32px Windows strip and inside FloatingMainCard.
	tt.Resize(840, 560)
	verifyPagesAt(840, 560)

	// 3. Windowed macOS traffic lights (Height=32, Left=68, Bottom=22): slim 32px bar across full width, aligned at Y=32.
	tt.Resize(1080, 700)
	tt.SetTitleBar(ui.TitleBar{Height: 32, Left: 68, Bottom: 22})
	tt.Frame()
	assertAlignedMode("Windowed-macOS(32px)", 32)
	if err := tt.Click("首页"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if addBtn, ok := tt.Find("添加接入点"); !ok || math.Abs(float64((addBtn.X+addBtn.W)-(1080-12-1-24))) > 1 {
		t.Fatalf("macOS TitleBar 下添加接入点按钮右侧应与卡片内边距对齐 (1043): ok=%v rect=%+v", ok, addBtn)
	}

	// 4. Transition back to Fullscreen (TitleBar{} zero): collapses cleanly from 32px to 12px while staying aligned.
	tt.SetTitleBar(ui.TitleBar{})
	tt.Frame()
	assertAlignedMode("Fullscreen(re-entered)", 12)

	assertCleanUI(t, tt)
}

func TestSidebarCollapseSharedElementTransition(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
	defer tt.Close()

	targets := []string{
		"sidebar-logo-image",
		"nav-home-icon",
		"nav-apps-icon",
		"nav-override-icon",
		"nav-logs-icon",
		"sidebar-toggle-icon",
		"nav-settings-icon",
	}

	capture := func() map[string]ui.Rect {
		out := make(map[string]ui.Rect, len(targets))
		for _, name := range targets {
			r, ok := tt.Find(name)
			if !ok {
				t.Fatalf("未找到元素 %q", name)
			}
			out[name] = r
		}
		return out
	}

	assertStationary := func(phase string, base, cur map[string]ui.Rect) {
		t.Helper()
		for _, name := range targets {
			b, c := base[name], cur[name]
			if c.X != b.X || c.Y != b.Y || c.W != b.W || c.H != b.H {
				t.Fatalf("%s 阶段 %q 发生位移或缩放: got=%+v want=%+v", phase, name, c, b)
			}
		}
	}

	expanded := capture()
	sbExpanded, ok := tt.Find("sidebar")
	if !ok || sbExpanded.W != 212 {
		t.Fatalf("展开状态 sidebar 宽度 = %v (ok=%v), want 212", sbExpanded.W, ok)
	}

	// Verify sidebar-toggle sits directly above nav-settings at the bottom of the sidebar.
	toggleRect, ok := tt.Find("收起侧边栏")
	if !ok {
		t.Fatal("未找到「收起侧边栏」按钮")
	}
	settingsRect, ok := tt.Find("设置")
	if !ok {
		t.Fatal("未找到「设置」导航项")
	}
	if toggleRect.Y+toggleRect.H >= settingsRect.Y || toggleRect.X != settingsRect.X {
		t.Fatalf("sidebar-toggle 应紧贴位于 nav-settings 正上方且同 X: toggle=%+v settings=%+v", toggleRect, settingsRect)
	}
	t.Logf("expanded sidebar=%.1f logo=(%.1f,%.1f) nav-home-icon=(%.1f,%.1f) toggle-icon=(%.1f,%.1f) toggle=(%.1f,%.1f,%.1fx%.1f) settings=(%.1f,%.1f,%.1fx%.1f)",
		sbExpanded.W,
		expanded["sidebar-logo-image"].X, expanded["sidebar-logo-image"].Y,
		expanded["nav-home-icon"].X, expanded["nav-home-icon"].Y,
		expanded["sidebar-toggle-icon"].X, expanded["sidebar-toggle-icon"].Y,
		toggleRect.X, toggleRect.Y, toggleRect.W, toggleRect.H,
		settingsRect.X, settingsRect.Y, settingsRect.W, settingsRect.H)

	// Collapse via bottom toggle button.
	if err := tt.Click("收起侧边栏"); err != nil {
		t.Fatal(err)
	}

	// Mid-transition (~100ms into 200ms transition).
	tt.Advance(100 * time.Millisecond)
	mid := capture()
	sbMid, _ := tt.Find("sidebar")
	if sbMid.W >= 212 || sbMid.W <= 68 {
		t.Fatalf("过渡中 sidebar 宽度应介于 68..212，实际=%v", sbMid.W)
	}
	assertStationary("mid-collapse(100ms)", expanded, mid)

	// Settled collapsed state (350ms total).
	tt.Advance(250 * time.Millisecond)
	collapsed := capture()
	sbCollapsed, _ := tt.Find("sidebar")
	if sbCollapsed.W != 68 {
		t.Fatalf("折叠状态 sidebar 宽度 = %v, want 68", sbCollapsed.W)
	}
	assertStationary("collapsed(350ms)", expanded, collapsed)

	// Pill shrinks cleanly to 44px width when collapsed.
	homePill, ok := tt.Find("首页")
	if !ok || homePill.W != 44 {
		t.Fatalf("折叠状态 nav-home 胶囊宽度 = %v (ok=%v), want 44", homePill.W, ok)
	}

	// Clicking logo while collapsed must NOT expand the sidebar.
	logoRect, ok := tt.Find("sidebar-logo")
	if !ok {
		t.Fatal("折叠状态下未找到 sidebar-logo")
	}
	tt.ClickAt(logoRect.Center())
	tt.Advance(250 * time.Millisecond)
	if sbStillCollapsed, _ := tt.Find("sidebar"); sbStillCollapsed.W != 68 {
		t.Fatalf("折叠状态下点击 sidebar-logo 不应展开侧边栏: width=%v, want 68", sbStillCollapsed.W)
	}

	// Bottom toggle button switches to enabled "展开侧边栏"; wordmark is clipped offscreen.
	toggleInfo, ok := tt.AccessByRole(ui.RoleButton, "展开侧边栏")
	if !ok || toggleInfo.Disabled {
		t.Fatalf("折叠状态下底部切换按钮应处于可用「展开侧边栏」状态: ok=%v info=%+v", ok, toggleInfo)
	}
	if wm, ok := tt.AccessNamed("nelan"); !ok || !wm.Offscreen || wm.Bounds.W != 0 {
		t.Fatalf("折叠状态 wordmark 应被裁剪不可见: ok=%v info=%+v", ok, wm)
	}

	// Click bottom toggle item to expand back to 212px without moving icons/logo/toggle-icon.
	if err := tt.Click("展开侧边栏"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(100 * time.Millisecond)
	assertStationary("mid-expand(100ms)", expanded, capture())

	tt.Advance(250 * time.Millisecond)
	sbReexpanded, _ := tt.Find("sidebar")
	if sbReexpanded.W != 212 {
		t.Fatalf("重新展开后 sidebar 宽度 = %v, want 212", sbReexpanded.W)
	}
	assertStationary("re-expanded(350ms)", expanded, capture())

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

func TestControlHeightsUnifiedInPages(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
	defer tt.Close()

	// Override page: Select, TextField, and Button must share canonical SizeMD height (36px).
	if err := tt.Click("覆写"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()

	for _, name := range []string{"接入点范围", "代理节点名称", "路由测试目标", "测试路由", "复制覆写"} {
		r, ok := tt.Find(name)
		if !ok {
			t.Fatalf("覆写页面未找到控件 %q", name)
		}
		if r.H != 36 {
			t.Fatalf("覆写页面控件 %q 高度 = %v, want 36 (bounds=%+v)", name, r.H, r)
		}
		t.Logf("override control %q height=%.1f", name, r.H)
	}

	// Logs page: search TextField uses canonical SizeSM height (32px).
	if err := tt.Click("日志"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if r, ok := tt.Find("筛选日志"); !ok || r.H != 32 {
		t.Fatalf("日志页搜索框高度 = %v (ok=%v), want 32", r.H, ok)
	}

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

func TestNonClickableCardsHaveNoHover(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(_ context.Context, _ vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return &fakeSession{
			resources: []routing.Resource{
				{
					AppID:     "app-oa",
					AppName:   "OA 审批系统",
					Domain:    "oa.example.com",
					FirstPort: 443,
					LastPort:  443,
					Protocol:  "tcp",
				},
			},
		}, nil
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
	if err := service.SaveProfile(store.Profile{
		ID:       "p-apps",
		Name:     "内网应用点",
		Gateway:  "apps.example.com",
		Method:   "auth/psw",
		Username: "bob",
	}); err != nil {
		t.Fatal(err)
	}

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
	defer tt.Close()

	assertNoCardHoverEffect := func(label string) {
		t.Helper()
		tt.MoveTo(ui.Point{X: 4, Y: 4})
		tt.Advance(240 * time.Millisecond)

		rect, ok := tt.Find(label)
		if !ok {
			t.Fatalf("未找到卡片 %q", label)
		}
		for _, forbidden := range []string{"在线运行", "待机", "运行状态", "正在连接"} {
			if tt.HasText(forbidden) {
				t.Fatalf("Hero 卡片不应渲染 %q：%v", forbidden, tt.Texts())
			}
		}

		restImg := tt.Image()

		// Hover on the card's top-padding area away from any child buttons or switches.
		hoverPt := ui.Point{X: rect.X + rect.W/2, Y: rect.Y + 4}
		tt.MoveTo(hoverPt)
		tt.Advance(240 * time.Millisecond)
		hoverImg := tt.Image()

		minX := max(0, int(rect.X))
		minY := max(0, int(rect.Y))
		maxX := min(restImg.Bounds().Max.X, int(rect.X+rect.W))
		maxY := min(restImg.Bounds().Max.Y, int(rect.Y+rect.H))
		for y := minY; y < maxY; y++ {
			for x := minX; x < maxX; x++ {
				c1 := restImg.RGBAAt(x, y)
				c2 := hoverImg.RGBAAt(x, y)
				if c1 != c2 {
					t.Fatalf("不可点击卡片 %q 在悬停时外观发生变化：pixel(%d,%d) rest=%+v hover=%+v", label, x, y, c1, c2)
				}
			}
		}
	}

	// Home: Hero card, SOCKS5 card, System Proxy card, TUN Mode card, and offline Profile card must have no hover effect.
	for _, cardLabel := range []string{
		"home-hero-card",
		"home-socks-card",
		"home-proxy-card",
		"home-tun-card",
		"profile-card-p-office",
	} {
		assertNoCardHoverEffect(cardLabel)
	}

	// Connect p-apps so Hero card glows (online) and Apps page shows app-card-app-oa, then verify neither has a hover effect.
	if err := service.Connect("p-apps", "pw"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "p-apps online", func() bool {
		for _, p := range service.State().Profiles {
			if p.ID == "p-apps" && p.Status == app.Online {
				return true
			}
		}
		return false
	})
	tt.Advance(280 * time.Millisecond)
	tt.SetReduceMotion(true)
	assertNoCardHoverEffect("home-hero-card")
	tt.SetReduceMotion(false)

	if err := tt.Click("应用"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click("内网应用点"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)
	assertNoCardHoverEffect("app-card-app-oa")

	// Override: config card and code preview card must have no hover effect.
	if err := tt.Click("覆写"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	assertNoCardHoverEffect("override-config-card")
	assertNoCardHoverEffect("override-preview-card")

	// Settings: Open-source thanks card rows must have no hover effect.
	if err := tt.Click("设置"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	tt.Scroll(ui.Point{X: 600, Y: 400}, 0, 500)
	tt.Frame()
	if err := tt.Click("致谢开源项目"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	tt.Scroll(ui.Point{X: 600, Y: 400}, 0, 500)
	tt.Frame()
	assertNoCardHoverEffect("thanks-card-MyGo")

	assertCleanUI(t, tt)
}

func TestOverridePageConfigCardAndLayout(t *testing.T) {
	secrets := newMemSecrets()
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), secrets, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		if strings.Contains(settings.Gateway, "office.example.com") {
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
						AppID:     "app-ssh",
						AppName:   "跳板机 SSH",
						Domain:    "ssh.corp.example.com",
						FirstPort: 22,
						LastPort:  22,
						Protocol:  "tcp",
					},
					{
						AppID:     "app-cidr",
						AppName:   "办公内网网段",
						First:     netip.MustParseAddr("10.30.0.0"),
						Last:      netip.MustParseAddr("10.30.0.255"),
						FirstPort: 443,
						LastPort:  443,
						Protocol:  "tcp",
					},
				},
			}, nil
		}
		return &fakeSession{
			resources: []routing.Resource{
				{
					AppID:     "app-backup",
					AppName:   "灾备控制台",
					Domain:    "backup.corp.example.com",
					FirstPort: 443,
					LastPort:  443,
					Protocol:  "tcp",
				},
			},
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	_ = service.SaveProfileWithPassword(store.Profile{
		ID:       "p-office",
		Name:     "办公网",
		Gateway:  "office.example.com",
		Method:   "auth/psw",
		Username: "alice",
		Remember: true,
	}, "pw1")
	_ = service.SaveProfileWithPassword(store.Profile{
		ID:       "p-backup",
		Name:     "灾备网",
		Gateway:  "backup.example.com",
		Method:   "auth/psw",
		Username: "bob",
		Remember: true,
	}, "pw2")

	// Connect both profiles so both have known resources, then disconnect p-backup. Also disable app-ssh.
	if err := service.Connect("p-office", ""); err != nil {
		t.Fatal(err)
	}
	if err := service.Connect("p-backup", ""); err != nil {
		t.Fatal(err)
	}
	waitOnlineDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitOnlineDeadline) {
		st := service.State()
		if len(st.Profiles) == 2 && st.Profiles[0].Status == app.Online && st.Profiles[1].Status == app.Online {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := service.Disconnect("p-backup", false); err != nil {
		t.Fatal(err)
	}
	for time.Now().Before(waitOnlineDeadline) {
		st := service.State()
		if len(st.Profiles) == 2 && st.Profiles[1].Status == app.Offline {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := service.SetEnabled("p-office", "app-ssh", false); err != nil {
		t.Fatal(err)
	}

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
	defer tt.Close()

	if err := tt.Click("覆写"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()

	// 1. JS mode (default): no guide comments, labels, aligned 36px controls, and generous code preview.
	removedGuides := []string{
		"粘贴到 Clash Verge Rev",
		"在 Clash Verge Rev / Mihomo Party 中新建 JS 覆写脚本",
		"作为 Mihomo Rule-Provider 规则集 payload 使用",
	}
	assertNoGuideText := func(mode string) {
		t.Helper()
		for _, g := range removedGuides {
			if tt.HasText(g) {
				t.Fatalf("%s 模式不应显示已移除的引导注释 %q：%v", mode, g, tt.Texts())
			}
		}
		if tt.HasText("Clash Verge") {
			t.Fatalf("%s 模式不应显示 \"Clash Verge\" 字样：%v", mode, tt.Texts())
		}
	}
	assertNoGuideText("JS")
	for _, wantText := range []string{"接入点范围", "代理节点名称", "规则筛选", "输出格式"} {
		if !tt.HasText(wantText) {
			t.Fatalf("覆写控制卡片缺少标签 %q：%v", wantText, tt.Texts())
		}
	}

	scopeRect, ok := tt.Find("接入点范围")
	if !ok || scopeRect.H != 36 {
		t.Fatalf("接入点范围控件异常：ok=%v rect=%+v", ok, scopeRect)
	}
	proxyRect, ok := tt.Find("代理节点名称")
	if !ok || proxyRect.H != 36 {
		t.Fatalf("代理节点名称控件异常：ok=%v rect=%+v", ok, proxyRect)
	}
	if math.Abs(float64(scopeRect.Y-proxyRect.Y)) > 0.5 {
		t.Fatalf("接入点范围 (Y=%.1f) 与代理节点名称 (Y=%.1f) 未垂直对齐", scopeRect.Y, proxyRect.Y)
	}

	previewRect, ok := tt.Find("覆写代码预览")
	if !ok || previewRect.H < 200 {
		t.Fatalf("1080x700 下代码预览区高度不足：ok=%v rect=%+v", ok, previewRect)
	}
	mainCard, ok := tt.Find("main-card")
	if !ok {
		t.Fatal("未找到 main-card")
	}
	for _, ctrl := range []string{"override-config-card", "override-preview-card", "路由测试目标", "测试路由"} {
		r, found := tt.Find(ctrl)
		if !found || r.W <= 0 || r.H <= 0 {
			t.Fatalf("1080x700 缺少控件 %q: ok=%v rect=%+v", ctrl, found, r)
		}
		if r.X < mainCard.X || r.Y < mainCard.Y || r.X+r.W > mainCard.X+mainCard.W || r.Y+r.H > mainCard.Y+mainCard.H {
			t.Fatalf("1080x700 控件 %q 越出 main-card (%+v): rect=%+v", ctrl, mainCard, r)
		}
	}

	if info, found := tt.AccessByRole(ui.RoleTextField, "代理节点名称"); !found || info.Disabled {
		t.Fatalf("JS 模式下代理节点名称应可用：found=%v info=%+v", found, info)
	}

	// 2. YAML mode: no guide comments, proxy name stays enabled.
	if err := tt.Click("YAML 覆写"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)
	assertNoGuideText("YAML")
	if info, found := tt.AccessByRole(ui.RoleTextField, "代理节点名称"); !found || info.Disabled {
		t.Fatalf("YAML 模式下代理节点名称应可用：found=%v info=%+v", found, info)
	}

	// 3. RuleSet mode: no guide comments, proxy name disabled with hint.
	if err := tt.Click("规则集"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)
	assertNoGuideText("规则集")
	if !tt.HasText("（规则集不使用）") {
		t.Fatalf("规则集模式缺少禁用提示：%v", tt.Texts())
	}
	if info, found := tt.AccessByRole(ui.RoleTextField, "代理节点名称"); !found || !info.Disabled {
		t.Fatalf("规则集模式下代理节点名称应禁用：found=%v info=%+v", found, info)
	}

	// Switching back to YAML re-enables proxy name input and hides RuleSet hint.
	if err := tt.Click("YAML 覆写"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)
	assertNoGuideText("YAML")
	if info, found := tt.AccessByRole(ui.RoleTextField, "代理节点名称"); !found || info.Disabled {
		t.Fatalf("切回 YAML 模式后代理节点名称应恢复可用：found=%v info=%+v", found, info)
	}
	if tt.HasText("（规则集不使用）") {
		t.Fatalf("切回 YAML 模式后状态未还原：%v", tt.Texts())
	}

	// 4. All 4 grouped option checkboxes work cleanly and update preview.
	// 仅已启用: toggling off exposes disabled ssh.corp.example.com
	if tt.HasText("'DOMAIN,ssh.corp.example.com,nelan'") {
		t.Fatalf("默认开启「仅已启用」不应包含已停用应用：%v", tt.Texts())
	}
	if err := tt.Click("仅已启用"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("'DOMAIN,ssh.corp.example.com,nelan'") {
		t.Fatalf("取消「仅已启用」后应包含已停用应用：%v", tt.Texts())
	}
	if err := tt.Click("仅已启用"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()

	// 仅在线: toggling off exposes offline backup.corp.example.com
	if tt.HasText("'DOMAIN,backup.corp.example.com,nelan'") {
		t.Fatalf("默认开启「仅在线」不应包含离线接入点：%v", tt.Texts())
	}
	if err := tt.Click("仅在线"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("'DOMAIN,backup.corp.example.com,nelan'") {
		t.Fatalf("取消「仅在线」后应包含离线接入点：%v", tt.Texts())
	}
	if err := tt.Click("仅在线"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()

	// no-resolve: toggling off removes ,no-resolve
	if !tt.HasText("'IP-CIDR,10.30.0.0/24,nelan,no-resolve'") {
		t.Fatalf("默认开启 no-resolve 应包含 ,no-resolve：%v", tt.Texts())
	}
	if err := tt.Click("no-resolve"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("'IP-CIDR,10.30.0.0/24,nelan'") || tt.HasText(",no-resolve") {
		t.Fatalf("取消 no-resolve 后规则未更新：%v", tt.Texts())
	}

	// 分组注释: toggling off removes group comment line
	if !tt.HasText("  # 办公网 · 内部 GitLab") {
		t.Fatalf("默认开启分组注释应包含分组注释行：%v", tt.Texts())
	}
	if err := tt.Click("分组注释"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if tt.HasText("  # 办公网 · 内部 GitLab") {
		t.Fatalf("取消分组注释后不应再显示分组注释：%v", tt.Texts())
	}

	// 5. Smaller 900x640 window preserves non-clipped layout and generous code preview.
	tt.Resize(900, 640)
	tt.Frame()
	smallMain, ok := tt.Find("main-card")
	if !ok {
		t.Fatal("900x640 下未找到 main-card")
	}
	smallPreview, ok := tt.Find("覆写代码预览")
	if !ok || smallPreview.H < 150 {
		t.Fatalf("900x640 下代码预览高度不足：ok=%v rect=%+v", ok, smallPreview)
	}
	for _, ctrl := range []string{"override-config-card", "override-preview-card", "路由测试目标", "测试路由"} {
		r, found := tt.Find(ctrl)
		if !found || r.X < smallMain.X || r.Y < smallMain.Y || r.X+r.W > smallMain.X+smallMain.W || r.Y+r.H > smallMain.Y+smallMain.H {
			t.Fatalf("900x640 控件 %q 越出 main-card (%+v): ok=%v rect=%+v", ctrl, smallMain, found, r)
		}
	}

	assertCleanUI(t, tt)
}

func TestSettingsAboutAndCollapsibleThanks(t *testing.T) {
	secrets := newMemSecrets()
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), secrets, func(_ context.Context, _ vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return &fakeSession{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
	defer tt.Close()

	if err := tt.Click("设置"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	tt.Scroll(ui.Point{X: 600, Y: 400}, 0, 500)
	tt.Frame()

	for _, txt := range tt.Texts() {
		if strings.Contains(txt, "作者") || strings.Contains(txt, "Voemp") {
			t.Fatalf("关于卡片不应包含作者信息，发现文本 %q (all=%v)", txt, tt.Texts())
		}
	}
	if !tt.HasText("开源协议 AGPL-3.0") {
		t.Fatalf("关于卡片应显示「开源协议 AGPL-3.0」：%v", tt.Texts())
	}

	thanksProjects := []string{"MyGo", "zju-connect", "sing-tun", "gVisor", "aTrustHub"}
	for _, name := range thanksProjects {
		if tt.HasText(name) {
			t.Fatalf("致谢开源项目默认应折叠，不应显示 %q：%v", name, tt.Texts())
		}
	}
	if btn, ok := tt.AccessByRole(ui.RoleButton, "致谢开源项目"); !ok || btn.Expanded {
		t.Fatalf("致谢开源项目折叠按钮初始应为未展开状态：ok=%v btn=%+v", ok, btn)
	}

	if err := tt.Click("致谢开源项目"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)

	if btn, ok := tt.AccessByRole(ui.RoleButton, "致谢开源项目"); !ok || !btn.Expanded {
		t.Fatalf("点击致谢开源项目后应处于展开状态：ok=%v btn=%+v", ok, btn)
	}
	for _, name := range thanksProjects {
		if !tt.HasText(name) {
			t.Fatalf("展开致谢开源项目后应显示 %q：%v", name, tt.Texts())
		}
	}

	if err := tt.Click("致谢开源项目"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)

	if btn, ok := tt.AccessByRole(ui.RoleButton, "致谢开源项目"); !ok || btn.Expanded {
		t.Fatalf("再次点击致谢开源项目后应恢复折叠状态：ok=%v btn=%+v", ok, btn)
	}
	for _, name := range thanksProjects {
		if tt.HasText(name) {
			t.Fatalf("折叠致谢开源项目后不应再显示 %q：%v", name, tt.Texts())
		}
	}

	assertCleanUI(t, tt)
}

func TestTrayCompetingSubscriberAddProfileLoginAndSMSChallenge(t *testing.T) {
	secrets := newMemSecrets()
	loginStarted := make(chan struct{})
	allowChallenge := make(chan struct{})
	var gotSMSCode string

	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), secrets, func(ctx context.Context, _ vpn.Settings, ask func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		close(loginStarted)
		select {
		case <-allowChallenge:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		ans, err := ask(ctx, vpn.Challenge{
			Kind:     "code",
			CodeKind: "sms",
			Message:  "请输入网关发送的短信验证码。",
		})
		if err != nil {
			return nil, err
		}
		gotSMSCode = ans.Text
		return &fakeSession{
			resources: []routing.Resource{
				{
					AppID:     "app-intranet",
					AppName:   "内网门户",
					Domain:    "portal.corp.example.com",
					FirstPort: 443,
					LastPort:  443,
					Protocol:  "tcp",
				},
			},
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	service.SetDetector(testPasswordGateway)

	// Simulate main.go's tray tooltip watcher + another competing Changes() reader.
	trayCtx, cancelTray := context.WithCancel(context.Background())
	defer cancelTray()
	trayUpdates := make(chan int, 16)
	go func() {
		ch, unsub := service.Subscribe()
		defer unsub()
		for {
			select {
			case <-ch:
				trayUpdates <- len(service.State().Profiles)
			case <-trayCtx.Done():
				return
			}
		}
	}()
	go func() {
		legacyCh := service.Changes()
		for {
			select {
			case <-legacyCh:
				_ = service.State()
			case <-trayCtx.Done():
				return
			}
		}
	}()

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
	defer tt.Close()

	// 1) Add a new profile via the Add Profile modal and verify it appears immediately.
	if err := tt.Click("添加接入点"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)
	if !tt.HasText("保存接入点") {
		t.Fatalf("添加接入点弹窗未打开：%v", tt.Texts())
	}

	if err := tt.Click("名称"); err != nil {
		t.Fatal(err)
	}
	tt.Type("公司内网")
	if err := tt.Click("网关地址"); err != nil {
		t.Fatal(err)
	}
	tt.Type("vpn.corp.example.com")
	if err := tt.Click("账号"); err != nil {
		t.Fatal(err)
	}
	tt.Type("alice")
	if err := tt.Click("密码"); err != nil {
		t.Fatal(err)
	}
	tt.Type("s3cr3t")
	if err := tt.Click("保存接入点"); err != nil {
		t.Fatal(err)
	}

	waitUntil(t, tt, "new profile immediately visible in Home list", func() bool {
		return tt.HasText("公司内网") && tt.HasText("未连接") && !tt.HasText("保存接入点")
	})

	// Competing tray subscriber should also have observed the added profile.
	select {
	case n := <-trayUpdates:
		if n != 1 {
			t.Fatalf("tray watcher profile count = %d, want 1", n)
		}
	case <-time.After(time.Second):
		t.Fatal("tray subscriber did not receive SaveProfile notification")
	}

	// 2) Click 登录 -> UI must immediately transition to 正在登录.
	if err := tt.Click("登录 公司内网"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-loginStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("connector did not start login")
	}
	waitUntil(t, tt, "UI transitioned to 正在登录", func() bool {
		return tt.HasText("正在登录")
	})

	// 3) Trigger SMS 2FA challenge -> modal must immediately pop up with 短信验证码.
	close(allowChallenge)
	waitUntil(t, tt, "SMS challenge modal popped up", func() bool {
		return tt.HasText("短信验证码") && tt.HasText("请输入网关发送的短信验证码。")
	})

	if err := tt.Click("短信验证码"); err != nil {
		t.Fatal(err)
	}
	tt.Type("849201")
	if err := tt.Click("提交验证"); err != nil {
		t.Fatal(err)
	}

	waitUntil(t, tt, "login completed to 已连接", func() bool {
		return tt.HasText("已连接") && tt.HasText("1 / 1 在线") && !tt.HasText("请输入网关发送的短信验证码。")
	})
	if gotSMSCode != "849201" {
		t.Fatalf("submitted SMS code = %q, want 849201", gotSMSCode)
	}

	assertCleanUI(t, tt)
}

func TestAutoLoginRaceAndQueuedProfileChallengeModal(t *testing.T) {
	p1Answer := make(chan string, 1)
	p2Answer := make(chan string, 1)

	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(ctx context.Context, settings vpn.Settings, ask func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		if settings.Username == "u1" {
			ans, err := ask(ctx, vpn.Challenge{
				Kind:     "code",
				CodeKind: "sms",
				Message:  "节点1短信验证",
			})
			if err != nil {
				return nil, err
			}
			p1Answer <- ans.Text
			return &fakeSession{}, nil
		}
		ans, err := ask(ctx, vpn.Challenge{
			Kind:     "code",
			CodeKind: "totp",
			Message:  "节点2动态口令",
		})
		if err != nil {
			return nil, err
		}
		p2Answer <- ans.Text
		return &fakeSession{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	if err := service.SaveProfile(store.Profile{
		ID: "p1", Name: "节点1", Gateway: "vpn1.example.com", Method: "auth/smsCheckCode", Username: "u1", AutoLogin: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := service.SaveProfile(store.Profile{
		ID: "p2", Name: "节点2", Gateway: "vpn2.example.com", Method: "auth/smsCheckCode", Username: "u2", AutoLogin: true,
	}); err != nil {
		t.Fatal(err)
	}

	// Start auto-login right alongside creating workspace.View to exercise startup ordering.
	service.StartAutoLogin()

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
	defer tt.Close()

	// Both profiles enter Pending; the first active modal must open.
	waitUntil(t, tt, "first auto-login challenge modal opened", func() bool {
		return tt.HasText("短信验证码") && tt.HasText("节点1短信验证")
	})

	if err := tt.Click("短信验证码"); err != nil {
		t.Fatal(err)
	}
	tt.Type("111222")
	if err := tt.Click("提交验证"); err != nil {
		t.Fatal(err)
	}

	// Once p1 connects, p2's queued pending challenge must immediately surface.
	waitUntil(t, tt, "second profile queued challenge surfaced", func() bool {
		return tt.HasText("动态口令 (TOTP)") && tt.HasText("节点2动态口令")
	})

	if err := tt.Click("动态口令 (TOTP)"); err != nil {
		t.Fatal(err)
	}
	tt.Type("333444")
	if err := tt.Click("提交验证"); err != nil {
		t.Fatal(err)
	}

	waitUntil(t, tt, "both profiles online", func() bool {
		return tt.HasText("2 / 2 在线") && !tt.HasText("节点2动态口令")
	})

	if got1, got2 := <-p1Answer, <-p2Answer; got1 != "111222" || got2 != "333444" {
		t.Fatalf("answers = (%q, %q), want (111222, 333444)", got1, got2)
	}

	assertCleanUI(t, tt)
}

type fakeUpdaterBackend struct {
	enabled  bool
	checkFn  func(context.Context) (*updater.Release, error)
	relaunch func()
}

func (f *fakeUpdaterBackend) Enabled() bool { return f.enabled }
func (f *fakeUpdaterBackend) Check(ctx context.Context) (*updater.Release, error) {
	return f.checkFn(ctx)
}
func (f *fakeUpdaterBackend) Relaunch() {
	if f.relaunch != nil {
		f.relaunch()
	}
}

func TestInAppUpdateTitlebarBadgeAndAboutButton(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	firstChunkSent := make(chan struct{})
	continueDownload := make(chan struct{})
	var closeFirstOnce sync.Once
	var installCalled, relaunchCalled atomic.Bool

	mgr := updater.NewManager(updater.Options{
		CurrentVersion: "0.1.0",
		Backend: &fakeUpdaterBackend{
			enabled: true,
			checkFn: func(context.Context) (*updater.Release, error) {
				return &updater.Release{
					Version: "v9.9.0",
					Notes:   "Mock release v9.9.0",
					Date:    time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
					Install: func(_ context.Context, progress func(downloaded, total int64)) error {
						installCalled.Store(true)
						progress(32*1024, 64*1024)
						closeFirstOnce.Do(func() { close(firstChunkSent) })
						select {
						case <-continueDownload:
						case <-time.After(5 * time.Second):
						}
						progress(64*1024, 64*1024)
						return nil
					},
				}, nil
			},
		},
		OnRelaunch: func() {
			relaunchCalled.Store(true)
		},
	})

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{
		Updater: mgr,
	}), 1080, 700)
	defer tt.Close()

	// 1. Titlebar badge is hidden initially; Settings About shows "检查更新" and no "导出配置".
	if tt.HasText("发现新版本") {
		t.Fatalf("初始状态不应显示标题栏更新提示：%v", tt.Texts())
	}
	if err := tt.Click("设置"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	tt.Scroll(ui.Point{X: 600, Y: 400}, 0, 500)
	tt.Frame()
	if tt.HasText("导出配置") {
		t.Fatalf("设置关于卡片不应再存在「导出配置」：%v", tt.Texts())
	}
	if !tt.HasText("检查更新") {
		t.Fatalf("设置关于卡片缺少「检查更新」按钮：%v", tt.Texts())
	}

	// 2. Click "检查更新" -> wait for StatusAvailable -> titlebar badge appears and About button morphs.
	if err := tt.Click("检查更新"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "update available on badge and about button", func() bool {
		return tt.HasText("发现新版本 v9.9.0 · 点击下载") && tt.HasText("下载更新 v9.9.0")
	})

	// Verify macOS traffic lights clearance on titlebar badge.
	tt.SetTitleBar(ui.TitleBar{Height: 32, Left: 68, Bottom: 22})
	tt.Frame()
	if badgeRect, ok := tt.Find("发现新版本 v9.9.0 · 点击下载"); !ok || badgeRect.X < 76 {
		t.Fatalf("macOS 下标题栏更新 badge 应避开红绿灯 (X >= 76): ok=%v rect=%+v", ok, badgeRect)
	}
	tt.SetTitleBar(ui.TitleBar{})
	tt.Frame()

	// 3. Click titlebar badge to start download -> observe live progress on BOTH badge and About button.
	if err := tt.Click("发现新版本 v9.9.0 · 点击下载"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-firstChunkSent:
	case <-time.After(3 * time.Second):
		t.Fatal("等待触发首次下载进度回调超时")
	}

	hasTextPrefix := func(prefix string) bool {
		for _, txt := range tt.Texts() {
			if strings.HasPrefix(txt, prefix) && strings.HasSuffix(txt, "%") {
				return true
			}
		}
		return false
	}
	waitUntil(t, tt, "downloading progress visible on badge and button", func() bool {
		return hasTextPrefix("正在下载更新 ") && hasTextPrefix("下载中 ")
	})
	tt.Advance(50 * time.Millisecond)

	// Let download finish -> StatusReady.
	close(continueDownload)
	waitUntil(t, tt, "update ready on badge and about button", func() bool {
		return tt.HasText("更新已就绪 · 点击安装重启") && tt.HasText("安装并重启")
	})

	// 4. Click titlebar badge -> Install and OnRelaunch invoked.
	if err := tt.Click("更新已就绪 · 点击安装重启"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "relaunch hook invoked", func() bool {
		return installCalled.Load() && relaunchCalled.Load()
	})

	assertCleanUI(t, tt)
}

func TestAutoLoginCancelHomeCardAndChallengeModal(t *testing.T) {
	t.Run("HomeCardCancelDuringAutoLogin", func(t *testing.T) {
		entered := make(chan struct{}, 1)
		service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(ctx context.Context, _ vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return nil, ctx.Err()
		})
		if err != nil {
			t.Fatal(err)
		}
		defer service.Close()

		if err := service.SaveProfile(store.Profile{
			ID:        "p1",
			Name:      "总部内网",
			Gateway:   "vpn1.example.com",
			Method:    "auth/smsCheckCode",
			Phone:     "13800138000",
			AutoLogin: true,
		}); err != nil {
			t.Fatal(err)
		}

		service.StartAutoLogin()
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("自动登录未进入连接流程")
		}

		tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
		defer tt.Close()

		waitUntil(t, tt, "home card shows cancel login button", func() bool {
			return tt.HasText("正在登录") && tt.HasText("取消登录")
		})
		if err := tt.Click("取消登录 总部内网"); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, tt, "profile returns to offline after home cancel", func() bool {
			st := service.State()
			return len(st.Profiles) == 1 && st.Profiles[0].Status == app.Offline && tt.HasText("未连接") && tt.HasText("登录") && !tt.HasText("取消登录")
		})
		if !tt.HasText("0 / 1 在线") {
			t.Fatalf("取消登录后首页状态文本异常：%v", tt.Texts())
		}
		assertCleanUI(t, tt)
	})

	t.Run("ChallengeModalCancelAndQueuedNext", func(t *testing.T) {
		service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(ctx context.Context, settings vpn.Settings, ask func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
			if settings.Phone == "13800000001" {
				_, err := ask(ctx, vpn.Challenge{
					Kind:     "code",
					CodeKind: "sms",
					Message:  "节点1短信验证",
				})
				return nil, err
			}
			_, err := ask(ctx, vpn.Challenge{
				Kind:     "code",
				CodeKind: "totp",
				Message:  "节点2动态口令",
			})
			return nil, err
		})
		if err != nil {
			t.Fatal(err)
		}
		defer service.Close()

		if err := service.SaveProfile(store.Profile{
			ID:        "p1",
			Name:      "节点1",
			Gateway:   "vpn1.example.com",
			Method:    "auth/smsCheckCode",
			Phone:     "13800000001",
			AutoLogin: true,
		}); err != nil {
			t.Fatal(err)
		}
		if err := service.SaveProfile(store.Profile{
			ID:        "p2",
			Name:      "节点2",
			Gateway:   "vpn2.example.com",
			Method:    "auth/smsCheckCode",
			Phone:     "13800000002",
			AutoLogin: true,
		}); err != nil {
			t.Fatal(err)
		}

		service.StartAutoLogin()

		tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
		defer tt.Close()

		waitUntil(t, tt, "first auto-login challenge modal opened", func() bool {
			return tt.HasText("短信验证码") && tt.HasText("节点1短信验证")
		})
		if err := tt.Click("取消登录"); err != nil {
			t.Fatal(err)
		}

		waitUntil(t, tt, "p1 offline and p2 challenge surfaced", func() bool {
			st := service.State()
			return len(st.Profiles) == 2 && st.Profiles[0].Status == app.Offline && st.Profiles[0].Pending == nil &&
				tt.HasText("动态口令 (TOTP)") && tt.HasText("节点2动态口令")
		})

		if err := tt.Click("取消登录"); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, tt, "both profiles offline and challenge modal closed", func() bool {
			st := service.State()
			return len(st.Profiles) == 2 &&
				st.Profiles[0].Status == app.Offline &&
				st.Profiles[1].Status == app.Offline &&
				!tt.HasText("节点2动态口令") &&
				!tt.HasText("节点1短信验证")
		})
		assertCleanUI(t, tt)
	})
}

func displayWidthCols(s string) int {
	cols := 0
	for _, r := range s {
		if unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul) ||
			(r >= 0xFF01 && r <= 0xFF60) || (r >= 0xFFE0 && r <= 0xFFE6) {
			cols += 2
		} else {
			cols++
		}
	}
	return cols
}

func TestPlatformTrayIcon(t *testing.T) {
	for _, tc := range []struct {
		os                   string
		monochrome, template bool
	}{
		{"windows", false, false}, {"windows", true, true},
		{"darwin", false, true}, {"darwin", true, true},
		{"linux", false, false}, {"linux", true, false},
	} {
		opts := trayOptions(tc.os, "test", tc.monochrome)
		want := assets.TrayIconPNG
		if tc.template {
			want = assets.TrayTemplatePNG
		}
		if opts.IconIsTemplate != tc.template || !bytes.Equal(opts.Icon, want) || opts.ToolTip != "test" {
			t.Errorf("wrong tray for %+v", tc)
		}
	}
}

func TestTrayMenuStatusTextCompactWidth(t *testing.T) {
	cases := []struct {
		name         string
		state        app.State
		wantMenuText string
		wantTipText  string
		maxCols      int
		forbidPrefix bool
	}{
		{
			name:         "no_profiles",
			state:        app.State{},
			wantMenuText: "nelan · 待机",
			wantTipText:  "nelan · 待机",
			maxCols:      12,
		},
		{
			name: "two_profiles_zero_online",
			state: app.State{
				Profiles: []app.ProfileState{
					{Profile: store.Profile{ID: "p1"}, Status: app.Offline},
					{Profile: store.Profile{ID: "p2"}, Status: app.Connecting},
				},
			},
			wantMenuText: "0/2 在线",
			wantTipText:  "nelan · 待机",
			maxCols:      10,
			forbidPrefix: true,
		},
		{
			name: "two_profiles_one_online",
			state: app.State{
				Profiles: []app.ProfileState{
					{Profile: store.Profile{ID: "p1"}, Status: app.Online},
					{Profile: store.Profile{ID: "p2"}, Status: app.Offline},
				},
			},
			wantMenuText: "1/2 在线",
			wantTipText:  "nelan · 1/2 在线",
			maxCols:      10,
			forbidPrefix: true,
		},
		{
			name: "three_profiles_all_online",
			state: app.State{
				Profiles: []app.ProfileState{
					{Profile: store.Profile{ID: "p1"}, Status: app.Online},
					{Profile: store.Profile{ID: "p2"}, Status: app.Online},
					{Profile: store.Profile{ID: "p3"}, Status: app.Online},
				},
			},
			wantMenuText: "3/3 在线",
			wantTipText:  "nelan · 3/3 在线",
			maxCols:      10,
			forbidPrefix: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotMenu := trayMenuStatusText(tc.state)
			if gotMenu != tc.wantMenuText {
				t.Fatalf("trayMenuStatusText() = %q, want %q", gotMenu, tc.wantMenuText)
			}
			if tc.forbidPrefix {
				if strings.Contains(gotMenu, "nelan") || strings.Contains(gotMenu, "接入点") {
					t.Fatalf("trayMenuStatusText() = %q must omit \"nelan\" and \"接入点\"", gotMenu)
				}
			}
			if cols := displayWidthCols(gotMenu); cols > tc.maxCols {
				t.Fatalf("trayMenuStatusText() = %q width %d cols > %d", gotMenu, cols, tc.maxCols)
			}

			gotTip := trayToolTipText(tc.state)
			if gotTip != tc.wantTipText {
				t.Fatalf("trayToolTipText() = %q, want %q", gotTip, tc.wantTipText)
			}
			if !strings.HasPrefix(gotTip, "nelan · ") {
				t.Fatalf("trayToolTipText() = %q must include \"nelan · \" prefix", gotTip)
			}

			withProxy := trayMenuLabels(tc.state, true)
			wantWithProxy := []string{tc.wantMenuText, "显示窗口", "系统代理", "退出"}
			if !slices.Equal(withProxy, wantWithProxy) {
				t.Fatalf("trayMenuLabels(hasProxy=true) = %v, want %v", withProxy, wantWithProxy)
			}
			for _, label := range withProxy {
				if cols := displayWidthCols(label); cols > tc.maxCols {
					t.Fatalf("tray menu label %q width %d cols > %d", label, cols, tc.maxCols)
				}
			}

			withoutProxy := trayMenuLabels(tc.state, false)
			wantWithoutProxy := []string{tc.wantMenuText, "显示窗口", "退出"}
			if !slices.Equal(withoutProxy, wantWithoutProxy) {
				t.Fatalf("trayMenuLabels(hasProxy=false) = %v, want %v", withoutProxy, wantWithoutProxy)
			}
		})
	}
}

func TestEditProfileModalDeleteButtonOutlineAndDisabledWhenActive(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(_ context.Context, _ vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return &fakeSession{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	if err := service.SaveProfile(store.Profile{
		ID:       "p1",
		Name:     "总部内网",
		Gateway:  "vpn.example.com",
		Method:   "auth/psw",
		Username: "alice",
	}); err != nil {
		t.Fatal(err)
	}

	tt := ui.NewTester(workspace.View(service, network.DefaultSOCKSAddress, workspace.NetworkOptions{}), 1080, 700)
	defer tt.Close()

	light := kit.LightTheme()
	wantBorder := light.Resolve(kit.Tokens.DangerBorder)
	wantCardBg := light.Resolve(kit.Tokens.CardBg)
	absDiff := func(a, b uint8) int {
		if a > b {
			return int(a - b)
		}
		return int(b - a)
	}
	closeColor := func(gotR, gotG, gotB uint8, wantR, wantG, wantB uint8, tol int) bool {
		return absDiff(gotR, wantR) <= tol && absDiff(gotG, wantG) <= tol && absDiff(gotB, wantB) <= tol
	}

	// 1. Offline: open edit-profile modal and inspect "删除接入点" button size, outline pixels, and click behavior.
	if err := tt.Click("编辑 总部内网"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "edit profile modal opened", func() bool {
		return tt.HasText("编辑接入点") && tt.HasText("删除接入点")
	})
	tt.MoveTo(ui.Point{X: 2, Y: 2})
	tt.Advance(240 * time.Millisecond)

	btnInfo, ok := tt.AccessByRole(ui.RoleButton, "删除接入点")
	if !ok {
		t.Fatalf("未找到 RoleButton 删除接入点：%v", tt.Texts())
	}
	if btnInfo.Disabled {
		t.Fatal("离线状态下「删除接入点」按钮不应禁用")
	}
	if math.Abs(float64(btnInfo.Bounds.H-kit.ControlHeightMD)) > 0.5 {
		t.Fatalf("「删除接入点」按钮高度 = %v, want %v", btnInfo.Bounds.H, kit.ControlHeightMD)
	}
	btnRect := btnInfo.Bounds

	img := tt.Image()
	// Verify 1px danger outline border at rest on top and left edge midpoints, and transparent interior.
	// Modal is vertically centered, so btnRect.X/Y may be fractional (.5); check the 1px border band around the edge.
	midX := int(math.Round(float64(btnRect.X + btnRect.W/2)))
	midY := int(math.Round(float64(btnRect.Y + btnRect.H/2)))
	foundTopBorder := false
	var topSamples []color.RGBA
	for y := int(math.Floor(float64(btnRect.Y))) - 1; y <= int(math.Ceil(float64(btnRect.Y)))+1; y++ {
		px := img.RGBAAt(midX, y)
		topSamples = append(topSamples, px)
		if closeColor(px.R, px.G, px.B, wantBorder.R, wantBorder.G, wantBorder.B, 30) && int(px.R)-int(px.G) >= 20 {
			foundTopBorder = true
		}
	}
	if !foundTopBorder {
		t.Fatalf("「删除接入点」上边框未检测到 DangerBorder (rect=%+v, samples=%+v, want=%v)",
			btnRect, topSamples, wantBorder)
	}
	foundLeftBorder := false
	var leftSamples []color.RGBA
	for x := int(math.Floor(float64(btnRect.X))) - 1; x <= int(math.Ceil(float64(btnRect.X)))+1; x++ {
		px := img.RGBAAt(x, midY)
		leftSamples = append(leftSamples, px)
		if closeColor(px.R, px.G, px.B, wantBorder.R, wantBorder.G, wantBorder.B, 30) && int(px.R)-int(px.G) >= 20 {
			foundLeftBorder = true
		}
	}
	if !foundLeftBorder {
		t.Fatalf("「删除接入点」左边框未检测到 DangerBorder (rect=%+v, samples=%+v, want=%v)",
			btnRect, leftSamples, wantBorder)
	}
	interiorPx := img.RGBAAt(int(btnRect.X+btnRect.W)-6, int(btnRect.Y)+5)
	if !closeColor(interiorPx.R, interiorPx.G, interiorPx.B, wantCardBg.R, wantCardBg.G, wantCardBg.B, 2) {
		t.Fatalf("「删除接入点」静止内部背景像素 = rgb(%d,%d,%d), want 透明底透出 CardBg=%v",
			interiorPx.R, interiorPx.G, interiorPx.B, wantCardBg)
	}

	// Clicking opens the delete confirmation modal.
	if err := tt.Click("删除接入点"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "delete confirm modal opened", func() bool {
		return tt.HasText("删除接入点？") && tt.HasText("确认删除")
	})
	if err := tt.Click("取消"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)

	// 2. Active/online: open edit modal before connecting, then connect -> "删除接入点" becomes disabled and does not open delete confirmation modal.
	if err := tt.Click("编辑 总部内网"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "edit profile modal reopened", func() bool {
		return tt.HasText("编辑接入点") && tt.HasText("删除接入点")
	})
	if err := service.Connect("p1", "pw"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "profile online and delete disabled in modal", func() bool {
		st := service.State()
		return len(st.Profiles) == 1 && st.Profiles[0].Status == app.Online && tt.HasText("断开后可删除")
	})
	tt.Advance(240 * time.Millisecond)

	activeBtnInfo, ok := tt.AccessByRole(ui.RoleButton, "删除接入点")
	if !ok {
		t.Fatal("在线状态下未找到 RoleButton 删除接入点")
	}
	if !activeBtnInfo.Disabled {
		t.Fatal("在线状态下「删除接入点」按钮应保持禁用")
	}
	if math.Abs(float64(activeBtnInfo.Bounds.H-kit.ControlHeightMD)) > 0.5 {
		t.Fatalf("在线状态下「删除接入点」按钮高度 = %v, want %v", activeBtnInfo.Bounds.H, kit.ControlHeightMD)
	}
	_ = tt.Click("删除接入点")
	tt.Advance(200 * time.Millisecond)
	if tt.HasText("删除接入点？") {
		t.Fatal("在线状态下点击禁用的「删除接入点」不应打开删除确认弹窗")
	}

	assertCleanUI(t, tt)
}
