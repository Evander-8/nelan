package integration_test

import (
	"context"
	"math"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"nelan/internal/app"
	"nelan/internal/desktop/updater"
	"nelan/internal/network"
	"nelan/internal/store"
	"nelan/internal/ui"
	"nelan/internal/vpn"
	"nelan/tests/testutil"
)

func TestSettingsPageSOCKSManagerAndAbout(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	initialPort := testutil.ReserveFreeLoopbackPort(t)
	nextPort := testutil.ReserveFreeLoopbackPort(t)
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
