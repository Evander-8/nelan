package integration_test

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"math"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"nelan/internal/app"
	"nelan/internal/network"
	"nelan/internal/network/routing"
	"nelan/internal/store"
	"nelan/internal/ui"
	"nelan/internal/vpn"
)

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
