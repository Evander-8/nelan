package workspace

import (
	"bytes"
	"context"
	"math"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"nelan/internal/app"
	"nelan/internal/atrust"
	"nelan/internal/routing"
	"nelan/internal/store"
	"nelan/internal/ui/kit"
)

// assertCleanUI asserts the reactive graph is clean per the MyGo testing
// rules in AGENTS.md: no untracked reads, no static effects, no owned writes.
func assertCleanUI(t *testing.T, tt *ui.Tester) {
	t.Helper()
	if got := tt.Untracked(); len(got) > 0 {
		t.Errorf("unexpected untracked reads: %v", got)
	}
	if got := tt.StaticEffects(); len(got) > 0 {
		t.Errorf("unexpected static effects: %v", got)
	}
	if got := tt.OwnedWrites(); len(got) > 0 {
		t.Errorf("unexpected owned writes: %v", got)
	}
}

func newTestWorkspace(st app.State) *workspace {
	w := &workspace{
		activePage: ui.NewSignal(PageHome),
		state:      ui.NewSignalFunc(st, nil),
		stats:      ui.NewSignal(st.Stats),
		busy:       ui.NewSignal(false),
		proxyBusy:  ui.NewSignal(false),
		tunBusy:    ui.NewSignal(false),
		appsTabID:  ui.NewSignal(""),
		appsSearch: ui.NewSignal(""),
		appsFilter: ui.NewSignal("all"),
	}
	if len(st.Profiles) > 0 {
		w.appsTabID.Set(st.Profiles[0].ID)
	}
	return w
}

// cloneState copies the Profiles slice so tests can vary one field without
// mutating the original state value.
func cloneState(st app.State) app.State {
	out := st
	out.Profiles = slices.Clone(st.Profiles)
	return out
}

func rectsOverlapY(a, b ui.Rect) bool {
	return a.Y < b.Y+b.H && b.Y < a.Y+a.H
}

func almostEqual(a, b float32, tol float32) bool {
	d := a - b
	if d < 0 {
		d = -d
	}
	return d <= tol
}

// TestProfileCardAppCountPillOrderedOnFirstRow verifies the "N 个应用" pill
// sits on the card's first row between the connection status badge and the
// autostart badge, keeps the same show/hide condition, and still navigates.
func TestProfileCardAppCountPillOrderedOnFirstRow(t *testing.T) {
	resources := []routing.Resource{
		{AppID: "netdisk", AppName: "网盘", Domain: "pan.example.edu", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		{AppID: "docs", AppName: "文档", Domain: "docs.example.edu", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
	}
	st := app.State{Profiles: []app.ProfileState{{
		Profile: store.Profile{
			ID:        "p1",
			Name:      "公司内网",
			Gateway:   "https://gw.example.edu:4430",
			Method:    "auth/psw",
			Username:  "wuxj",
			AutoLogin: true,
		},
		Status:    app.Online,
		Resources: resources,
	}}}
	w := newTestWorkspace(st)

	tt := ui.NewTester(func() {
		ui.Current().SetTheme(kit.LightTheme())
		ui.Column().Style(style.Width(style.Fill), style.Padding(16)).Children(func() {
			w.renderProfileCard("p1")
		})
	}, 720, 160)

	titleRect, ok := tt.Find("公司内网")
	if !ok {
		t.Fatalf("missing profile title, texts=%v", tt.Texts())
	}
	statusRect, ok := tt.Find("已连接")
	if !ok {
		t.Fatalf("missing status badge, texts=%v", tt.Texts())
	}
	pillRect, ok := tt.Find("2 个应用")
	if !ok {
		t.Fatalf("missing app-count pill, texts=%v", tt.Texts())
	}
	autoRect, ok := tt.Find("启动自启")
	if !ok {
		t.Fatalf("missing autostart badge, texts=%v", tt.Texts())
	}
	gatewayRect, ok := tt.Find("https://gw.example.edu:4430")
	if !ok {
		t.Fatalf("missing gateway text, texts=%v", tt.Texts())
	}

	// Row 1: title, status badge, pill and autostart badge share one band,
	// ordered left to right: status < pill < autostart.
	for name, r := range map[string]ui.Rect{
		"title": titleRect, "status": statusRect, "pill": pillRect, "autostart": autoRect,
	} {
		if !rectsOverlapY(r, statusRect) {
			t.Fatalf("%s rect %+v not on the status badge row %+v", name, r, statusRect)
		}
	}
	if !(titleRect.X < statusRect.X && statusRect.X < pillRect.X && pillRect.X < autoRect.X) {
		t.Fatalf("row 1 order wrong: title=%+v status=%+v pill=%+v autostart=%+v",
			titleRect, statusRect, pillRect, autoRect)
	}
	// The pill button box (not its inner text) is a 22px pill.
	pillInfo, ok := tt.AccessByRole(ui.RoleButton, "查看 2 个应用")
	if !ok {
		t.Fatalf("missing app-count pill button in accessibility tree")
	}
	if pillInfo.Bounds.H != 22 {
		t.Fatalf("pill height = %v, want 22", pillInfo.Bounds.H)
	}

	// The pill left the gateway row: it must sit above the second row.
	if pillRect.Y >= gatewayRect.Y {
		t.Fatalf("pill %+v still on/below the gateway row %+v", pillRect, gatewayRect)
	}

	// Tree order in Texts(): status label before the pill before autostart.
	texts := tt.Texts()
	iStatus := slices.Index(texts, "已连接")
	iPillLabel := slices.Index(texts, "查看 2 个应用")
	iPill := slices.Index(texts, "2 个应用")
	iAuto := slices.Index(texts, "启动自启")
	if iStatus < 0 || iPillLabel < 0 || iPill < 0 || iAuto < 0 {
		t.Fatalf("missing texts in order check: %v", texts)
	}
	if !(iStatus < iPillLabel && iPillLabel <= iPill && iPill < iAuto) {
		t.Fatalf("texts order wrong: status=%d pillLabel=%d pill=%d autostart=%d in %v",
			iStatus, iPillLabel, iPill, iAuto, texts)
	}

	// Same condition as before: hidden when the profile is offline.
	offline := cloneState(st)
	offline.Profiles[0].Status = app.Offline
	w.state.Set(offline)
	tt.Frame()
	if tt.HasText("2 个应用") || tt.HasText("查看 2 个应用") {
		t.Fatalf("pill still shown while offline, texts=%v", tt.Texts())
	}
	if !tt.HasText("未连接") {
		t.Fatalf("expected offline status, texts=%v", tt.Texts())
	}

	// Autostart toggles independently of the pill's online condition.
	noAuto := cloneState(st)
	noAuto.Profiles[0].AutoLogin = false
	w.state.Set(noAuto)
	tt.Frame()
	if tt.HasText("启动自启") {
		t.Fatalf("autostart badge still shown with AutoLogin=false, texts=%v", tt.Texts())
	}
	if _, ok := tt.Find("2 个应用"); !ok {
		t.Fatalf("pill disappeared with autostart badge, texts=%v", tt.Texts())
	}

	// Back online: pill returns and clicking it navigates to the Apps page.
	w.state.Set(st)
	tt.Frame()
	if _, ok := tt.Find("2 个应用"); !ok {
		t.Fatalf("pill did not return when back online, texts=%v", tt.Texts())
	}
	if err := tt.Click("2 个应用"); err != nil {
		t.Fatalf("click app-count pill: %v", err)
	}
	if w.activePage.Peek() != PageApps || w.appsTabID.Peek() != "p1" {
		t.Fatalf("pill click navigation: page=%v tab=%q, want apps/p1",
			w.activePage.Peek(), w.appsTabID.Peek())
	}

	assertCleanUI(t, tt)
}

// TestAppsPageSwitchPinnedWhenExpanded verifies the right-side switch keeps
// its collapsed position when the card's address list expands, and that the
// collapsed alignment itself is unchanged.
func TestAppsPageSwitchPinnedWhenExpanded(t *testing.T) {
	resources := []routing.Resource{
		{AppID: "netdisk", AppName: "网盘", Domain: "pan.example.edu", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		{AppID: "netdisk", AppName: "网盘", Domain: "pan.example.edu", FirstPort: 8443, LastPort: 8443, Protocol: "tcp"},
		{AppID: "netdisk", AppName: "网盘", Domain: "pan.example.edu", FirstPort: 9443, LastPort: 9443, Protocol: "tcp"},
	}
	st := app.State{Profiles: []app.ProfileState{{
		Profile: store.Profile{
			ID:      "p1",
			Name:    "公司内网",
			Gateway: "https://gw.example.edu:4430",
			Method:  "auth/psw",
		},
		Status:    app.Online,
		Resources: resources,
	}}}
	w := newTestWorkspace(st)

	tt := ui.NewTester(func() {
		ui.Current().SetTheme(kit.LightTheme())
		ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill)).Children(func() {
			w.renderAppsPage()
		})
	}, 720, 480)

	info, ok := tt.AccessByRole(ui.RoleSwitch, "网盘")
	if !ok {
		t.Fatalf("missing app switch in accessibility tree, texts=%v", tt.Texts())
	}
	if !info.Checked {
		t.Fatal("app switch should start checked")
	}
	collapsed := info.Bounds
	if collapsed.H != 22 {
		t.Fatalf("switch height = %v, want 22 (track height)", collapsed.H)
	}

	// Collapsed alignment: the switch stays centered inside the 48px header
	// block pinned to the card content top (1px card border + 12px padding),
	// so switch top = card top + 13 + (48-22)/2.
	cardRect, ok := tt.Find("app-card-netdisk")
	if !ok {
		t.Fatalf("missing app card, texts=%v", tt.Texts())
	}
	wantY := cardRect.Y + 13 + (appCardHeaderBlockHeight-collapsed.H)/2
	if !almostEqual(collapsed.Y, wantY, 0.5) {
		t.Fatalf("collapsed switch Y = %v, want %v (card top %v + 13 + %v)",
			collapsed.Y, wantY, cardRect.Y, (appCardHeaderBlockHeight-collapsed.H)/2)
	}

	// Expand the address list.
	if err := tt.Click("展开 网盘"); err != nil {
		t.Fatalf("click expand: %v", err)
	}
	tt.Advance(250 * time.Millisecond)
	if !tt.HasText("9443") {
		t.Fatalf("expected expanded endpoint rows, texts=%v", tt.Texts())
	}

	expanded, ok := tt.AccessByRole(ui.RoleSwitch, "网盘")
	if !ok {
		t.Fatalf("missing app switch after expand, texts=%v", tt.Texts())
	}
	if expanded.Bounds != collapsed {
		t.Fatalf("switch moved on expand: collapsed=%+v expanded=%+v", collapsed, expanded.Bounds)
	}
	if !expanded.Checked {
		t.Fatal("app switch lost checked state on expand")
	}

	// Collapse again: the switch returns to the exact same pinned position.
	if err := tt.Click("收起"); err != nil {
		t.Fatalf("click collapse: %v", err)
	}
	tt.Advance(250 * time.Millisecond)
	again, ok := tt.AccessByRole(ui.RoleSwitch, "网盘")
	if !ok {
		t.Fatalf("missing app switch after collapse, texts=%v", tt.Texts())
	}
	if again.Bounds != collapsed {
		t.Fatalf("switch position changed after collapse: collapsed=%+v now=%+v", collapsed, again.Bounds)
	}

	assertCleanUI(t, tt)
}

func TestChallengeModalSkipSecondaryAuthCheckbox(t *testing.T) {
	w := newTestWorkspace(app.State{})
	var answered []atrust.Answer

	got1 := make(chan atrust.Answer, 1)
	got2 := make(chan atrust.Answer, 1)
	got3 := make(chan atrust.Answer, 1)
	var step int

	// Drive real Service prompt flow so w.service.Answer captures submitted answers.
	svc2, err := app.Open(filepath.Join(t.TempDir(), "config2.json"), nil, func(ctx context.Context, _ atrust.Settings, ask func(context.Context, atrust.Challenge) (atrust.Answer, error)) (app.Session, error) {
		step++
		switch step {
		case 1:
			ans, err := ask(ctx, atrust.Challenge{
				Kind:                 "code",
				CodeKind:             "sms",
				Message:              "请输入短信验证码",
				CanSkipSecondaryAuth: true,
			})
			if err != nil {
				return nil, err
			}
			got1 <- ans
			ans2, err := ask(ctx, atrust.Challenge{
				Kind:                 "code",
				CodeKind:             "totp",
				Message:              "请输入动态口令",
				CanSkipSecondaryAuth: true,
			})
			if err != nil {
				return nil, err
			}
			got2 <- ans2
			ans3, err := ask(ctx, atrust.Challenge{
				Kind:                 "code",
				CodeKind:             "sms",
				Message:              "请输入主短信验证码",
				CanSkipSecondaryAuth: false,
			})
			if err != nil {
				return nil, err
			}
			got3 <- ans3
		}
		return nil, context.Canceled
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc2.Close()

	if err := svc2.SaveProfile(store.Profile{
		ID: "p1", Name: "校园网", Gateway: "https://vpn.example.edu", Method: "auth/psw", Username: "alice",
	}); err != nil {
		t.Fatal(err)
	}

	w.service = svc2
	w.ctx = context.Background()
	w.challengeProfileID = ui.NewSignal("p1")
	w.challengeOpen = ui.NewSignal(true)

	tt := ui.NewTester(func() {
		ui.Current().SetTheme(kit.LightTheme())
		ui.Box().Style(style.Width(style.Fill), style.Height(style.Fill)).Children(func() {
			w.renderChallengeModal()
		})
	}, 640, 540)

	ch, unsub := svc2.Subscribe()
	defer unsub()
	if err := svc2.Connect("p1", "pw"); err != nil {
		t.Fatal(err)
	}

	syncState := func(wantPrompt int) {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for {
			st := svc2.State()
			if len(st.Profiles) == 1 && st.Profiles[0].Pending != nil && int(st.Profiles[0].Pending.ID) >= wantPrompt {
				w.state.Set(st)
				tt.Frame()
				return
			}
			select {
			case <-ch:
			case <-deadline:
				t.Fatalf("timed out waiting for prompt %d", wantPrompt)
			}
		}
	}

	// Step 1: CanSkipSecondaryAuth=true defaults checkbox to checked and submits SkipSecondaryAuth=true.
	syncState(1)
	cb, ok := tt.AccessByRole(ui.RoleCheckBox, "信任此设备，短时间内免二次验证")
	if !ok || !cb.Checked {
		t.Fatalf("expected skip-secondary-auth checkbox checked by default, ok=%v cb=%+v texts=%v", ok, cb, tt.Texts())
	}
	if err := tt.Click("短信验证码"); err != nil {
		t.Fatalf("focus code input: %v", err)
	}
	tt.Type("123456")
	if err := tt.Click("提交验证"); err != nil {
		t.Fatalf("submit step 1: %v", err)
	}
	ans1 := <-got1
	answered = append(answered, ans1)
	if ans1.Text != "123456" || !ans1.SkipSecondaryAuth {
		t.Fatalf("step 1 answer = %+v, want Text=123456 SkipSecondaryAuth=true", ans1)
	}

	// Step 2: Uncheck the checkbox -> submits SkipSecondaryAuth=false.
	syncState(2)
	if err := tt.Click("信任此设备，短时间内免二次验证"); err != nil {
		t.Fatalf("uncheck checkbox: %v", err)
	}
	tt.Frame()
	cb2, ok := tt.AccessByRole(ui.RoleCheckBox, "信任此设备，短时间内免二次验证")
	if !ok || cb2.Checked {
		t.Fatalf("expected checkbox unchecked after click, ok=%v cb=%+v", ok, cb2)
	}
	if err := tt.Click("动态口令 (TOTP)"); err != nil {
		t.Fatalf("focus step 2 input: %v", err)
	}
	tt.Type("654321")
	if err := tt.Click("提交验证"); err != nil {
		t.Fatalf("submit step 2: %v", err)
	}
	ans2 := <-got2
	answered = append(answered, ans2)
	if ans2.Text != "654321" || ans2.SkipSecondaryAuth {
		t.Fatalf("step 2 answer = %+v, want Text=654321 SkipSecondaryAuth=false", ans2)
	}

	// Step 3: CanSkipSecondaryAuth=false hides checkbox and submits SkipSecondaryAuth=false.
	syncState(3)
	if _, ok := tt.AccessByRole(ui.RoleCheckBox, "信任此设备，短时间内免二次验证"); ok {
		t.Fatalf("checkbox should not appear when CanSkipSecondaryAuth=false")
	}
	if err := tt.Click("短信验证码"); err != nil {
		t.Fatalf("focus step 3 input: %v", err)
	}
	tt.Type("111222")
	if err := tt.Click("提交验证"); err != nil {
		t.Fatalf("submit step 3: %v", err)
	}
	ans3 := <-got3
	answered = append(answered, ans3)
	if ans3.Text != "111222" || ans3.SkipSecondaryAuth {
		t.Fatalf("step 3 answer = %+v, want Text=111222 SkipSecondaryAuth=false", ans3)
	}
	if len(answered) != 3 {
		t.Fatalf("unexpected answered count: %d", len(answered))
	}

	assertCleanUI(t, tt)
}

func cropRGBA(tt *ui.Tester, r ui.Rect) []byte {
	img := tt.Image()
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

func TestAppsPageToggleDoesNotFlickerSiblings(t *testing.T) {
	svc, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	if err := svc.SaveProfile(store.Profile{
		ID: "p1", Name: "校园网", Gateway: "https://vpn.example.edu", Method: "auth/psw", Username: "alice",
	}); err != nil {
		t.Fatal(err)
	}

	resources := []routing.Resource{
		{AppID: "app-a", AppName: "应用 A", Domain: "a.example.edu", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		{AppID: "app-b", AppName: "应用 B", Domain: "b.example.edu", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		{AppID: "app-c", AppName: "应用 C", Domain: "c.example.edu", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
	}
	st := svc.State()
	st.Profiles[0].Status = app.Online
	st.Profiles[0].Resources = resources

	w := newTestWorkspace(st)
	w.service = svc
	w.ctx = context.Background()

	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	var calls atomic.Int32
	w.setAppEnabled = func(profileID, appID string, enable bool) error {
		calls.Add(1)
		entered <- struct{}{}
		<-release
		if err := svc.SetEnabled(profileID, appID, enable); err != nil {
			return err
		}
		next := svc.State()
		next.Profiles[0].Status = app.Online
		next.Profiles[0].Resources = resources
		return nil
	}

	var c *ui.Context
	tt := ui.NewTester(func() {
		c = ui.Current()
		c.SetTheme(kit.LightTheme())
		ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill)).Children(func() {
			w.renderAppsPage()
		})
	}, 720, 480)
	defer tt.Close()

	swBBefore, ok := tt.AccessByRole(ui.RoleSwitch, "应用 B")
	if !ok || swBBefore.Disabled {
		t.Fatalf("expected 应用 B switch enabled initially, ok=%v info=%+v", ok, swBBefore)
	}
	swCBefore, ok := tt.AccessByRole(ui.RoleSwitch, "应用 C")
	if !ok || swCBefore.Disabled {
		t.Fatalf("expected 应用 C switch enabled initially, ok=%v info=%+v", ok, swCBefore)
	}
	bBeforePixels := cropRGBA(tt, swBBefore.Bounds)
	cBeforePixels := cropRGBA(tt, swCBefore.Bounds)

	// Trigger toggle on 应用 A and wait until the SetEnabled call is paused in flight.
	if err := tt.Click("应用 A"); err != nil {
		t.Fatalf("click 应用 A: %v", err)
	}
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SetEnabled to start")
	}

	tt.Frame()
	if w.busy.Peek() {
		t.Fatal("toggling an app switch must not set global w.busy")
	}
	// Duplicate click on 应用 A while in flight is ignored without disabling any switch.
	if err := tt.Click("应用 A"); err != nil {
		t.Fatalf("second click 应用 A: %v", err)
	}
	tt.Frame()
	if got := calls.Load(); got != 1 {
		t.Fatalf("in-flight duplicate click reached backend: calls=%d, want 1", got)
	}

	// Sibling switches (and even 应用 A itself) remain enabled and visually unchanged while in flight.
	for _, name := range []string{"应用 A", "应用 B", "应用 C"} {
		sw, ok := tt.AccessByRole(ui.RoleSwitch, name)
		if !ok || sw.Disabled {
			t.Fatalf("switch %q became disabled while 应用 A toggle was in flight: ok=%v info=%+v", name, ok, sw)
		}
	}
	bDuringPixels := cropRGBA(tt, swBBefore.Bounds)
	cDuringPixels := cropRGBA(tt, swCBefore.Bounds)
	if !bytes.Equal(bBeforePixels, bDuringPixels) {
		t.Fatal("应用 B switch pixels changed (flickered) while 应用 A toggle was in flight")
	}
	if !bytes.Equal(cBeforePixels, cDuringPixels) {
		t.Fatal("应用 C switch pixels changed (flickered) while 应用 A toggle was in flight")
	}

	// Complete the in-flight toggle and push updated state.
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for !svc.State().Profiles[0].Disabled["app-a"] {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for svc.SetEnabled to commit")
		}
		time.Sleep(5 * time.Millisecond)
	}
	next := svc.State()
	next.Profiles[0].Status = app.Online
	next.Profiles[0].Resources = resources
	c.Post(func() {
		w.state.Set(next)
	})
	tt.Advance(240 * time.Millisecond)

	swA, ok := tt.AccessByRole(ui.RoleSwitch, "应用 A")
	if !ok || swA.Checked {
		t.Fatalf("expected 应用 A switch unchecked after completion, ok=%v info=%+v", ok, swA)
	}

	assertCleanUI(t, tt)
}

func TestAppsPageExpandCollapseAnimation(t *testing.T) {
	resources := []routing.Resource{
		{AppID: "netdisk", AppName: "网盘", Domain: "pan.example.edu", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		{AppID: "netdisk", AppName: "网盘", Domain: "pan.example.edu", FirstPort: 8443, LastPort: 8443, Protocol: "tcp"},
		{AppID: "netdisk", AppName: "网盘", Domain: "pan.example.edu", FirstPort: 9443, LastPort: 9443, Protocol: "tcp"},
		{AppID: "netdisk", AppName: "网盘", Domain: "pan.example.edu", FirstPort: 10443, LastPort: 10443, Protocol: "tcp"},
	}
	st := app.State{Profiles: []app.ProfileState{{
		Profile: store.Profile{
			ID: "p1", Name: "公司内网", Gateway: "https://gw.example.edu:4430", Method: "auth/psw",
		},
		Status:    app.Online,
		Resources: resources,
	}}}
	w := newTestWorkspace(st)

	tt := ui.NewTester(func() {
		ui.Current().SetTheme(kit.LightTheme())
		ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill)).Children(func() {
			w.renderAppsPage()
		})
	}, 720, 480)
	defer tt.Close()

	collapsedCard, ok := tt.Find("app-card-netdisk")
	if !ok {
		t.Fatal("missing app-card-netdisk")
	}
	swCollapsed, ok := tt.AccessByRole(ui.RoleSwitch, "网盘")
	if !ok {
		t.Fatal("missing switch 网盘")
	}

	// Expand and check mid-animation height (~60ms) is strictly between collapsed and settled expanded heights.
	if err := tt.Click("展开 网盘"); err != nil {
		t.Fatalf("click expand: %v", err)
	}
	tt.Advance(60 * time.Millisecond)
	if !tt.Animating() {
		t.Fatal("expected expand transition to be animating at 60ms")
	}
	midExpandCard, ok := tt.Find("app-card-netdisk")
	if !ok {
		t.Fatal("missing app-card-netdisk mid-expand")
	}
	swMidExpand, ok := tt.AccessByRole(ui.RoleSwitch, "网盘")
	if !ok || swMidExpand.Bounds != swCollapsed.Bounds {
		t.Fatalf("switch moved mid-expand: collapsed=%+v mid=%+v", swCollapsed.Bounds, swMidExpand.Bounds)
	}

	tt.Advance(240 * time.Millisecond)
	if tt.Animating() {
		t.Fatal("expected expand transition to settle by 300ms")
	}
	expandedCard, ok := tt.Find("app-card-netdisk")
	if !ok {
		t.Fatal("missing app-card-netdisk after expand")
	}
	if !(collapsedCard.H < midExpandCard.H && midExpandCard.H < expandedCard.H) {
		t.Fatalf("expected strict intermediate expand height: collapsed=%v mid=%v expanded=%v",
			collapsedCard.H, midExpandCard.H, expandedCard.H)
	}
	swExpanded, ok := tt.AccessByRole(ui.RoleSwitch, "网盘")
	if !ok || swExpanded.Bounds != swCollapsed.Bounds {
		t.Fatalf("switch moved after expand: collapsed=%+v expanded=%+v", swCollapsed.Bounds, swExpanded.Bounds)
	}

	// Collapse and check mid-animation height is strictly between expanded and collapsed heights.
	if err := tt.Click("收起"); err != nil {
		t.Fatalf("click collapse: %v", err)
	}
	tt.Advance(60 * time.Millisecond)
	if !tt.Animating() {
		t.Fatal("expected collapse transition to be animating at 60ms")
	}
	midCollapseCard, ok := tt.Find("app-card-netdisk")
	if !ok {
		t.Fatal("missing app-card-netdisk mid-collapse")
	}
	if !(collapsedCard.H < midCollapseCard.H && midCollapseCard.H < expandedCard.H) {
		t.Fatalf("expected strict intermediate collapse height: collapsed=%v mid=%v expanded=%v",
			collapsedCard.H, midCollapseCard.H, expandedCard.H)
	}

	tt.Advance(240 * time.Millisecond)
	restoredCard, ok := tt.Find("app-card-netdisk")
	if !ok || !almostEqual(restoredCard.H, collapsedCard.H, 0.5) {
		t.Fatalf("expected collapsed height restored to %v, got %+v", collapsedCard.H, restoredCard)
	}

	assertCleanUI(t, tt)
}

func TestProfileCardConnectingSpinnerAndSettlesWhenOnline(t *testing.T) {
	st := app.State{Profiles: []app.ProfileState{{
		Profile: store.Profile{
			ID: "p1", Name: "公司内网", Gateway: "https://gw.example.edu:4430", Method: "auth/psw",
		},
		Status: app.Connecting,
	}}}
	w := newTestWorkspace(st)

	tt := ui.NewTester(func() {
		ui.Current().SetTheme(kit.LightTheme())
		ui.Column().Style(style.Width(style.Fill), style.Padding(16)).Children(func() {
			w.renderProfileCard("p1")
		})
	}, 720, 160)
	defer tt.Close()

	if _, ok := tt.AccessByRole(ui.RoleProgress, ""); !ok {
		t.Fatalf("expected RoleProgress spinner in status badge while Connecting, access=%+v", tt.AccessAll())
	}
	if !tt.FrameRequested() {
		t.Fatal("expected Connecting status spinner to request animation frames")
	}

	online := cloneState(st)
	online.Profiles[0].Status = app.Online
	w.state.Set(online)
	tt.Frame()

	if _, ok := tt.AccessByRole(ui.RoleProgress, ""); ok {
		t.Fatal("did not expect RoleProgress spinner when profile is Online")
	}
	if tt.FrameRequested() {
		t.Fatal("expected Online status badge to stop requesting animation frames")
	}

	assertCleanUI(t, tt)
}
