//go:build e2e

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"nelan/internal/app"
	"nelan/internal/network"
	"nelan/internal/routing"
	"nelan/internal/store"
	"nelan/internal/tun"
	workspace "nelan/internal/ui"
	"nelan/internal/vpn"
)

type autoClient struct {
	conn   net.Conn
	reader *bufio.Reader
	nextID int
}

type autoWindow struct {
	ID      int    `json:"id"`
	Title   string `json:"title"`
	Kind    string `json:"kind"`
	Focused bool   `json:"focused"`
	Visible bool   `json:"visible"`
}

type autoNode struct {
	ID     string `json:"id"`
	Parent string `json:"parent,omitempty"`
	Role   string `json:"role"`
	Key    any    `json:"key,omitempty"`
	Label  string `json:"label,omitempty"`
	Value  string `json:"value,omitempty"`
	Bounds struct {
		X      float64 `json:"x"`
		Y      float64 `json:"y"`
		Width  float64 `json:"width"`
		Height float64 `json:"height"`
	} `json:"bounds"`
	States  []string `json:"states,omitempty"`
	Actions []string `json:"actions,omitempty"`
}

type autoTree struct {
	Window int        `json:"window"`
	Focus  string     `json:"focus,omitempty"`
	Nodes  []autoNode `json:"nodes"`
}

func dialAutomationSocket(t *testing.T, sockPath string, procDone <-chan error) *autoClient {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		select {
		case err := <-procDone:
			t.Fatalf("nelan 进程在连接自动化套接字前已退出：%v", err)
		default:
		}
		conn, err := net.DialTimeout("unix", sockPath, time.Second)
		if err == nil {
			return &autoClient{
				conn:   conn,
				reader: bufio.NewReader(conn),
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("连接自动化套接字 %s 超时：%v", sockPath, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (c *autoClient) Close() error {
	if c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

func (c *autoClient) call(t *testing.T, method string, params any) json.RawMessage {
	t.Helper()
	c.nextID++
	req := map[string]any{
		"id":     c.nextID,
		"method": method,
	}
	if params != nil {
		req["params"] = params
	}
	line, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("序列化请求 %s 失败：%v", method, err)
	}
	_ = c.conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := c.conn.Write(append(line, '\n')); err != nil {
		t.Fatalf("发送请求 %s 失败：%v", method, err)
	}
	raw, err := c.reader.ReadBytes('\n')
	if err != nil {
		t.Fatalf("读取响应 %s 失败：%v", method, err)
	}
	var resp struct {
		ID     int             `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("解析响应 %s 失败：%v (raw=%q)", method, err, string(raw))
	}
	if resp.Error != nil {
		t.Fatalf("自动化方法 %s 返回错误 [%s]：%s", method, resp.Error.Code, resp.Error.Message)
	}
	return resp.Result
}

func (c *autoClient) windows(t *testing.T) []autoWindow {
	t.Helper()
	raw := c.call(t, "windows", nil)
	var out struct {
		Windows []autoWindow `json:"windows"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("解析 windows 响应失败：%v", err)
	}
	return out.Windows
}

func (c *autoClient) idle(t *testing.T, winID int) {
	t.Helper()
	c.call(t, "idle", map[string]any{
		"window":  winID,
		"timeout": 8000,
	})
}

func (c *autoClient) tree(t *testing.T, winID int) autoTree {
	t.Helper()
	raw := c.call(t, "tree", map[string]any{"window": winID})
	var out autoTree
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("解析 tree 响应失败：%v", err)
	}
	return out
}

func (c *autoClient) pressKey(t *testing.T, winID int, key string) {
	t.Helper()
	c.call(t, "act", map[string]any{
		"window": winID,
		"key":    key,
		"action": "press",
	})
}

func (c *autoClient) pressID(t *testing.T, winID int, id string) {
	t.Helper()
	c.call(t, "act", map[string]any{
		"window": winID,
		"id":     id,
		"action": "press",
	})
}

func (c *autoClient) setValue(t *testing.T, winID int, key, text string) {
	t.Helper()
	c.call(t, "act", map[string]any{
		"window": winID,
		"key":    key,
		"action": "setValue",
		"text":   text,
	})
}

func (c *autoClient) pointerMove(t *testing.T, winID int, x, y float64) {
	t.Helper()
	c.call(t, "input", map[string]any{
		"window": winID,
		"events": []map[string]any{
			{
				"type": "pointerMove",
				"x":    x,
				"y":    y,
			},
		},
	})
}

func (c *autoClient) capturePNG(t *testing.T, winID int) []byte {
	t.Helper()
	raw := c.call(t, "capture", map[string]any{"window": winID})
	var out struct {
		PNG    []byte `json:"png"`
		Width  int    `json:"width"`
		Height int    `json:"height"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("解析 capture 响应失败：%v", err)
	}
	if len(out.PNG) == 0 || out.Width <= 0 || out.Height <= 0 {
		t.Fatalf("capture 返回空图像：bytes=%d size=%dx%d", len(out.PNG), out.Width, out.Height)
	}
	if _, err := png.DecodeConfig(bytes.NewReader(out.PNG)); err != nil {
		t.Fatalf("capture 返回的不是有效 PNG：%v", err)
	}
	return out.PNG
}

func treeHasKey(tr autoTree, key string) bool {
	for _, n := range tr.Nodes {
		if k, ok := n.Key.(string); ok && k == key {
			return true
		}
	}
	return false
}

func treeHasLabel(tr autoTree, want string) bool {
	for _, n := range tr.Nodes {
		if strings.Contains(n.Label, want) || strings.Contains(n.Value, want) {
			return true
		}
	}
	return false
}

func tryFindNodeByKey(tr autoTree, key string) (autoNode, bool) {
	for _, n := range tr.Nodes {
		if k, ok := n.Key.(string); ok && k == key {
			return n, true
		}
	}
	return autoNode{}, false
}

func findNodeByKey(t *testing.T, tr autoTree, key string) autoNode {
	t.Helper()
	if n, ok := tryFindNodeByKey(tr, key); ok {
		return n
	}
	t.Fatalf("UI 树中未找到 key=%q", key)
	return autoNode{}
}

func nodeHasState(n autoNode, state string) bool {
	for _, s := range n.States {
		if s == state {
			return true
		}
	}
	return false
}

func assertNear(t *testing.T, name string, got, want, tol float64) {
	t.Helper()
	diff := got - want
	if diff < 0 {
		diff = -diff
	}
	if diff > tol {
		t.Fatalf("%s 超出容差：got=%.2f, want=%.2f (tol=%.2f)", name, got, want, tol)
	}
}

func savePNGBytesIfConfigured(t *testing.T, name string, data []byte) {
	t.Helper()
	dir := strings.TrimSpace(os.Getenv("NELAN_SCREENSHOT_DIR"))
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("创建截图目录失败：%v", err)
	}
	outPath := filepath.Join(dir, name)
	if err := os.WriteFile(outPath, data, 0o644); err != nil {
		t.Fatalf("写入截图 %s 失败：%v", outPath, err)
	}
	t.Logf("saved screenshot: %s (%d bytes)", outPath, len(data))
}

func saveImageIfConfigured(t *testing.T, name string, img image.Image) {
	t.Helper()
	if img == nil || img.Bounds().Dx() <= 0 || img.Bounds().Dy() <= 0 {
		t.Fatalf("截图 %s 图像为空", name)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("编码截图 %s 失败：%v", name, err)
	}
	savePNGBytesIfConfigured(t, name, buf.Bytes())
}

func TestE2EAutomationLiveWindow(t *testing.T) {
	binName := "nelan-e2e"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)

	buildCmd := exec.Command("go", "build", "-tags", "e2e", "-o", binPath, ".")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("构建 e2e 可执行文件失败：%v\n%s", err, string(out))
	}

	cfgDir := t.TempDir()
	socksPort := reserveFreeLoopbackPort(t)
	cfg := store.Config{
		Version: 1,
		Profiles: []store.Profile{
			{
				ID:        "hq",
				Name:      "总部办公网",
				Gateway:   "vpn.hq.example.com",
				Method:    "auth/psw",
				Username:  "zhangsan",
				Domain:    "hq.example.com",
				Remember:  true,
				AutoLogin: false,
			},
			{
				ID:        "dev",
				Name:      "研发内网",
				Gateway:   "vpn.dev.example.com",
				Method:    "auth/smsCheckCode",
				Phone:     "13800138000",
				Remember:  true,
				AutoLogin: false,
			},
		},
		Settings: store.Settings{
			ListenAddress:              "127.0.0.1",
			SOCKSPort:                  socksPort,
			SOCKSEnabled:               store.BoolPtr(true),
			HealthCheckIntervalSeconds: 60,
			AutoReconnect:              store.BoolPtr(true),
		},
	}
	if err := store.Save(filepath.Join(cfgDir, "config.json"), cfg); err != nil {
		t.Fatalf("写入临时配置失败：%v", err)
	}

	// Keep the Unix socket path short for Windows AF_UNIX sun_path limits.
	sockDir, err := os.MkdirTemp("", "mg-")
	if err != nil {
		t.Fatalf("创建临时 socket 目录失败：%v", err)
	}
	defer os.RemoveAll(sockDir)
	sockPath := filepath.Join(sockDir, "a.sock")

	var stderrBuf bytes.Buffer
	cmd := exec.Command(binPath)
	cmd.Stderr = &stderrBuf
	cmd.Env = append(os.Environ(),
		"MYGO_AUTOMATION="+sockPath,
		"NELAN_CONFIG_DIR="+cfgDir,
		"NELAN_DISABLE_AUTO_UPDATE=1",
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("启动 %s 失败：%v", binPath, err)
	}

	procDone := make(chan error, 1)
	go func() {
		procDone <- cmd.Wait()
	}()

	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-procDone:
		case <-time.After(5 * time.Second):
		}
	})

	client := dialAutomationSocket(t, sockPath, procDone)
	defer client.Close()

	// Wait for the native content window to appear and become visible.
	var winID int
	deadline := time.Now().Add(15 * time.Second)
	for {
		ws := client.windows(t)
		for _, w := range ws {
			if w.Kind == "content" && w.Visible {
				winID = w.ID
				break
			}
		}
		if winID != 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待主窗口就绪超时，当前 windows=%+v，stderr=%s", ws, stderrBuf.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	client.idle(t, winID)
	homeTree := client.tree(t, winID)
	for _, wantKey := range []string{"sidebar", "sidebar-logo", "sidebar-toggle", "main-card", "nav-home", "nav-apps", "nav-override", "nav-logs", "nav-settings", "btn-add-profile", "home-socks-icon", "home-proxy-icon"} {
		if !treeHasKey(homeTree, wantKey) {
			t.Fatalf("首页 UI 树缺少 key %q", wantKey)
		}
	}
	for _, wantLabel := range []string{"nelan", "总部办公网", "研发内网"} {
		if !treeHasLabel(homeTree, wantLabel) {
			t.Fatalf("首页 UI 树缺少标签 %q", wantLabel)
		}
	}

	assertCommonPageGeometry := func(pageName string, tr autoTree, ctrlKeys ...string) {
		t.Helper()
		if treeHasKey(tr, "page-header") {
			t.Fatalf("[%s] 不应再存在 page-header 节点", pageName)
		}
		if treeHasKey(tr, "page-title") {
			t.Fatalf("[%s] 不应再存在 page-title 节点", pageName)
		}
		sb := findNodeByKey(t, tr, "sidebar")
		mainCard := findNodeByKey(t, tr, "main-card")
		logo := findNodeByKey(t, tr, "sidebar-logo")
		logoImg := findNodeByKey(t, tr, "sidebar-logo-image")
		assertNear(t, pageName+" sidebar.Y", sb.Bounds.Y, 32, 0.5)
		assertNear(t, pageName+" main-card.Y vs sidebar.Y", mainCard.Bounds.Y, sb.Bounds.Y, 0.5)
		for _, ctrlKey := range ctrlKeys {
			btn := findNodeByKey(t, tr, ctrlKey)
			if btn.Bounds.Width <= 0 || btn.Bounds.Height <= 0 {
				t.Fatalf("[%s] 控件 %q 尺寸异常: %+v", pageName, ctrlKey, btn.Bounds)
			}
			if btn.Bounds.Y < 32 {
				t.Fatalf("[%s] 控件 %q 顶边 %.2f 侵入 32px 标题栏控件区", pageName, ctrlKey, btn.Bounds.Y)
			}
			if btn.Bounds.X < mainCard.Bounds.X-0.5 ||
				btn.Bounds.Y < mainCard.Bounds.Y-0.5 ||
				btn.Bounds.X+btn.Bounds.Width > mainCard.Bounds.X+mainCard.Bounds.Width+0.5 ||
				btn.Bounds.Y+btn.Bounds.Height > mainCard.Bounds.Y+mainCard.Bounds.Height+0.5 {
				t.Fatalf("[%s] 控件 %q 越出 main-card (%+v): %+v", pageName, ctrlKey, mainCard.Bounds, btn.Bounds)
			}
			t.Logf("[%s] %s bounds=(%.2f, %.2f, %.2fx%.2f)",
				pageName, ctrlKey, btn.Bounds.X, btn.Bounds.Y, btn.Bounds.Width, btn.Bounds.Height)
		}
		t.Logf("[%s] sidebar.Y=%.2f main-card=(%.2f, %.2f, %.2fx%.2f) sidebar-logo=(%.2f, %.2f, %.2fx%.2f) sidebar-logo-image=(%.2f, %.2f, %.2fx%.2f)",
			pageName, sb.Bounds.Y,
			mainCard.Bounds.X, mainCard.Bounds.Y, mainCard.Bounds.Width, mainCard.Bounds.Height,
			logo.Bounds.X, logo.Bounds.Y, logo.Bounds.Width, logo.Bounds.Height,
			logoImg.Bounds.X, logoImg.Bounds.Y, logoImg.Bounds.Width, logoImg.Bounds.Height)
	}

	assertCommonPageGeometry("Home", homeTree, "btn-add-profile")

	// Verify sidebar-toggle sits directly above nav-settings at the bottom of the sidebar.
	toggleNode := findNodeByKey(t, homeTree, "sidebar-toggle")
	settingsNode := findNodeByKey(t, homeTree, "nav-settings")
	if toggleNode.Bounds.Y+toggleNode.Bounds.Height >= settingsNode.Bounds.Y {
		t.Fatalf("sidebar-toggle 应位于 nav-settings 正上方：toggle=%+v settings=%+v", toggleNode.Bounds, settingsNode.Bounds)
	}
	assertNear(t, "sidebar-toggle.X vs nav-settings.X", toggleNode.Bounds.X, settingsNode.Bounds.X, 0.5)

	socksIcon := findNodeByKey(t, homeTree, "home-socks-icon")
	proxyIcon := findNodeByKey(t, homeTree, "home-proxy-icon")
	assertNear(t, "home-socks-icon.X vs home-proxy-icon.X", socksIcon.Bounds.X, proxyIcon.Bounds.X, 0.5)
	assertNear(t, "home-socks-icon.Width vs home-proxy-icon.Width", socksIcon.Bounds.Width, proxyIcon.Bounds.Width, 0.5)
	assertNear(t, "home-socks-icon.Height vs home-proxy-icon.Height", socksIcon.Bounds.Height, proxyIcon.Bounds.Height, 0.5)
	t.Logf("[Home] home-socks-icon bounds=(%.2f, %.2f, %.2f x %.2f), home-proxy-icon bounds=(%.2f, %.2f, %.2f x %.2f)",
		socksIcon.Bounds.X, socksIcon.Bounds.Y, socksIcon.Bounds.Width, socksIcon.Bounds.Height,
		proxyIcon.Bounds.X, proxyIcon.Bounds.Y, proxyIcon.Bounds.Width, proxyIcon.Bounds.Height)

	// 1. Live Home (expanded)
	savePNGBytesIfConfigured(t, "live_01_home.png", client.capturePNG(t, winID))

	// Hover SOCKS5 card and System Proxy card on Home
	client.pointerMove(t, winID, socksIcon.Bounds.X+socksIcon.Bounds.Width/2, socksIcon.Bounds.Y+socksIcon.Bounds.Height/2)
	client.idle(t, winID)
	savePNGBytesIfConfigured(t, "live_01b_home_hover_socks.png", client.capturePNG(t, winID))

	client.pointerMove(t, winID, proxyIcon.Bounds.X+proxyIcon.Bounds.Width/2, proxyIcon.Bounds.Y+proxyIcon.Bounds.Height/2)
	client.idle(t, winID)
	savePNGBytesIfConfigured(t, "live_01c_home_hover_proxy.png", client.capturePNG(t, winID))

	// Record expanded sidebar & nav/logo/toggle bounds before collapsing.
	sidebarExpanded := findNodeByKey(t, homeTree, "sidebar")
	assertNear(t, "expanded sidebar.Width", sidebarExpanded.Bounds.Width, 212, 0.5)
	stablePosKeys := []string{
		"sidebar-logo",
		"sidebar-logo-image",
		"nav-home",
		"nav-apps",
		"nav-override",
		"nav-logs",
		"sidebar-toggle",
		"nav-settings",
	}
	for _, iconKey := range []string{"nav-home-icon", "nav-apps-icon", "nav-override-icon", "nav-logs-icon", "sidebar-toggle-icon", "nav-settings-icon"} {
		if _, ok := tryFindNodeByKey(homeTree, iconKey); ok {
			stablePosKeys = append(stablePosKeys, iconKey)
		}
	}
	expandedPos := make(map[string]autoNode, len(stablePosKeys))
	for _, k := range stablePosKeys {
		expandedPos[k] = findNodeByKey(t, homeTree, k)
	}

	// 2. Collapse sidebar via bottom sidebar-toggle
	client.pressKey(t, winID, "sidebar-toggle")
	client.idle(t, winID)
	collapsedTree := client.tree(t, winID)
	sidebarCollapsed := findNodeByKey(t, collapsedTree, "sidebar")
	assertNear(t, "collapsed sidebar.Width", sidebarCollapsed.Bounds.Width, 68, 0.5)
	sidebarLogoCollapsed := findNodeByKey(t, collapsedTree, "sidebar-logo")
	sidebarToggleCollapsed := findNodeByKey(t, collapsedTree, "sidebar-toggle")
	if sidebarToggleCollapsed.Label != "展开侧边栏" {
		t.Fatalf("折叠侧边栏后 sidebar-toggle 标签应为「展开侧边栏」，got=%q", sidebarToggleCollapsed.Label)
	}
	if nodeHasState(sidebarToggleCollapsed, "disabled") {
		t.Fatalf("折叠侧边栏后 sidebar-toggle 应保持可用状态，states=%v", sidebarToggleCollapsed.States)
	}
	for _, k := range stablePosKeys {
		got := findNodeByKey(t, collapsedTree, k)
		want := expandedPos[k]
		assertNear(t, k+" collapsed X", got.Bounds.X, want.Bounds.X, 0.5)
		assertNear(t, k+" collapsed Y", got.Bounds.Y, want.Bounds.Y, 0.5)
	}
	t.Logf("[Sidebar Collapsed] width=%.2f, sidebar-logo=(%.2f, %.2f, %.2fx%.2f), sidebar-toggle=(%.2f, %.2f, %.2fx%.2f)",
		sidebarCollapsed.Bounds.Width,
		sidebarLogoCollapsed.Bounds.X, sidebarLogoCollapsed.Bounds.Y,
		sidebarLogoCollapsed.Bounds.Width, sidebarLogoCollapsed.Bounds.Height,
		sidebarToggleCollapsed.Bounds.X, sidebarToggleCollapsed.Bounds.Y,
		sidebarToggleCollapsed.Bounds.Width, sidebarToggleCollapsed.Bounds.Height,
	)
	savePNGBytesIfConfigured(t, "live_home_collapsed.png", client.capturePNG(t, winID))

	// Expand sidebar again via bottom sidebar-toggle
	client.pressKey(t, winID, "sidebar-toggle")
	client.idle(t, winID)
	expandedTree := client.tree(t, winID)
	sidebarReexpanded := findNodeByKey(t, expandedTree, "sidebar")
	assertNear(t, "re-expanded sidebar.Width", sidebarReexpanded.Bounds.Width, 212, 0.5)
	for _, k := range stablePosKeys {
		got := findNodeByKey(t, expandedTree, k)
		want := expandedPos[k]
		assertNear(t, k+" re-expanded X", got.Bounds.X, want.Bounds.X, 0.5)
		assertNear(t, k+" re-expanded Y", got.Bounds.Y, want.Bounds.Y, 0.5)
	}

	// 3. Open Add Profile modal
	client.pressKey(t, winID, "btn-add-profile")
	client.idle(t, winID)
	modalTree := client.tree(t, winID)
	if !treeHasKey(modalTree, "btn-save-profile") || !treeHasKey(modalTree, "btn-cancel-profile") {
		t.Fatalf("打开添加接入点弹窗后缺少保存/取消按钮")
	}
	savePNGBytesIfConfigured(t, "live_03_add_profile_modal.png", client.capturePNG(t, winID))

	// Exercise the real detector from the native window against a public
	// authConfig fixture. The default is deliberately not the first source.
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/passport/v1/public/authConfig" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, `{"code":0,"data":{
			"firstAuth":["auth/psw"],"defaultDomain":"local",
			"authServerInfoList":[
				{"authType":"auth/psw","authName":"企业统一身份认证","loginDomain":"corp"},
				{"authType":"auth/smsCheckCode","authName":"短信验证","loginDomain":"sms"},
				{"authType":"auth/psw","authName":"本地密码认证","loginDomain":"local"}
			]}}`)
	}))
	defer gateway.Close()
	client.setValue(t, winID, "field-profile-gateway", gateway.URL)
	client.pressKey(t, winID, "btn-detect-gateway")
	for until := time.Now().Add(5 * time.Second); ; {
		client.idle(t, winID)
		tree := client.tree(t, winID)
		if domain, ok := tryFindNodeByKey(tree, "field-profile-domain"); ok && domain.Value == "本地密码认证 · local" {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("网关默认认证域未选中，当前值 %q", findNodeByKey(t, tree, "field-profile-domain").Value)
		}
	}
	client.pressKey(t, winID, "field-profile-domain")
	client.idle(t, winID)
	options := client.tree(t, winID)
	savePNGBytesIfConfigured(t, "live_03b_auth_domains.png", client.capturePNG(t, winID))
	if treeHasLabel(options, "短信验证") {
		t.Fatal("认证域中出现了仅用于二次验证的短信方式")
	}
	var corpID string
	for _, n := range options.Nodes {
		if n.Label == "企业统一身份认证 · corp" {
			corpID = n.ID
			break
		}
	}
	if corpID == "" {
		t.Fatal("认证域菜单缺少企业统一身份认证")
	}
	client.pressID(t, winID, corpID)
	client.idle(t, winID)
	if got := findNodeByKey(t, client.tree(t, winID), "field-profile-domain").Value; got != "企业统一身份认证 · corp" {
		t.Fatalf("切换认证域后的显示值 = %q", got)
	}

	// Only the explicitly revealed field should expose its value.
	const demo = "Nelan-Demo-123"
	client.setValue(t, winID, "field-profile-password", demo)
	client.idle(t, winID)
	for i, masked := range []bool{true, false, true} {
		if i > 0 {
			client.pressKey(t, winID, "field-profile-password-visibility")
			client.idle(t, winID)
		}
		tree := client.tree(t, winID)
		field := findNodeByKey(t, tree, "field-profile-password")
		if nodeHasState(field, "password") != masked || masked && field.Value != "" || !masked && field.Value != demo {
			t.Fatalf("密码输入框显示状态错误，期望遮挡=%t", masked)
		}
		if !nodeHasState(findNodeByKey(t, tree, "field-profile-spa"), "password") {
			t.Fatal("切换密码显示不应同时显示安全码")
		}
		if i == 0 {
			savePNGBytesIfConfigured(t, "live_03c_password_masked.png", client.capturePNG(t, winID))
		} else if !masked {
			savePNGBytesIfConfigured(t, "live_03d_password_revealed.png", client.capturePNG(t, winID))
		}
		label := findNodeByKey(t, tree, "field-profile-password-visibility").Label
		if masked && label != "显示密码" || !masked && label != "隐藏密码" {
			t.Fatalf("密码可见性按钮文案错误 %q", label)
		}
	}

	// Close modal
	client.pressKey(t, winID, "btn-cancel-profile")
	client.idle(t, winID)
	if afterClose := client.tree(t, winID); treeHasKey(afterClose, "btn-save-profile") {
		t.Fatalf("关闭弹窗后仍检测到 btn-save-profile")
	}

	// 4. Apps page
	client.pressKey(t, winID, "nav-apps")
	client.idle(t, winID)
	appsTree := client.tree(t, winID)
	if !treeHasLabel(appsTree, "接入点未连接") {
		t.Fatalf("切换到应用页面后未显示预期内容")
	}
	assertCommonPageGeometry("Apps", appsTree, "apps-profile-tabs")
	savePNGBytesIfConfigured(t, "live_04_apps.png", client.capturePNG(t, winID))

	// 4b. Override page
	client.pressKey(t, winID, "nav-override")
	client.idle(t, winID)
	overrideTree := client.tree(t, winID)
	if !treeHasKey(overrideTree, "btn-copy-override") || !treeHasLabel(overrideTree, "YAML 覆写") {
		t.Fatalf("切换到覆写页面后未显示预期内容")
	}
	assertCommonPageGeometry("Override", overrideTree, "btn-copy-override")
	for _, ctrlKey := range []string{"select-override-scope", "input-override-proxy-name", "input-route-test", "btn-run-route-test", "btn-copy-override"} {
		ctrlNode := findNodeByKey(t, overrideTree, ctrlKey)
		assertNear(t, "Override "+ctrlKey+".Height", ctrlNode.Bounds.Height, 36, 0.5)
		t.Logf("[Override] %s bounds=(%.2f, %.2f, %.2f x %.2f)", ctrlKey, ctrlNode.Bounds.X, ctrlNode.Bounds.Y, ctrlNode.Bounds.Width, ctrlNode.Bounds.Height)
	}
	savePNGBytesIfConfigured(t, "live_04b_override.png", client.capturePNG(t, winID))
	client.pressKey(t, winID, "btn-copy-override")
	client.idle(t, winID)
	if afterCopy := client.tree(t, winID); !treeHasLabel(afterCopy, "已复制") {
		t.Fatalf("点击 btn-copy-override 后未显示「已复制」状态")
	}

	// 5. Logs page
	client.pressKey(t, winID, "nav-logs")
	client.idle(t, winID)
	logsTree := client.tree(t, winID)
	if !treeHasKey(logsTree, "switch-auto-scroll") {
		t.Fatalf("切换到日志页面后缺少 switch-auto-scroll")
	}
	assertCommonPageGeometry("Logs", logsTree, "switch-auto-scroll", "btn-copy-logs", "btn-clear-logs")
	savePNGBytesIfConfigured(t, "live_05_logs.png", client.capturePNG(t, winID))
	clearLogsNode := findNodeByKey(t, logsTree, "btn-clear-logs")
	if !nodeHasState(clearLogsNode, "disabled") {
		client.pressKey(t, winID, "btn-clear-logs")
		client.idle(t, winID)
		if afterClear := client.tree(t, winID); !treeHasLabel(afterClear, "暂无运行日志") {
			t.Fatalf("点击 btn-clear-logs 后未显示「暂无运行日志」")
		}
	}

	// 6. Settings page
	client.pressKey(t, winID, "nav-settings")
	client.idle(t, winID)
	settingsTree := client.tree(t, winID)
	if !treeHasLabel(settingsTree, "网络与代理") {
		t.Fatalf("切换到设置页面后缺少「网络与代理」")
	}
	if treeHasKey(settingsTree, "btn-save-settings") || treeHasKey(settingsTree, "btn-reset-settings") || treeHasLabel(settingsTree, "保存设置") {
		t.Fatalf("设置页面不应再存在手动保存/重置按钮")
	}
	if treeHasKey(settingsTree, "select-routing-mode") || treeHasLabel(settingsTree, "分流模式") {
		t.Fatalf("设置页面不应再存在「分流模式」选择器")
	}
	assertCommonPageGeometry("Settings", settingsTree, "input-listen-addr", "input-socks-port", "switch-socks-enabled", "switch-auto-reconnect")
	savePNGBytesIfConfigured(t, "live_06_settings.png", client.capturePNG(t, winID))

	if runtime.GOOS == "windows" {
		const key = "switch-monochrome-tray"
		for _, want := range []bool{true, false} {
			client.pressKey(t, winID, key)
			client.idle(t, winID)
			sw := findNodeByKey(t, client.tree(t, winID), key)
			cfg, err := store.Load(filepath.Join(cfgDir, "config.json"))
			if err != nil || cfg.MonochromeTray != want || nodeHasState(sw, "checked") != want {
				t.Fatalf("tray switch want %t, states=%v saved=%t err=%v", want, sw.States, cfg.MonochromeTray, err)
			}
		}
	}

	// Verify discrete controls save immediately.
	client.pressKey(t, winID, "switch-auto-reconnect")
	client.idle(t, winID)
	if sw := findNodeByKey(t, client.tree(t, winID), "switch-auto-reconnect"); nodeHasState(sw, "checked") {
		t.Fatalf("点击 switch-auto-reconnect 后应取消选中：states=%v", sw.States)
	}

	client.pressKey(t, winID, "switch-socks-enabled")
	client.idle(t, winID)
	if sw := findNodeByKey(t, client.tree(t, winID), "switch-socks-enabled"); nodeHasState(sw, "checked") {
		t.Fatalf("点击 switch-socks-enabled 后应取消选中：states=%v", sw.States)
	}

	// Verify text fields auto-save after 350ms debounce.
	nextPort := reserveFreeLoopbackPort(t)
	client.setValue(t, winID, "input-listen-addr", "localhost")
	client.setValue(t, winID, "input-socks-port", strconv.Itoa(nextPort))
	time.Sleep(500 * time.Millisecond)
	client.idle(t, winID)

	updatedTree := client.tree(t, winID)
	if addrNode := findNodeByKey(t, updatedTree, "input-listen-addr"); addrNode.Value != "localhost" {
		t.Fatalf("input-listen-addr value = %q, want localhost", addrNode.Value)
	}
	if portNode := findNodeByKey(t, updatedTree, "input-socks-port"); portNode.Value != strconv.Itoa(nextPort) {
		t.Fatalf("input-socks-port value = %q, want %d", portNode.Value, nextPort)
	}

	diskCfg, err := store.Load(filepath.Join(cfgDir, "config.json"))
	if err != nil {
		t.Fatalf("读取自动保存后的 config.json 失败：%v", err)
	}
	if diskCfg.Settings.ListenAddress != "localhost" ||
		diskCfg.Settings.SOCKSPort != nextPort ||
		diskCfg.Settings.IsSOCKSEnabled() ||
		diskCfg.Settings.IsAutoReconnect() {
		t.Fatalf("自动保存写入磁盘的设置不匹配：%+v", diskCfg.Settings)
	}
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

func TestE2ECancelAutoLoginLiveWindow(t *testing.T) {
	binName := "nelan-e2e-cancel"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)

	buildCmd := exec.Command("go", "build", "-tags", "e2e", "-o", binPath, ".")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("构建 e2e 可执行文件失败：%v\n%s", err, string(out))
	}

	runCase := func(t *testing.T, gatewayURL, cancelKey string) {
		t.Helper()
		cfgDir := t.TempDir()
		socksPort := reserveFreeLoopbackPort(t)
		cfg := store.Config{
			Version: 1,
			Profiles: []store.Profile{
				{
					ID:        "p1",
					Name:      "自动登录测试网关",
					Gateway:   gatewayURL,
					Method:    "auth/smsCheckCode",
					Phone:     "13800138000",
					Domain:    "example.com",
					Remember:  false,
					AutoLogin: true,
				},
			},
			Settings: store.Settings{
				ListenAddress:              "127.0.0.1",
				SOCKSPort:                  socksPort,
				SOCKSEnabled:               store.BoolPtr(true),
				HealthCheckIntervalSeconds: 60,
				AutoReconnect:              store.BoolPtr(true),
			},
		}
		if err := store.Save(filepath.Join(cfgDir, "config.json"), cfg); err != nil {
			t.Fatalf("写入临时配置失败：%v", err)
		}

		// Keep the Unix socket path short for Windows AF_UNIX sun_path limits.
		sockDir, err := os.MkdirTemp("", "mg-")
		if err != nil {
			t.Fatalf("创建临时 socket 目录失败：%v", err)
		}
		defer os.RemoveAll(sockDir)
		sockPath := filepath.Join(sockDir, "a.sock")

		var outBuf bytes.Buffer
		cmd := exec.Command(binPath)
		cmd.Stdout = &outBuf
		cmd.Stderr = &outBuf
		cmd.Env = append(os.Environ(),
			"MYGO_AUTOMATION="+sockPath,
			"NELAN_CONFIG_DIR="+cfgDir,
			"NELAN_DISABLE_AUTO_UPDATE=1",
		)
		if err := cmd.Start(); err != nil {
			t.Fatalf("启动 %s 失败：%v", binPath, err)
		}

		procDone := make(chan error, 1)
		go func() {
			procDone <- cmd.Wait()
		}()
		t.Cleanup(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			select {
			case <-procDone:
			case <-time.After(5 * time.Second):
			}
		})

		client := dialAutomationSocket(t, sockPath, procDone)
		defer client.Close()

		var winID int
		deadline := time.Now().Add(15 * time.Second)
		for {
			ws := client.windows(t)
			for _, w := range ws {
				if w.Kind == "content" && w.Visible {
					winID = w.ID
					break
				}
			}
			if winID != 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("等待主窗口就绪超时，out=%s", outBuf.String())
			}
			time.Sleep(50 * time.Millisecond)
		}

		deadline = time.Now().Add(10 * time.Second)
		for {
			select {
			case err := <-procDone:
				t.Fatalf("取消前进程已退出：err=%v\n%s", err, outBuf.String())
			default:
			}
			tr := client.tree(t, winID)
			if treeHasKey(tr, cancelKey) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("等待控件 %q 超时；out=%s", cancelKey, outBuf.String())
			}
			time.Sleep(50 * time.Millisecond)
		}

		client.pressKey(t, winID, cancelKey)

		select {
		case err := <-procDone:
			t.Fatalf("点击 %q 后进程意外退出：err=%v\n%s", cancelKey, err, outBuf.String())
		case <-time.After(1500 * time.Millisecond):
		}

		client.idle(t, winID)
		tr := client.tree(t, winID)
		if !treeHasKey(tr, "btn-login-p1") {
			t.Fatalf("取消登录后应恢复 btn-login-p1，当前节点数=%d，out=%s", len(tr.Nodes), outBuf.String())
		}
		if treeHasKey(tr, "btn-cancel-challenge") || treeHasKey(tr, "btn-cancel-login-p1") {
			t.Fatalf("取消登录后不应仍显示取消登录按钮：%s", outBuf.String())
		}
	}

	t.Run("HomeCardCancelWhileConnecting", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-release
		}))
		defer srv.Close()
		defer close(release)
		runCase(t, srv.URL, "btn-cancel-login-p1")
	})

	t.Run("ChallengeModalCancelSMS", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/public/manifest":
				_, _ = io.WriteString(w, `{"code":0,"data":{}}`)
			case "/passport/v1/public/authConfig":
				_, _ = io.WriteString(w, `{"code":0,"data":{"isLogin":0,"csrfToken":"csrf1","antiReplayRand":"rand1","authServerInfoList":[{"authType":"auth/smsCheckCode","loginDomain":"example.com","authName":"SMS","authId":"1"}]}}`)
			case "/passport/v1/public/sendSms":
				_, _ = io.WriteString(w, `{"code":0,"data":{"tips":"sent","graphCheckCodeEnable":0}}`)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()
		runCase(t, srv.URL, "btn-cancel-challenge")
	})
}

func TestE2ECleanQuitExitsWithoutCrashOrHang(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		t.Skip("real window quit E2E runs on desktop platforms")
	}

	tmpDir := t.TempDir()
	binName := "nelan-e2e-quit"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(tmpDir, binName)
	buildCmd := exec.Command("go", "build", "-tags", "e2e", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build e2e binary: %v\n%s", err, out)
	}

	cfgDir := filepath.Join(tmpDir, "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockDir, err := os.MkdirTemp("", "mg-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	sockPath := filepath.Join(sockDir, "a.sock")

	cmd := exec.Command(binPath)
	cmd.Env = append(os.Environ(),
		"NELAN_CONFIG_DIR="+cfgDir,
		"NELAN_DISABLE_AUTO_UPDATE=1",
		"NELAN_E2E_REQUEST_QUIT=1",
		"MYGO_AUTOMATION="+sockPath,
	)
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start e2e binary: %v", err)
	}
	procDone := make(chan error, 1)
	go func() { procDone <- cmd.Wait() }()
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}()

	client := dialAutomationSocket(t, sockPath, procDone)
	defer client.Close()

	var winID int
	deadline := time.Now().Add(15 * time.Second)
	for {
		wins := client.windows(t)
		if len(wins) > 0 {
			winID = wins[0].ID
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for window; out=%s", outBuf.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	deadline = time.Now().Add(10 * time.Second)
	for {
		tr := client.tree(t, winID)
		if treeHasKey(tr, "btn-quit-confirm") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for btn-quit-confirm; out=%s", outBuf.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Start a second instance with --wait-pid <parentPID> before confirming quit,
	// mirroring the UAC relaunch handoff so it waits for process 1 to exit and
	// release the single-instance lock before opening its own window.
	sockPath2 := filepath.Join(sockDir, "b.sock")
	cmd2 := exec.Command(binPath, "--wait-pid", strconv.Itoa(cmd.Process.Pid))
	cmd2.Env = append(os.Environ(),
		"NELAN_CONFIG_DIR="+cfgDir,
		"NELAN_DISABLE_AUTO_UPDATE=1",
		"MYGO_AUTOMATION="+sockPath2,
	)
	var outBuf2 bytes.Buffer
	cmd2.Stdout = &outBuf2
	cmd2.Stderr = &outBuf2
	if err := cmd2.Start(); err != nil {
		t.Fatalf("start second e2e binary: %v", err)
	}
	procDone2 := make(chan error, 1)
	go func() { procDone2 <- cmd2.Wait() }()
	defer func() {
		if cmd2.Process != nil {
			_ = cmd2.Process.Kill()
		}
	}()

	client.pressKey(t, winID, "btn-quit-confirm")

	select {
	case err := <-procDone:
		if err != nil {
			t.Fatalf("process exited with error after clean quit: %v\nout=%s", err, outBuf.String())
		}
	case <-time.After(8 * time.Second):
		t.Fatalf("process hung for 8s after clean quit (ExitProcess deadlock); out=%s", outBuf.String())
	}

	crashLog := filepath.Join(cfgDir, "logs", "crash.log")
	if data, err := os.ReadFile(crashLog); err == nil && len(bytes.TrimSpace(data)) > 0 {
		t.Fatalf("clean quit produced non-empty crash.log (%d bytes):\n%s", len(data), string(data[:min(len(data), 1200)]))
	}

	client2 := dialAutomationSocket(t, sockPath2, procDone2)
	defer client2.Close()
	deadline = time.Now().Add(10 * time.Second)
	for {
		if len(client2.windows(t)) > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("second instance did not open a window after first instance quit; out=%s", outBuf2.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
}
