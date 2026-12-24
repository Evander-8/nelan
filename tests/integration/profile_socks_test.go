package integration_test

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"nelan/internal/app"
	"nelan/internal/network/routing"
	"nelan/internal/store"
	"nelan/internal/ui"
	"nelan/internal/vpn"
	"nelan/tests/testutil"
)

func TestProfileModalDedicatedSOCKSDefaultsOffAndPersists(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	service.SetDetector(testPasswordGateway)
	if err := service.UpdateSettings(store.Settings{
		ListenAddress:              "127.0.0.1",
		SOCKSPort:                  testutil.ReserveFreeLoopbackPort(t),
		SOCKSEnabled:               store.BoolPtr(false),
		HealthCheckIntervalSeconds: 60,
	}); err != nil {
		t.Fatal(err)
	}

	mgr := app.NewSOCKSManager(service)
	if err := mgr.Apply(service.Settings()); err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	tt := ui.NewTester(workspace.View(service, mgr.Address(), workspace.NetworkOptions{SOCKS: mgr}), 1080, 700)
	defer tt.Close()

	if err := tt.Click("添加接入点"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if err := tt.Click("名称"); err != nil {
		t.Fatal(err)
	}
	tt.Type("客户A")
	if err := tt.Click("网关地址"); err != nil {
		t.Fatal(err)
	}
	tt.Type("vpn.example.org")

	// Scroll the modal to its lower options.
	tt.Scroll(ui.Point{X: 540, Y: 420}, 0, 800)
	tt.Frame()
	info, ok := tt.AccessByRole(ui.RoleCheckBox, "启用独立 SOCKS5 端口")
	if !ok {
		t.Fatalf("未找到接入点独立 SOCKS5 复选框：%v", tt.Texts())
	}
	if info.Checked {
		t.Fatal("接入点独立 SOCKS5 端口应默认关闭")
	}
	portInfo, ok := tt.AccessByRole(ui.RoleTextField, "独立 SOCKS5 端口")
	if !ok {
		t.Fatalf("未找到独立 SOCKS5 端口输入框：%v", tt.Texts())
	}
	if portInfo.Value != "1081" {
		t.Fatalf("新增接入点应自动预填端口 1081，实际 %q", portInfo.Value)
	}
	if !portInfo.Disabled {
		t.Fatal("复选框未勾选时独立 SOCKS5 端口输入框应禁用")
	}
	if err := tt.Click("启用独立 SOCKS5 端口"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if info, ok = tt.AccessByRole(ui.RoleCheckBox, "启用独立 SOCKS5 端口"); !ok || !info.Checked {
		t.Fatal("点击后独立 SOCKS5 复选框应勾选")
	}
	if portInfo, ok = tt.AccessByRole(ui.RoleTextField, "独立 SOCKS5 端口"); !ok || portInfo.Disabled {
		t.Fatalf("勾选后独立 SOCKS5 端口输入框应可用：ok=%v info=%+v", ok, portInfo)
	}

	port := testutil.ReserveFreeLoopbackPort(t)
	if err := tt.Click("独立 SOCKS5 端口"); err != nil {
		t.Fatal(err)
	}
	tt.Key(ui.Cmd, ui.KeyA)
	tt.Type(strconv.Itoa(port))
	if err := tt.Click("保存接入点"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, tt, "profile saved with dedicated SOCKS", func() bool {
		st := service.State()
		return len(st.Profiles) == 1 && st.Profiles[0].SOCKSEnabled && st.Profiles[0].SOCKSPort == port
	})
	waitUntil(t, tt, "dedicated SOCKS listener started", func() bool {
		return mgr.ProfileAddress(service.State().Profiles[0].ID) == "127.0.0.1:"+strconv.Itoa(port)
	})
	tt.Frame()
	want := "socks5://127.0.0.1:" + strconv.Itoa(port)
	if !tt.HasText(want) {
		t.Fatalf("接入点卡片应显示独立 SOCKS5 地址 %q：%v", want, tt.Texts())
	}
	if !tt.HasText("独立 SOCKS5") {
		t.Fatalf("接入点卡片应显示独立 SOCKS5 标记：%v", tt.Texts())
	}
	assertCleanUI(t, tt)
}

func TestOverridePageUsesDedicatedSOCKS5Ports(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), newMemSecrets(), func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		if strings.Contains(settings.Gateway, "office.example.com") {
			return &fakeSession{resources: []routing.Resource{
				{AppID: "office", AppName: "办公", Domain: "office.corp.example", Protocol: "tcp"},
			}}, nil
		}
		return &fakeSession{resources: []routing.Resource{
			{AppID: "dev", AppName: "研发", Domain: "dev.corp.example", Protocol: "tcp"},
		}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	unifiedPort := testutil.ReserveFreeLoopbackPort(t)
	dedicatedPort := testutil.ReserveFreeLoopbackPort(t)
	for dedicatedPort == unifiedPort {
		dedicatedPort = testutil.ReserveFreeLoopbackPort(t)
	}
	if err := service.UpdateSettings(store.Settings{
		ListenAddress:              "127.0.0.1",
		SOCKSPort:                  unifiedPort,
		SOCKSEnabled:               store.BoolPtr(true),
		HealthCheckIntervalSeconds: 60,
	}); err != nil {
		t.Fatal(err)
	}
	if err := service.SaveProfileWithPassword(store.Profile{
		ID:           "p-office",
		Name:         "办公",
		Gateway:      "office.example.com",
		Method:       "auth/psw",
		Username:     "alice",
		Remember:     true,
		SOCKSEnabled: true,
		SOCKSPort:    dedicatedPort,
	}, "pw1"); err != nil {
		t.Fatal(err)
	}
	if err := service.SaveProfileWithPassword(store.Profile{
		ID:       "p-dev",
		Name:     "研发",
		Gateway:  "dev.example.com",
		Method:   "auth/psw",
		Username: "bob",
		Remember: true,
	}, "pw2"); err != nil {
		t.Fatal(err)
	}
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
	if st := service.State(); len(st.Profiles) != 2 || st.Profiles[0].Status != app.Online || st.Profiles[1].Status != app.Online {
		t.Fatalf("接入点未上线：%+v", st.Profiles)
	}

	tt := ui.NewTester(workspace.View(service, "127.0.0.1:"+strconv.Itoa(unifiedPort), workspace.NetworkOptions{}), 1080, 700)
	defer tt.Close()
	if err := tt.Click("覆写"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("function main(config) {") {
		t.Fatalf("覆写页应默认选中 JS 脚本：%v", tt.Texts())
	}
	if err := tt.Click("YAML 覆写"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(240 * time.Millisecond)
	tt.Frame()

	for _, want := range []string{
		`  - name: "nelan"`,
		`  - name: "nelan-办公"`,
		`    port: ` + strconv.Itoa(unifiedPort),
		`    port: ` + strconv.Itoa(dedicatedPort),
		`  - 'DOMAIN,office.corp.example,nelan-办公'`,
		`  - 'DOMAIN,dev.corp.example,nelan'`,
	} {
		if !tt.HasText(want) {
			t.Fatalf("覆写预览缺少 %q：%v", want, tt.Texts())
		}
	}
	assertCleanUI(t, tt)
}
