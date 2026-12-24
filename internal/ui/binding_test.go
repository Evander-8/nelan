package workspace

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"

	"nelan/internal/app"
	"nelan/internal/store"
	"nelan/internal/vpn"
)

func TestTrustedDeviceReasonModal(t *testing.T) {
	const reason = "申请更换办公设备"
	got := make(chan string, 1)
	svc, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(ctx context.Context, _ vpn.Settings, ask func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		ans, err := ask(ctx, vpn.Challenge{Kind: "device-reason", Message: "请说明申请理由。"})
		if err != nil {
			return nil, err
		}
		got <- ans.Text
		return nil, vpn.ErrDeviceApprovalPending
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	if err := svc.SaveProfile(store.Profile{ID: "a", Name: "办公网", Gateway: "vpn.example.test"}); err != nil {
		t.Fatal(err)
	}
	tt := ui.NewTester(View(svc, "", NetworkOptions{}), 840, 560)
	defer tt.Close()
	defer assertCleanUI(t, tt)
	if err := svc.Connect("a", "test-password"); err != nil {
		t.Fatal(err)
	}
	waitForAuthText(t, tt, "申请绑定受信任设备")
	clickAuthControl(t, tt, "申请理由")
	tt.Type("申请")
	clickAuthControl(t, tt, "提交申请")
	waitForAuthText(t, tt, "申请理由须为 5 至 512 个字符")
	if len(got) != 0 {
		t.Fatal("submitted a short reason")
	}
	clickAuthControl(t, tt, "申请理由")
	tt.Key(ui.Cmd, ui.KeyA)
	tt.Type(reason)
	clickAuthControl(t, tt, "提交申请")
	waitForAuthText(t, tt, "请等待管理员审批")
	if len(got) != 1 || <-got != reason || tt.HasText("连接失败") || !svc.State().Profiles[0].AwaitingApproval ||
		strings.Contains(svc.Logs().FormatAll(), reason) {
		t.Fatal("binding reason was lost, logged, or misreported as authentication failure")
	}
}
