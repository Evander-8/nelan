package desktop

import (
	"fmt"

	"github.com/egoist/mygo"

	"nelan/internal/app"
	"nelan/internal/assets"
)

func trayOptions(goos, tip string, monochrome bool) mygo.TrayOptions {
	opts := mygo.TrayOptions{ID: "nelan-tray", Icon: assets.TrayIconPNG, ToolTip: tip}
	if goos == "darwin" || (goos == "windows" && monochrome) {
		opts.Icon, opts.IconIsTemplate = assets.TrayTemplatePNG, true
	}
	return opts
}

func countOnlineProfiles(st app.State) int {
	n := 0
	for _, p := range st.Profiles {
		if p.Status == app.Online {
			n++
		}
	}
	return n
}

func trayToolTipText(st app.State) string {
	online := countOnlineProfiles(st)
	if len(st.Profiles) == 0 || online == 0 {
		return "nelan · 待机"
	}
	return fmt.Sprintf("nelan · %d/%d 在线", online, len(st.Profiles))
}

const (
	trayMenuShowWindowLabel  = "显示窗口"
	trayMenuSystemProxyLabel = "系统代理"
	trayMenuQuitLabel        = "退出"
)

func trayMenuStatusText(st app.State) string {
	if len(st.Profiles) == 0 {
		return "nelan · 待机"
	}
	return fmt.Sprintf("%d/%d 在线", countOnlineProfiles(st), len(st.Profiles))
}

func trayMenuLabels(st app.State, hasProxy bool) []string {
	labels := []string{
		trayMenuStatusText(st),
		trayMenuShowWindowLabel,
	}
	if hasProxy {
		labels = append(labels, trayMenuSystemProxyLabel)
	}
	return append(labels, trayMenuQuitLabel)
}
