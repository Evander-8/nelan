package workspace

import (
	"fmt"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"nelan/internal/ui/kit"
)

func (w *workspace) renderQuitModal() {
	kit.Modal(w.quitOpen, 420, func(panel ui.Element) {
		panel.Key("modal-quit").Children(func() {
			ui.Row().Style(style.Width(style.Fill), style.Align(style.Start), style.Gap(14)).Children(func() {
				kit.IconTile(kit.IconLogOut, kit.ToneDanger, 36).Key("modal-quit-icon").Label("modal-quit-icon")

				ui.Column().Style(style.Grow(1), style.MinWidth(0), style.Gap(6)).Children(func() {
					ui.Text("确认退出 nelan？").Style(kit.TextTitle)
					ui.Text("退出后将断开所有已连接的接入点，并停止统一入口代理与 TUN 隧道。").Style(kit.TextBody, style.Width(style.Fill))

					ui.Show(func() bool { return countOnline(w.state.Get()) > 0 }, func() {
						ui.Row().Style(style.Width(style.Fill), style.PaddingTop(4)).Children(func() {
							kit.StatusBadge(func() string {
								return fmt.Sprintf("当前有 %d 个接入点在线", countOnline(w.state.Get()))
							}, kit.ToneWarning)
						})
					})
				})
			})

			ui.Row().Style(style.Width(style.Fill), style.Justify(style.End), style.Gap(10)).Children(func() {
				kit.Button("取消",
					kit.WithVariant(kit.ButtonSecondary),
					kit.WithSize(kit.SizeMD),
					kit.WithKey("btn-quit-cancel"),
					kit.WithOnClick(func() { w.quitOpen.Set(false) }),
				)
				kit.Button("确认退出",
					kit.WithVariant(kit.ButtonDanger),
					kit.WithSize(kit.SizeMD),
					kit.WithKey("btn-quit-confirm"),
					kit.WithOnClick(func() {
						w.quitOpen.Set(false)
						if w.options.OnConfirmQuit != nil {
							w.options.OnConfirmQuit()
						}
					}),
				)
			})
		})
	}, kit.WithModalTitle("确认退出 nelan？"))
}
