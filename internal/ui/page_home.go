package workspace

import (
	"fmt"
	"net/netip"
	"runtime"
	"time"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"nelan/internal/app"
	"nelan/internal/network/routing"
	"nelan/internal/platform"
	"nelan/internal/ui/kit"
)

var (
	heroArchBackPath = ui.MustParsePath(
		"M 30 84 L 30 42 A 28 28 0 0 1 86 42 L 86 84 L 76 84 L 76 42 A 18 18 0 0 0 40 42 L 40 84 Z",
	)
	heroPortalHighlightPath = ui.MustParsePath(
		"M 32 88 L 32 45 A 18 18 0 0 1 68 45 L 68 88 Z",
	)
	heroArchFrontPath = ui.MustParsePath(
		"M 14 92 L 14 48 A 28 28 0 0 1 70 48 L 70 92 L 60 92 L 60 48 A 18 18 0 0 0 24 48 L 24 92 Z",
	)
)

const heroPortalGlowDuration = 260 * time.Millisecond

// paintHeroPortalMark renders the double-archway watermark in the hero card and,
// as glow rises from 0 to 1 when a profile is online, illuminates the mid-plane
// portal doorway and frosted glass arch edges like internal/assets/icon.png.
func paintHeroPortalMark(p *ui.Painter, r ui.Rect, glow float32) {
	glow = min(max(glow, 0), 1)
	p.Clip(r, 14, func() {
		const markScale = 1.24
		tx := r.X + r.W - 100*markScale + 14
		ty := r.Y + r.H - 100*markScale + 18

		if glow > 0.001 && r.W > 0 && r.H > 0 {
			portalCX := tx + 50*markScale
			portalCY := ty + 54*markScale
			// Soft ambient portal bloom radiating outward into the Roxy blue backdrop.
			p.FillRadialGradient(r, ui.RadialGradient{
				Center: ui.Point{
					X: (portalCX - r.X) / r.W,
					Y: (portalCY - r.Y) / r.H,
				},
				Radius: 88 * markScale,
				Oklab:  true,
				Stops: []ui.GradientStop{
					{Color: style.RGBA(232, 244, 255, 0.28*glow), At: 0},
					{Color: style.RGBA(182, 218, 255, 0.14*glow), At: 0.45},
					{Color: style.Transparent, At: 1},
				},
			}, 14)

			// Tighter inner portal aura around the mid-plane archway dome behind the front arch.
			p.FillRadialGradient(r, ui.RadialGradient{
				Center: ui.Point{
					X: (tx + 50*markScale - r.X) / r.W,
					Y: (ty + 48*markScale - r.Y) / r.H,
				},
				Radius: 42 * markScale,
				Oklab:  true,
				Stops: []ui.GradientStop{
					{Color: style.RGBA(255, 255, 255, 0.34*glow), At: 0},
					{Color: style.RGBA(207, 228, 255, 0.18*glow), At: 0.55},
					{Color: style.Transparent, At: 1},
				},
			}, 14)
		}

		p.Transform(ui.Scaling(markScale, markScale).Then(ui.Translation(tx, ty)), func() {
			if glow <= 0.001 {
				p.FillPath(heroArchBackPath, style.RGBA(255, 255, 255, 0.07))
				p.FillPath(heroPortalHighlightPath, style.RGBA(255, 255, 255, 0.06))
				p.FillPath(heroArchFrontPath, style.RGBA(255, 255, 255, 0.11))
				return
			}

			// Back frosted glass arch catching portal light and subtle rim highlight.
			p.FillPathGradient(heroArchBackPath, ui.LinearGradient{
				Angle: 135,
				Oklab: true,
				From:  style.RGBA(242, 248, 255, 0.07+0.18*glow),
				To:    style.RGBA(192, 222, 255, 0.07+0.08*glow),
			})
			p.StrokePath(heroArchBackPath, 2.2, style.RGBA(207, 228, 255, 0.16*glow))
			p.StrokePath(heroArchBackPath, 0.85, style.RGBA(255, 255, 255, 0.34*glow))

			// Mid-plane luminous portal doorway shining white -> ice-blue from the arch dome.
			p.FillPathRadialGradient(heroPortalHighlightPath, ui.RadialGradient{
				Center: ui.Point{X: 0.5, Y: 0.38},
				Radius: 36,
				Oklab:  true,
				Stops: []ui.GradientStop{
					{Color: style.RGBA(255, 255, 255, 0.06+0.88*glow), At: 0},
					{Color: style.RGBA(232, 244, 255, 0.06+0.72*glow), At: 0.50},
					{Color: style.RGBA(194, 224, 255, 0.06+0.42*glow), At: 1},
				},
			})
			p.StrokePath(heroPortalHighlightPath, 2.8, style.RGBA(207, 228, 255, 0.28*glow))
			p.StrokePath(heroPortalHighlightPath, 1.0, style.RGBA(255, 255, 255, 0.56*glow))

			// Front frosted glass arch drawn on top so its right pillar frames the glowing doorway like frosted glass.
			p.FillPathGradient(heroArchFrontPath, ui.LinearGradient{
				Angle: 145,
				Oklab: true,
				From:  style.RGBA(255, 255, 255, 0.11+0.27*glow),
				To:    style.RGBA(207, 228, 255, 0.11+0.18*glow),
			})
			p.StrokePath(heroArchFrontPath, 2.6, style.RGBA(207, 228, 255, 0.24*glow))
			p.StrokePathGradient(heroArchFrontPath, 1.05, ui.LinearGradient{
				Angle: 135,
				Oklab: true,
				From:  style.RGBA(255, 255, 255, 0.72*glow),
				To:    style.RGBA(207, 228, 255, 0.30*glow),
			})
		})
	})
}

func (w *workspace) renderHomePage() {
	ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill), style.Gap(0)).Children(func() {
		// Pinned 3-zone Asymmetric Bento Control Deck (never scrolls).
		ui.Column().Style(
			style.Width(style.Fill),
			style.PaddingTop(18),
			style.PaddingX(24),
			style.PaddingBottom(14),
			style.Gap(10),
			style.NoShrink(true),
		).Children(func() {
			ui.Row().Style(style.Width(style.Fill), style.Gap(12), style.Align(style.Stretch)).Children(func() {
				// Left Hero Status Card (Roxy Migurdia Blue gradient + translucent double-archway portal watermark).
				glow := ui.AnimateTo(func() float32 {
					if countOnline(w.state.Get()) > 0 {
						return 1
					}
					return 0
				}, ui.Animation{Duration: heroPortalGlowDuration, Ease: kit.EaseOut})

				heroCard := ui.Column().Style(
					style.Grow(1),
					style.Basis(0),
					style.MinWidth(0),
					style.Padding(15, 16),
					style.Gap(6),
					style.Justify(style.SpaceBetween),
					style.Radius(14),
					ui.GradientFill(kit.HeroGradient),
					style.BorderWidth(1),
					style.BorderColor(style.RGBA(255, 255, 255, 0.18)),
					style.Shadow(kit.CardShadow),
					style.Overflow(style.Clip),
				).Key("home-hero-card").Label("home-hero-card")
				ui.Watch(glow.Get, func(_, _ float32) {
					heroCard.Repaint()
				})
				heroCard.Draw(func(p *ui.Painter, r ui.Rect) {
					paintHeroPortalMark(p, r, glow.Peek())
				})
				heroCard.Children(func() {
					hasTraffic := func() bool {
						st := w.stats.Get()
						return st.ActiveFlows > 0 || st.RxBytes+st.TxBytes > 0
					}

					// Top-left group: primary metric anchored at top-left, with active connections directly beneath when traffic exists.
					ui.Column().Style(
						style.Width(style.Fill),
						style.MinWidth(0),
						style.Align(style.Start),
						style.Gap(4),
					).Children(func() {
						ui.Text(func() string {
							st := w.state.Get()
							return fmt.Sprintf("%d / %d 在线", countOnline(st), len(st.Profiles))
						}).Style(
							style.FontSize(25),
							style.FontWeight(style.Bold),
							style.TextColor(style.Hex("#FFFFFF")),
							style.LetterSpacing(-0.5),
							style.FontFeatures("tnum"),
							style.SingleLine(true),
						)

						ui.Show(hasTraffic, func() {
							ui.Column().Style(
								style.Width(style.Fill),
								style.MinWidth(0),
								style.Align(style.Start),
								style.PaddingRight(60),
							).Children(func() {
								ui.Text(func() string {
									return fmt.Sprintf("%d 活跃连接", w.stats.Get().ActiveFlows)
								}).Style(
									style.FontSize(12),
									style.FontWeight(style.Medium),
									style.TextColor(style.RGBA(255, 255, 255, 0.86)),
									style.FontFeatures("tnum"),
									style.SingleLine(true),
									style.NoWrap(true),
									style.MaxWidth(style.Fill),
								)
							})
						})
					})

					// Bottom-left: stacked upload/download traffic when active, or stacked idle summary lines; bounded strictly left of the portal glow.
					ui.Column().Style(
						style.Width(style.Fill),
						style.MinWidth(0),
						style.Gap(2),
						style.Align(style.Start),
						style.PaddingRight(60),
					).Children(func() {
						ui.Show(hasTraffic, func() {
							ui.Text(func() string {
								return fmt.Sprintf("↑ %s", app.FormatBytes(w.stats.Get().TxBytes))
							}).Style(
								style.FontSize(12),
								style.FontFeatures("tnum"),
								style.TextColor(style.RGBA(255, 255, 255, 0.88)),
								style.SingleLine(true),
								style.NoWrap(true),
								style.MaxWidth(style.Fill),
							)
							ui.Text(func() string {
								return fmt.Sprintf("↓ %s", app.FormatBytes(w.stats.Get().RxBytes))
							}).Style(
								style.FontSize(12),
								style.FontFeatures("tnum"),
								style.TextColor(style.RGBA(255, 255, 255, 0.88)),
								style.SingleLine(true),
								style.NoWrap(true),
								style.MaxWidth(style.Fill),
							)
						})
						ui.Show(func() bool { return !hasTraffic() }, func() {
							ui.Text(func() string {
								l1, _ := homeSummaryLines(w.state.Get())
								return l1
							}).Style(heroSummaryTextStyle)
							ui.Show(func() bool {
								_, l2 := homeSummaryLines(w.state.Get())
								return l2 != ""
							}, func() {
								ui.Text(func() string {
									_, l2 := homeSummaryLines(w.state.Get())
									return l2
								}).Style(heroSummaryTextStyle)
							})
						})
					})
				})

				// Right Column: SOCKS5 Entry card + 2 equal tactile Switch cards.
				const homeIconTileSize float32 = 34
				ui.Column().Style(style.Grow(2.65), style.Basis(0), style.MinWidth(0), style.Gap(10)).Children(func() {
					// Top Card: Unified SOCKS5 Entry
					kit.Card(func() {
						ui.Row().Style(style.Width(style.Fill), style.Align(style.Center), style.Gap(10)).Children(func() {
							kit.IconTileDynamic(kit.IconServer, func() kit.StatusTone {
								if w.socksErr.Get() != "" {
									return kit.ToneDanger
								}
								if w.socksEnabled.Get() && w.socksAddr.Get() != "" {
									return kit.ToneAccent
								}
								return kit.ToneNeutral
							}, homeIconTileSize).Key("home-socks-icon").Label("home-socks-icon")

							ui.Column().Style(style.Grow(1), style.MinWidth(0), style.Gap(3)).Children(func() {
								ui.Text("统一入口 (SOCKS5)").Style(kit.TextSection)
								ui.Text(func() string {
									if errMsg := w.socksErr.Get(); errMsg != "" {
										return "监听失败：" + errMsg
									}
									if !w.socksEnabled.Get() || w.socksAddr.Get() == "" {
										return "已关闭"
									}
									return "socks5://" + w.socksAddr.Get()
								}).Style(
									style.FontSize(12.5),
									style.TextColor(kit.Tokens.TextMuted),
									style.FontFeatures("tnum"),
									style.SingleLine(true),
									style.When(func() bool { return w.socksErr.Get() != "" }, style.TextColor(kit.Tokens.Danger)),
								)
							})

							renderCopyButton(
								"btn-copy-socks",
								"复制",
								func() bool { return !w.socksEnabled.Get() || w.socksAddr.Get() == "" },
								func() (string, string) {
									addr := w.socksAddr.Peek()
									if addr == "" {
										return "", ""
									}
									return "socks5://" + addr, "已复制统一入口地址"
								},
							)
						})
					},
						style.Padding(12, 14),
						style.Justify(style.Center),
					).Key("home-socks-card").Label("home-socks-card")

					// Bottom Row: System Proxy & TUN Mode tactile switch cards
					ui.Row().Style(style.Width(style.Fill), style.Gap(10), style.Align(style.Stretch)).Children(func() {
						kit.Card(func() {
							ui.Row().Style(style.Width(style.Fill), style.Align(style.Center), style.Gap(10)).Children(func() {
								kit.IconTileDynamic(kit.IconGlobe, func() kit.StatusTone {
									if w.proxyOn.Get() {
										return kit.ToneAccent
									}
									return kit.ToneNeutral
								}, homeIconTileSize).Key("home-proxy-icon").Label("home-proxy-icon")
								ui.Column().Style(style.Grow(1), style.MinWidth(0), style.Gap(2)).Children(func() {
									ui.Text("系统代理").Style(style.FontSize(13), style.FontWeight(style.Semibold), style.TextColor(kit.Tokens.TextPrimary), style.SingleLine(true))
									ui.Text(func() string {
										if w.options.Proxy == nil {
											return "不支持"
										}
										if w.proxyOn.Get() {
											return "已启用"
										}
										return "未启用"
									}).Style(
										kit.TextCaption,
										style.SingleLine(true),
										style.When(w.proxyOn.Get, style.TextColor(kit.Tokens.AccentFg)),
									)
								})
								ui.Row().Style(style.Align(style.Center), style.Gap(8), style.NoShrink(true)).Children(func() {
									ui.Show(w.proxyBusy, func() {
										kit.Spinner(14, kit.Tokens.AccentFg).Key("home-proxy-spinner")
									})
									kit.ControlledSwitch(
										w.proxyOn.Get,
										func() bool { return w.options.Proxy == nil || w.proxyBusy.Get() },
										w.toggleSystemProxy,
										"",
										"switch-proxy",
										kit.WithAriaLabel("系统代理"),
									)
								})
							})
						},
							style.Grow(1),
							style.Basis(0),
							style.MinWidth(0),
							style.Padding(12, 14),
							style.Justify(style.Center),
							style.When(w.proxyOn.Get, style.BorderColor(kit.Tokens.AccentBorder)),
						).Key("home-proxy-card").Label("home-proxy-card")

						kit.Card(func() {
							ui.Row().Style(style.Width(style.Fill), style.Align(style.Center), style.Gap(10)).Children(func() {
								kit.IconTileDynamic(kit.IconShield, func() kit.StatusTone {
									if w.tunOn.Get() {
										return kit.ToneAccent
									}
									return kit.ToneNeutral
								}, homeIconTileSize).Key("home-tun-icon").Label("home-tun-icon")
								ui.Column().Style(style.Grow(1), style.MinWidth(0), style.Gap(2)).Children(func() {
									ui.Text("TUN 模式").Style(style.FontSize(13), style.FontWeight(style.Semibold), style.TextColor(kit.Tokens.TextPrimary), style.SingleLine(true))
									ui.Text(func() string {
										if w.options.TUN == nil {
											return "不支持"
										}
										if w.tunOn.Get() {
											return "已启用"
										}
										if runtime.GOOS == "darwin" && !platform.IsElevated() {
											return "启用时请求系统授权"
										}
										return "未启用"
									}).Style(
										kit.TextCaption,
										style.SingleLine(true),
										style.When(w.tunOn.Get, style.TextColor(kit.Tokens.AccentFg)),
									)
								})
								ui.Row().Style(style.Align(style.Center), style.Gap(8), style.NoShrink(true)).Children(func() {
									ui.Show(w.tunBusy, func() {
										kit.Spinner(14, kit.Tokens.AccentFg).Key("home-tun-spinner")
									})
									kit.ControlledSwitch(
										w.tunOn.Get,
										func() bool { return w.options.TUN == nil || w.tunBusy.Get() },
										w.toggleTUN,
										"",
										"switch-tun",
										kit.WithAriaLabel("TUN 模式"),
									)
								})
							})
						},
							style.Grow(1),
							style.Basis(0),
							style.MinWidth(0),
							style.Padding(12, 14),
							style.Justify(style.Center),
							style.When(w.tunOn.Get, style.BorderColor(kit.Tokens.AccentBorder)),
						).Key("home-tun-card").Label("home-tun-card")
					})
				})
			})

			ui.Show(w.tunOn, func() {
				ui.Row().Style(
					style.Width(style.Fill),
					style.Align(style.Center),
					style.Gap(8),
					style.Padding(8, 12),
					style.Radius(10),
					style.Background(kit.Tokens.InfoSoft),
					style.BorderWidth(1),
					style.BorderColor(kit.Tokens.AccentBorder),
					style.NoShrink(true),
					kit.CollapseTransition,
					style.Enter(style.Collapse(true), style.Opacity(0)),
					style.Exit(style.Collapse(true), style.Opacity(0)),
				).Children(func() {
					kit.Icon(kit.IconShield, 14, kit.Tokens.Info)
					ui.Text(func() string {
						if conflict := w.tunConflict.Get(); conflict != nil {
							return fmt.Sprintf("TUN 已启用 %d 条路由。%s 仍走原路由，访问重叠网段请使用 SOCKS5。", len(conflict.Remaining), conflictLabel(conflict))
						}
						return "TUN 正在转发 IPv4 TCP 流量，变更应用后请重开 TUN 更新路由。"
					}).Style(
						style.FontSize(11.5),
						style.TextColor(kit.Tokens.Info),
						style.Grow(1),
						style.MinWidth(0),
					)
				})
			})

			ui.DynamicOn(w.tunConflict.Get, func(conflict *platform.RouteConflictError) {
				if conflict != nil {
					ui.Show(func() bool { return !w.tunOn.Get() }, func() { w.tunConflictBanner(conflict) })
				}
			})

			ui.Show(w.tunNeedElevate, func() {
				ui.Row().Style(
					style.Width(style.Fill),
					style.Align(style.Center),
					style.Gap(10),
					style.Padding(10, 12),
					style.Radius(10),
					style.Background(kit.Tokens.WarningSoft),
					style.BorderWidth(1),
					style.BorderColor(kit.Tokens.Warning),
					style.NoShrink(true),
					kit.CollapseTransition,
					style.Enter(style.Collapse(true), style.Opacity(0)),
					style.Exit(style.Collapse(true), style.Opacity(0)),
				).Key("home-tun-elevate-banner").Children(func() {
					kit.Icon(kit.IconAlert, 16, kit.Tokens.Warning)
					msg := "启用 TUN 模式需要管理员权限，请先完全退出托盘后以管理员身份运行 nelan。"
					if w.options.RelaunchAsAdmin != nil {
						msg = "启用 TUN 模式需要管理员权限，可一键以管理员身份重新启动 nelan。"
					}
					ui.Text(msg).Style(
						style.FontSize(12),
						style.TextColor(kit.Tokens.Warning),
						style.Grow(1),
						style.MinWidth(0),
					)
					if w.options.RelaunchAsAdmin != nil {
						kit.Button("以管理员身份重启",
							kit.WithVariant(kit.ButtonSoftAccent),
							kit.WithSize(kit.SizeSM),
							kit.WithKey("btn-tun-relaunch-admin"),
							kit.WithLoading(w.tunElevating),
							kit.WithOnClick(w.relaunchAsAdmin),
						)
					}
					kit.IconButton(kit.IconClose, "关闭权限提示",
						kit.WithVariant(kit.ButtonGhost),
						kit.WithSize(kit.SizeSM),
						kit.WithKey("btn-tun-elevate-dismiss"),
						kit.WithOnClick(func() { w.tunNeedElevate.Set(false) }),
					)
				})
			})

			if w.options.StartupError != "" {
				kit.Card(func() {
					ui.Row().Style(style.Align(style.Center), style.Gap(8)).Children(func() {
						kit.Icon(kit.IconAlert, 16, kit.Tokens.Warning)
						ui.Text(w.options.StartupError).Style(kit.TextCaption, style.TextColor(kit.Tokens.Warning), style.Grow(1), style.MinWidth(0))
					})
				},
					style.Background(kit.Tokens.WarningSoft),
					style.BorderColor(kit.Tokens.Warning),
					style.NoShrink(true),
					kit.CollapseTransition,
					style.Enter(style.Collapse(true), style.Opacity(0)),
					style.Exit(style.Collapse(true), style.Opacity(0)),
				)
			}

			w.renderConflictBanner()
		})

		ui.Divider()

		// Pinned Profiles section header bar above the scrollable profile list.
		ui.Row().Style(
			style.Width(style.Fill),
			style.PaddingTop(14),
			style.PaddingX(24),
			style.PaddingBottom(10),
			style.Align(style.Center),
			style.Justify(style.SpaceBetween),
			style.Gap(10),
			style.NoShrink(true),
		).Children(func() {
			ui.Row().Style(style.Align(style.Center), style.Gap(8)).Children(func() {
				ui.Text("接入点").Style(kit.TextSection)
				ui.Show(func() bool { return len(w.state.Get().Profiles) > 0 }, func() {
					kit.Badge(func() string {
						return fmt.Sprintf("%d 个", len(w.state.Get().Profiles))
					}, kit.ToneNeutral, style.FontFeatures("tnum"))
				})
			})
			kit.Button("添加接入点",
				kit.WithVariant(kit.ButtonPrimary),
				kit.WithSize(kit.SizeSM),
				kit.WithIcon(kit.IconPlus),
				kit.WithKey("btn-add-profile"),
				kit.WithOnClick(w.openNewProfileModal),
			)
		})

		// Bottom scrollable profile list.
		ui.ScrollView().Style(style.Width(style.Fill), style.Grow(1), style.MinHeight(0)).Children(func() {
			ui.Column().Style(style.Width(style.Fill), style.PaddingTop(2), style.PaddingX(24), style.PaddingBottom(20)).Children(func() {
				ui.Show(func() bool { return len(w.state.Get().Profiles) == 0 }, func() {
					kit.EmptyState(
						kit.IconServer,
						"还没有配置接入点",
						"添加一个 aTrust 或 EasyConnect 网关接入点，即可连接内网应用并使用统一 SOCKS5 / 系统代理 / TUN。",
						nil,
					)
				})

				ui.Show(func() bool { return len(w.state.Get().Profiles) > 0 }, func() {
					ui.Column().Style(style.Width(style.Fill), style.Gap(10)).Children(func() {
						ui.For(func() []string {
							profiles := w.state.Get().Profiles
							ids := make([]string, 0, len(profiles))
							for _, p := range profiles {
								ids = append(ids, p.ID)
							}
							return ids
						}, func(id string) string { return id }, func(id string) {
							w.renderProfileCard(id)
						})
					})
				})
			})
		})
	})
}

func conflictLabel(conflict *platform.RouteConflictError) string {
	first := conflict.Existing[0]
	prefixes := make(map[netip.Prefix]struct{}, len(conflict.Existing))
	for _, route := range conflict.Existing {
		prefixes[route.Prefix] = struct{}{}
	}
	if len(prefixes) == 1 {
		return first.Prefix.String()
	}
	return fmt.Sprintf("%s 等 %d 个网段", first.Prefix, len(prefixes))
}

func (w *workspace) tunConflictBanner(conflict *platform.RouteConflictError) {
	msg := conflictLabel(conflict) + " 已有路由"
	if len(conflict.Remaining) == 0 {
		msg += "。全部网段冲突，请改用 SOCKS5 或系统代理。"
	} else {
		msg += "，跳过后仍走原路由。"
	}
	ui.Row().Style(
		style.Width(style.Fill), style.Align(style.Center), style.Gap(10),
		style.Padding(10, 12), style.Radius(10), style.NoShrink(true),
		style.Background(kit.Tokens.WarningSoft), style.BorderWidth(1), style.BorderColor(kit.Tokens.Warning),
	).Key("home-tun-conflict").Children(func() {
		kit.Icon(kit.IconAlert, 16, kit.Tokens.Warning)
		ui.Text(msg).Style(style.FontSize(12), style.TextColor(kit.Tokens.Warning), style.Grow(1), style.MinWidth(0))
		if len(conflict.Remaining) > 0 {
			kit.Button("仅启用其余路由",
				kit.WithSize(kit.SizeSM), kit.WithVariant(kit.ButtonSoftAccent),
				kit.WithKey("btn-tun-retry-remaining"), kit.WithLoading(w.tunBusy),
				kit.WithOnClick(func() { w.setTUN(true, conflict) }))
		}
		kit.IconButton(kit.IconClose, "关闭路由提示",
			kit.WithSize(kit.SizeSM), kit.WithVariant(kit.ButtonGhost),
			kit.WithKey("btn-tun-conflict-dismiss"), kit.WithOnClick(func() { w.tunConflict.Set(nil) }))
	})
}

var heroSummaryTextStyle = style.Of(
	style.FontSize(12),
	style.FontFeatures("tnum"),
	style.TextColor(style.RGBA(255, 255, 255, 0.86)),
	style.MaxWidth(style.Fill),
)

func homeSummaryLines(st app.State) (line1, line2 string) {
	if len(st.Profiles) == 0 {
		return "暂无接入点", ""
	}
	enabledApps := 0
	auto := 0
	seenApps := make(map[string]struct{})
	for _, p := range st.Profiles {
		if p.AutoLogin {
			auto++
		}
		if p.Status == app.Online {
			for _, r := range p.Resources {
				if p.Disabled[r.AppID] {
					continue
				}
				key := p.ID + ":" + r.AppID
				if _, ok := seenApps[key]; !ok {
					seenApps[key] = struct{}{}
					enabledApps++
				}
			}
		}
	}
	switch {
	case enabledApps > 0 && auto > 0:
		return fmt.Sprintf("%d 个已启用应用", enabledApps), fmt.Sprintf("%d 个自动登录", auto)
	case enabledApps > 0:
		return fmt.Sprintf("%d 个已启用应用", enabledApps), ""
	case auto > 0:
		return fmt.Sprintf("%d 个启动自动登录", auto), ""
	default:
		return "添加并登录接入点以启用分流", ""
	}
}

func (w *workspace) renderConflictBanner() {
	ui.DynamicOn(func() *routing.Conflict { return w.state.Get().Conflict }, func(conflict *routing.Conflict) {
		if conflict == nil {
			return
		}
		kit.Card(func() {
			ui.Row().Style(style.Width(style.Fill), style.Align(style.Center), style.Gap(12)).Children(func() {
				kit.Icon(kit.IconAlert, 18, kit.Tokens.Warning)
				ui.Column().Style(style.Grow(1), style.MinWidth(0), style.Gap(2)).Children(func() {
					ui.Text("检测到路由归属冲突").Style(kit.TextSection)
					ui.Text("目标 " + conflict.Target.Address() + " 匹配多个在线接入点，请选择归属（也可启用接入点独立 SOCKS5 端口以同时访问）：").Style(kit.TextCaption)
				})
				ui.Row().Style(style.Gap(8), style.NoShrink(true)).Children(func() {
					for _, cid := range formatConflictCandidates(w.state.Peek(), conflict) {
						id := cid
						kit.Button(func() string { return lookup(w.state.Get(), id).Name },
							kit.WithSize(kit.SizeSM),
							kit.WithVariant(kit.ButtonSoftAccent),
							kit.WithDisabled(w.busy),
							kit.WithOnClick(func() {
								w.run(func() error { return w.service.Choose(conflict.Target, id) }, nil)
							}),
						)
					}
				})
			})
		},
			style.Background(kit.Tokens.WarningSoft),
			style.BorderColor(kit.Tokens.Warning),
			style.NoShrink(true),
			kit.CollapseTransition,
			style.Enter(style.Collapse(true), style.Opacity(0)),
			style.Exit(style.Collapse(true), style.Opacity(0)),
		)
	})
}

func (w *workspace) renderProfileCard(id string) {
	c := ui.Current()
	alive := true
	ui.OnCleanup(func() { alive = false })
	pendingAction := ui.NewSignal("")

	profile := func() app.ProfileState { return lookup(w.state.Get(), id) }
	profileTone := func() kit.StatusTone {
		switch profile().Status {
		case app.Online:
			return kit.ToneSuccess
		case app.Connecting:
			return kit.ToneWarning
		default:
			return kit.ToneNeutral
		}
	}
	runScoped := func(actionName string, fn func() error) {
		if pendingAction.Peek() != "" {
			return
		}
		pendingAction.Set(actionName)
		go func() {
			err := fn()
			c.Post(func() {
				if !alive || w.ctx.Err() != nil {
					return
				}
				pendingAction.Set("")
				if err != nil {
					kit.ToastError(c, err.Error())
				}
			})
		}()
	}

	card := kit.Card(func() {
		ui.Row().Style(style.Width(style.Fill), style.Align(style.Center), style.Gap(12)).Children(func() {
			// Left profile info (MinWidth(0) prevents long names/URLs from squishing right buttons).
			ui.Column().Style(style.Grow(1), style.MinWidth(0), style.Gap(6)).Children(func() {
				ui.Row().Style(style.Width(style.Fill), style.Align(style.Center), style.Gap(8), style.Wrap(true)).Children(func() {
					ui.Text(func() string { return profile().Name }).Style(kit.TextTitle, style.MaxWidth(style.Fill))

					kit.StatusBadgeLoading(func() string {
						return string(profile().Status)
					}, profileTone, func() bool {
						return profile().Status == app.Connecting
					})

					// App-count pill sits right after the connection status badge and
					// before the autostart badge, under the same online condition.
					ui.Show(func() bool {
						p := profile()
						return p.Status == app.Online && countUniqueApps(p.Resources) > 0
					}, func() {
						ui.ButtonBase().
							Key("btn-profile-apps-"+id).
							Label(func() string {
								return fmt.Sprintf("查看 %d 个应用", countUniqueApps(profile().Resources))
							}).
							BaseStyle(
								style.Direction(style.Horizontal),
								style.Align(style.Center),
								style.Justify(style.Center),
								style.Height(22),
								style.Padding(0, 8),
								style.Radius(999),
								style.BorderWidth(1),
								style.BorderColor(kit.Tokens.AccentBorder),
								style.Background(kit.Tokens.AccentSoft),
								style.TextColor(kit.Tokens.AccentFg),
								style.FontSize(11),
								style.FontWeight(style.Medium),
								style.Cursor(style.CursorPointer),
								style.NoShrink(true),
								style.Hover(style.Background(kit.Tokens.AccentSoftHover)),
								style.Pressed(style.Scale(0.965)),
								kit.PressTransition,
							).
							OnClick(func() {
								w.appsTabID.Set(id)
								w.activePage.Set(PageApps)
							}).
							Children(func() {
								ui.Text(func() string {
									return fmt.Sprintf("%d 个应用", countUniqueApps(profile().Resources))
								}).Style(style.FontSize(11), style.FontWeight(style.Medium), style.SingleLine(true), style.NoWrap(true))
							})
					})

					ui.Show(func() bool { return profile().AutoLogin }, func() {
						kit.Badge("启动自启", kit.ToneAccent)
					})
				})

				ui.Row().Style(style.Width(style.Fill), style.Align(style.Center), style.Gap(10), style.Wrap(true)).Children(func() {
					ui.Text(func() string { return profile().Gateway }).Style(kit.TextMuted, style.MaxWidth(style.Fill))
					ui.Text(func() string { return formatMethodSummary(profile().Profile) }).Style(kit.TextMuted, style.MaxWidth(style.Fill))
				})

				ui.Show(func() bool { return profile().SOCKSEnabled }, func() {
					ui.Row().Style(style.Width(style.Fill), style.Align(style.Center), style.Gap(8), style.Wrap(true)).Children(func() {
						kit.Badge("独立 SOCKS5", kit.ToneAccent)
						ui.Text(func() string {
							status := w.profileSOCKS.Get()[id]
							if status.Error != "" {
								return "监听失败：" + status.Error
							}
							if status.Address == "" {
								return "等待监听"
							}
							return "socks5://" + status.Address
						}).Style(
							style.FontSize(12),
							style.TextColor(kit.Tokens.TextMuted),
							style.FontFeatures("tnum"),
							style.MaxWidth(style.Fill),
							style.When(func() bool {
								return w.profileSOCKS.Get()[id].Error != ""
							}, style.TextColor(kit.Tokens.Danger)),
						)
						renderCopyButton(
							"btn-copy-profile-socks-"+id,
							"复制",
							func() bool {
								status := w.profileSOCKS.Get()[id]
								return status.Address == "" || status.Error != ""
							},
							func() (string, string) {
								status := w.profileSOCKS.Peek()[id]
								if status.Address == "" {
									return "", ""
								}
								return "socks5://" + status.Address, "已复制独立 SOCKS5 地址"
							},
						)
					})
				})
			})

			// Right actions (wrapped in NoShrink(true) so buttons never squish).
			ui.Box().Style(style.NoShrink(true)).Children(func() {
				ui.DynamicOn(func() string {
					p := profile()
					return fmt.Sprintf("%s:%t", p.Status, p.Pending != nil)
				}, func(_ string) {
					p := lookup(w.state.Peek(), id)
					cardBusy := func() bool { return pendingAction.Get() != "" }
					ui.Row().Style(style.Align(style.Center), style.Gap(8), style.NoShrink(true)).Children(func() {
						switch p.Status {
						case app.Offline:
							kit.Button("登录",
								kit.WithVariant(kit.ButtonPrimary),
								kit.WithSize(kit.SizeSM),
								kit.WithIcon(kit.IconPower),
								kit.WithLoading(func() bool { return pendingAction.Get() == "login" }),
								kit.WithKey("btn-login-"+id),
								kit.WithAriaLabel(func() string { return "登录 " + profile().Name }),
								kit.WithDisabled(cardBusy),
								kit.WithOnClick(func() {
									cur := lookup(w.state.Peek(), id)
									if cur.ID == "" {
										return
									}
									if w.promptForLoginPassword(cur) {
										return
									}
									runScoped("login", func() error { return w.service.Connect(id, "") })
								}),
							)
							kit.Button("编辑",
								kit.WithVariant(kit.ButtonSecondary),
								kit.WithSize(kit.SizeSM),
								kit.WithIcon(kit.IconEdit),
								kit.WithKey("btn-edit-"+id),
								kit.WithAriaLabel(func() string { return "编辑 " + profile().Name }),
								kit.WithDisabled(cardBusy),
								kit.WithOnClick(func() {
									cur := lookup(w.state.Peek(), id).Profile
									w.form.Set(&profileModalState{Profile: cur, IsNew: false})
								}),
							)
						case app.Connecting:
							if p.Pending != nil {
								kit.Button("继续验证",
									kit.WithVariant(kit.ButtonSoftAccent),
									kit.WithSize(kit.SizeSM),
									kit.WithIcon(kit.IconKey),
									kit.WithKey("btn-verify-"+id),
									kit.WithAriaLabel(func() string { return "继续验证 " + profile().Name }),
									kit.WithOnClick(func() {
										w.challengeProfileID.Set(id)
										w.challengeOpen.Set(true)
									}),
								)
							}
							kit.Button("取消登录",
								kit.WithVariant(kit.ButtonSecondary),
								kit.WithSize(kit.SizeSM),
								kit.WithKey("btn-cancel-login-"+id),
								kit.WithAriaLabel(func() string { return "取消登录 " + profile().Name }),
								kit.WithOnClick(func() {
									w.cancelLogin(id, c)
								}),
							)
						case app.Online:
							kit.Button("断开",
								kit.WithVariant(kit.ButtonSecondary),
								kit.WithSize(kit.SizeSM),
								kit.WithLoading(func() bool { return pendingAction.Get() == "disconnect" }),
								kit.WithKey("btn-disconnect-"+id),
								kit.WithAriaLabel(func() string { return "断开 " + profile().Name }),
								kit.WithDisabled(cardBusy),
								kit.WithOnClick(func() {
									runScoped("disconnect", func() error { return w.service.Disconnect(id, false) })
								}),
							)
							kit.Button("退出登录",
								kit.WithVariant(kit.ButtonGhost),
								kit.WithSize(kit.SizeSM),
								kit.WithIcon(kit.IconLogOut),
								kit.WithLoading(func() bool { return pendingAction.Get() == "logout" }),
								kit.WithKey("btn-logout-"+id),
								kit.WithAriaLabel(func() string { return "退出登录 " + profile().Name }),
								kit.WithStyle(style.BorderColor(kit.Tokens.Border)),
								kit.WithDisabled(cardBusy),
								kit.WithOnClick(func() {
									runScoped("logout", func() error { return w.service.Disconnect(id, true) })
								}),
							)
						}
					})
				})
			})
		})

		ui.Show(func() bool { return profile().Problem != "" }, func() {
			ui.Row().Style(
				style.Align(style.Center),
				style.Gap(6),
				style.NoShrink(true),
				kit.CollapseTransition,
				style.Enter(style.Collapse(true), style.Opacity(0)),
				style.Exit(style.Collapse(true), style.Opacity(0)),
			).Children(func() {
				ui.DynamicOn(func() bool { return profile().AwaitingApproval }, func(pending bool) {
					if pending {
						kit.Icon(kit.IconShield, 14, kit.Tokens.Info)
					} else {
						kit.Icon(kit.IconAlert, 14, kit.Tokens.Danger)
					}
				})
				ui.Text(func() string { return profile().Problem }).Style(
					kit.TextCaption,
					style.TextColor(kit.Tokens.Danger),
					style.When(func() bool { return profile().AwaitingApproval }, style.TextColor(kit.Tokens.Info)),
					style.Grow(1),
					style.MinWidth(0),
				)
			})
		})
	})
	card.Key("profile-card-" + id).Label("profile-card-" + id)
}

func countUniqueApps(resources []routing.Resource) int {
	if len(resources) == 0 {
		return 0
	}
	seen := make(map[string]struct{}, len(resources))
	for _, r := range resources {
		seen[r.AppID] = struct{}{}
	}
	return len(seen)
}
