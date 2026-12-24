package workspace

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"nelan/internal/app"
	"nelan/internal/network/routing"
	"nelan/internal/ui/kit"
)

var (
	appChevronRotateTransition = ui.Animate(&ui.Transition{
		Animation: ui.Animation{Duration: kit.DurSelect, Ease: kit.EaseOut},
		Pose:      true,
	})

	appExpandButtonStyle = style.Of(
		style.Direction(style.Horizontal),
		style.Height(20),
		style.Align(style.Center),
		style.Gap(3),
		style.Padding(0, 4),
		style.Radius(5),
		style.BorderWidth(0),
		style.Background(style.Transparent),
		style.TextColor(kit.Tokens.AccentFg),
		style.Cursor(style.CursorPointer),
		style.NoShrink(true),
		style.Hover(
			style.Background(kit.Tokens.AccentSoft),
			style.TextColor(kit.Tokens.AccentFg),
		),
		kit.HoverTransition,
	)

	appExpandLabelStyle = style.Of(
		style.FontSize(11.5),
		style.FontWeight(style.Medium),
		style.SingleLine(true),
		style.NoWrap(true),
		style.FontFeatures("tnum"),
	)
)

// appCardHeaderBlockHeight is the collapsed height of an app card's left
// column: title row (22) + column gap (6) + first endpoint row (20). The
// right-side switch stays centered inside this fixed, top-aligned block so
// it never drifts down when the endpoint list expands.
const appCardHeaderBlockHeight float32 = 22 + 6 + 20

type appSummary struct {
	ID            string
	Name          string
	Endpoints     []string
	EndpointsText string
}

func sameAppSummary(a, b appSummary) bool {
	return a.ID == b.ID &&
		a.Name == b.Name &&
		a.EndpointsText == b.EndpointsText &&
		slices.Equal(a.Endpoints, b.Endpoints)
}

func sameAppSummaries(a, b []appSummary) bool {
	return slices.EqualFunc(a, b, sameAppSummary)
}

type appCounts struct {
	enabled int
	total   int
}

var appFilterOptions = []filterOption{
	{id: "all", label: "全部", key: "filter-apps-all"},
	{id: "enabled", label: "已启用", key: "filter-apps-enabled"},
	{id: "disabled", label: "已停用", key: "filter-apps-disabled"},
}

func summarizeApps(resources []routing.Resource) []appSummary {
	if len(resources) == 0 {
		return nil
	}
	type builder struct {
		name      string
		endpoints []string
	}
	byID := make(map[string]*builder)
	var ids []string
	for _, r := range resources {
		b, ok := byID[r.AppID]
		if !ok {
			b = &builder{}
			byID[r.AppID] = b
			ids = append(ids, r.AppID)
		}
		if b.name == "" && strings.TrimSpace(r.AppName) != "" {
			b.name = strings.TrimSpace(r.AppName)
		}
		ep := formatResourceEndpoint(r)
		if !slices.Contains(b.endpoints, ep) {
			b.endpoints = append(b.endpoints, ep)
		}
	}
	slices.Sort(ids)
	out := make([]appSummary, 0, len(ids))
	for _, id := range ids {
		b := byID[id]
		name := b.name
		if name == "" {
			name = id
		}
		out = append(out, appSummary{
			ID:            id,
			Name:          name,
			Endpoints:     b.endpoints,
			EndpointsText: strings.Join(b.endpoints, "\n"),
		})
	}
	return out
}

func formatResourceEndpoint(r routing.Resource) string {
	host := r.Domain
	if host == "" {
		host = r.First.String()
		if r.First != r.Last {
			host += " – " + r.Last.String()
		}
	}
	ports := strconv.Itoa(int(r.FirstPort))
	if r.FirstPort != r.LastPort {
		ports += "–" + strconv.Itoa(int(r.LastPort))
	}
	return host + " · " + ports + " " + r.Protocol
}

func (w *workspace) renderAppsPage() {
	c := ui.Current()
	alive := true
	ui.OnCleanup(func() { alive = false })
	pendingApps := make(map[string]bool)
	bulkPending := ui.NewSignal(false)
	bulkEnable := ui.NewSignal(false)
	expandedApps := ui.NewSignalFunc(map[string]bool{}, maps.Equal)

	runBulk := func(enable bool, successToast string, isInfo bool) {
		if bulkPending.Peek() {
			return
		}
		tabID := w.appsTabID.Peek()
		bulkEnable.Set(enable)
		bulkPending.Set(true)
		go func() {
			err := w.service.SetAllEnabled(tabID, enable)
			c.Post(func() {
				if !alive || w.ctx.Err() != nil {
					return
				}
				bulkPending.Set(false)
				if err != nil {
					kit.ToastError(c, err.Error())
					return
				}
				if isInfo {
					kit.ToastInfo(c, successToast)
				} else {
					kit.ToastSuccess(c, successToast)
				}
			})
		}()
	}

	allApps := ui.NewMemoFunc(func() []appSummary {
		st := w.state.Get()
		p := lookup(st, w.appsTabID.Get())
		if p.ID == "" || len(p.Resources) == 0 {
			return nil
		}
		return summarizeApps(p.Resources)
	}, sameAppSummaries)

	appStats := ui.NewMemo(func() appCounts {
		list := allApps.Get()
		if len(list) == 0 {
			return appCounts{}
		}
		disabled := lookup(w.state.Get(), w.appsTabID.Get()).Disabled
		enabled := 0
		for _, a := range list {
			if !disabled[a.ID] {
				enabled++
			}
		}
		return appCounts{enabled: enabled, total: len(list)}
	})

	filteredApps := ui.NewMemoFunc(func() []appSummary {
		list := allApps.Get()
		if len(list) == 0 {
			return nil
		}
		filter := w.appsFilter.Get()
		var disabled map[string]bool
		if filter == "enabled" || filter == "disabled" {
			disabled = lookup(w.state.Get(), w.appsTabID.Get()).Disabled
		}
		q := strings.ToLower(strings.TrimSpace(w.appsSearch.Get()))
		out := make([]appSummary, 0, len(list))
		for _, a := range list {
			switch filter {
			case "enabled":
				if disabled[a.ID] {
					continue
				}
			case "disabled":
				if !disabled[a.ID] {
					continue
				}
			}
			if q != "" {
				if !strings.Contains(strings.ToLower(a.Name), q) &&
					!strings.Contains(strings.ToLower(a.ID), q) &&
					!strings.Contains(strings.ToLower(a.EndpointsText), q) {
					continue
				}
			}
			out = append(out, a)
		}
		return out
	}, sameAppSummaries)

	ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill), style.Gap(0)).Children(func() {
		// Pinned profile tabs, batch actions & filter toolbar.
		ui.Show(func() bool { return len(w.state.Get().Profiles) > 0 }, func() {
			ui.Column().Style(
				style.Width(style.Fill),
				style.PaddingTop(18),
				style.PaddingX(24),
				style.PaddingBottom(12),
				style.Gap(10),
				style.NoShrink(true),
			).Children(func() {
				ui.Row().Style(
					style.Width(style.Fill),
					style.Align(style.Center),
					style.Justify(style.SpaceBetween),
					style.Gap(10),
					style.Wrap(true),
				).Children(func() {
					ui.Box().Style(style.Grow(1), style.MinWidth(180)).Children(func() {
						kit.Tabs(w.appsTabID, func() []kit.TabItem {
							profiles := w.state.Get().Profiles
							items := make([]kit.TabItem, 0, len(profiles))
							for _, p := range profiles {
								badge := ""
								if n := countUniqueApps(p.Resources); n > 0 {
									badge = strconv.Itoa(n)
								} else if p.Status == app.Online {
									badge = "在线"
								}
								items = append(items, kit.TabItem{
									ID:    p.ID,
									Label: p.Name,
									Badge: badge,
								})
							}
							return items
						}, kit.WithKey("apps-profile-tabs"), kit.WithAriaLabel("接入点标签页"))
					})

					ui.Show(func() bool { return appStats.Get().total > 0 }, func() {
						ui.Row().Style(style.Align(style.Center), style.Gap(8), style.NoShrink(true)).Children(func() {
							kit.StatusBadge(func() string {
								s := appStats.Get()
								return fmt.Sprintf("已启用 %d / %d", s.enabled, s.total)
							}, kit.ToneAccent)
							kit.Button("全部启用",
								kit.WithVariant(kit.ButtonSoftAccent),
								kit.WithSize(kit.SizeSM),
								kit.WithLoading(func() bool { return bulkPending.Get() && bulkEnable.Get() }),
								kit.WithKey("btn-apps-enable-all"),
								kit.WithDisabled(func() bool {
									s := appStats.Get()
									return bulkPending.Get() || s.enabled == s.total
								}),
								kit.WithOnClick(func() {
									runBulk(true, "已全部启用应用", false)
								}),
							)
							kit.Button("全部停用",
								kit.WithVariant(kit.ButtonSecondary),
								kit.WithSize(kit.SizeSM),
								kit.WithLoading(func() bool { return bulkPending.Get() && !bulkEnable.Get() }),
								kit.WithKey("btn-apps-disable-all"),
								kit.WithDisabled(func() bool {
									s := appStats.Get()
									return bulkPending.Get() || s.enabled == 0
								}),
								kit.WithOnClick(func() {
									runBulk(false, "已全部停用应用", true)
								}),
							)
						})
					})
				})

				ui.Show(func() bool { return appStats.Get().total > 0 }, func() {
					ui.Row().Style(style.Width(style.Fill), style.Align(style.Center), style.Gap(10), style.Wrap(true)).Children(func() {
						ui.Box().Style(style.Grow(1), style.MinWidth(180)).Children(func() {
							kit.TextField(w.appsSearch,
								kit.WithLeadingIcon(kit.IconSearch),
								kit.WithPlaceholder("搜索应用名称、域名或 IP…"),
								kit.WithKey("input-apps-search"),
								kit.WithAriaLabel("搜索应用"),
								kit.WithInputRef(&w.appsSearchEl),
								kit.WithInputSize(kit.SizeSM),
								kit.WithFullWidth(),
							)
						})
						renderFilterPills(w.appsFilter, appFilterOptions)
					})
				})
			})
			ui.Divider()
		})

		// Bounded list container (virtualized ui.List must not sit inside ScrollView).
		ui.Column().Style(
			style.Width(style.Fill),
			style.Grow(1),
			style.MinHeight(0),
		).Children(func() {
			ui.DynamicOn(func() string {
				st := w.state.Get()
				if len(st.Profiles) == 0 {
					return "no-profiles"
				}
				tabID := w.appsTabID.Get()
				p := lookup(st, tabID)
				if p.ID == "" {
					return "no-profiles"
				}
				if len(p.Resources) == 0 {
					return "empty:" + p.ID + ":" + string(p.Status)
				}
				return "list:" + p.ID
			}, func(mode string) {
				if mode == "no-profiles" {
					ui.Box().Style(
						style.Width(style.Fill),
						style.PaddingTop(18),
						style.PaddingX(24),
						style.PaddingBottom(16),
					).Children(func() {
						kit.EmptyState(
							kit.IconApps,
							"暂无接入点",
							"请先在首页添加并登录接入点，登录后网关发布的应用将展示在这里。",
							func() {
								kit.Button("前往首页",
									kit.WithVariant(kit.ButtonPrimary),
									kit.WithOnClick(func() { w.activePage.Set(PageHome) }),
								)
							},
						)
					})
					return
				}

				if strings.HasPrefix(mode, "empty:") {
					tabID := w.appsTabID.Peek()
					p := lookup(w.state.Peek(), tabID)
					ui.Box().Style(
						style.Width(style.Fill),
						style.PaddingTop(14),
						style.PaddingX(24),
						style.PaddingBottom(16),
					).Children(func() {
						if p.Status == app.Online {
							kit.EmptyState(
								kit.IconApps,
								"暂无可用应用",
								"当前网关未向「"+p.Name+"」发布任何内网应用资源。",
								nil,
							)
						} else {
							kit.EmptyState(
								kit.IconApps,
								"接入点未连接",
								"登录「"+p.Name+"」后即可查看并控制该接入点发布的应用。",
								func() {
									kit.Button("立即登录",
										kit.WithVariant(kit.ButtonPrimary),
										kit.WithIcon(kit.IconPower),
										kit.WithDisabled(w.busy),
										kit.WithOnClick(func() { w.startConnect(p.ID) }),
									)
								},
							)
						}
					})
					return
				}

				tabID := w.appsTabID.Peek()
				ui.Show(func() bool { return len(filteredApps.Get()) == 0 }, func() {
					ui.Box().Style(
						style.Width(style.Fill),
						style.PaddingTop(14),
						style.PaddingX(24),
						style.PaddingBottom(16),
					).Children(func() {
						kit.EmptyState(
							kit.IconSearch,
							"未找到匹配的应用",
							"尝试更换搜索关键字或切换应用状态筛选条件。",
							func() {
								kit.Button("清除筛选",
									kit.WithVariant(kit.ButtonSecondary),
									kit.WithKey("btn-clear-apps-filter"),
									kit.WithOnClick(func() {
										w.appsSearch.Set("")
										w.appsFilter.Set("all")
									}),
								)
							},
						)
					})
				})

				ui.Show(func() bool { return len(filteredApps.Get()) > 0 }, func() {
					ui.List(filteredApps, func(a appSummary) string { return a.ID }, func(a appSummary, _ ui.ListRow) {
						appID := a.ID
						appName := a.Name
						endpoints := a.Endpoints
						firstEndpoint := ""
						if len(endpoints) > 0 {
							firstEndpoint = endpoints[0]
						}
						expandKey := tabID + ":" + appID
						isExpanded := func() bool { return expandedApps.Get()[expandKey] }
						checked := func() bool { return !lookup(w.state.Get(), tabID).Disabled[appID] }

						ui.Box().Style(style.Width(style.Fill), style.PaddingBottom(10)).Children(func() {
							card := kit.Card(func() {
								ui.Row().Style(style.Width(style.Fill), style.Align(style.Center), style.Gap(12)).Children(func() {
									ui.Column().Style(style.Grow(1), style.MinWidth(0), style.Gap(6)).Children(func() {
										ui.Row().Style(style.Width(style.Fill), style.Height(22), style.Align(style.Center), style.Gap(8)).Children(func() {
											ui.Text(appName).Style(kit.TextSection, style.SingleLine(true), style.NoWrap(true), style.MinWidth(0))
											if appName != appID {
												kit.Badge(appID, kit.ToneNeutral)
											}
										})

										ui.Column().Style(style.Width(style.Fill), style.MinWidth(0), style.Gap(4)).Children(func() {
											ui.Row().Style(style.Width(style.Fill), style.MinWidth(0), style.Height(20), style.Align(style.Center), style.Gap(8)).Children(func() {
												ui.Text(firstEndpoint).Style(kit.TextMuted, style.SingleLine(true), style.MinWidth(0))
												if len(endpoints) > 1 {
													ui.ButtonBase().
														Key("app-expand-" + appID).
														Label("展开 " + appName).
														Expanded(isExpanded).
														Style(appExpandButtonStyle).
														OnClick(func() {
															cur := expandedApps.Peek()
															next := maps.Clone(cur)
															if next == nil {
																next = make(map[string]bool)
															}
															if next[expandKey] {
																delete(next, expandKey)
															} else {
																next[expandKey] = true
															}
															expandedApps.Set(next)
														}).
														Children(func() {
															ui.Text(func() string {
																if isExpanded() {
																	return "收起"
																}
																return fmt.Sprintf("+%d 条", len(endpoints)-1)
															}).Style(appExpandLabelStyle)
															kit.Icon(kit.IconChevronDown, 12, style.Color{}).Style(
																appChevronRotateTransition,
																style.When(isExpanded, style.Rotate(180)),
															)
														})
												}
											})

											if len(endpoints) > 1 {
												ui.Show(isExpanded, func() {
													ui.Column().Style(
														style.Width(style.Fill),
														style.MinWidth(0),
														style.Gap(4),
														style.NoShrink(true),
														kit.CollapseTransition,
														style.Enter(style.Collapse(true), style.Opacity(0)),
														style.Exit(style.Collapse(true), style.Opacity(0)),
													).Children(func() {
														for _, ep := range endpoints[1:] {
															endpoint := ep
															ui.Row().Style(style.Width(style.Fill), style.MinWidth(0), style.Height(20), style.Align(style.Center)).Children(func() {
																ui.Text(endpoint).Style(kit.TextMuted, style.SingleLine(true), style.MaxWidth(style.Fill))
															})
														}
													})
												})
											}
										})
									})

									// Pin the switch to the top of the card: it stays centered in the
									// collapsed header block, so expanding the address list never moves it.
									ui.Box().Style(
										style.Direction(style.Vertical),
										style.Height(appCardHeaderBlockHeight),
										style.Align(style.Center),
										style.Justify(style.Center),
										style.NoShrink(true),
										style.AlignSelf(style.Start),
									).Children(func() {
										kit.ControlledSwitch(
											checked,
											nil,
											func() {
												pendingKey := tabID + ":" + appID
												if pendingApps[pendingKey] {
													return
												}
												pendingApps[pendingKey] = true
												enable := lookup(w.state.Peek(), tabID).Disabled[appID]
												go func() {
													toggleFn := w.service.SetEnabled
													if w.setAppEnabled != nil {
														toggleFn = w.setAppEnabled
													}
													err := toggleFn(tabID, appID, enable)
													c.Post(func() {
														delete(pendingApps, pendingKey)
														if !alive || w.ctx.Err() != nil {
															return
														}
														if err != nil {
															kit.ToastError(c, err.Error())
														}
													})
												}()
											},
											"",
											"app-switch-"+appID,
											kit.WithAriaLabel(appName),
										)
									})
								})
							},
								style.Padding(12, 16),
							)
							card.Key("app-card-" + appID).Label("app-card-" + appID)
						})
					}).
						EstimatedRowHeight(84).
						MoveAnimation(ui.Animation{Duration: kit.DurSelect, Ease: kit.EaseOut}).
						Style(
							style.Width(style.Fill),
							style.Grow(1),
							style.MinHeight(0),
							style.PaddingTop(14),
							style.PaddingBottom(16),
							style.PaddingLeft(24),
							style.PaddingRight(24),
						).
						RowStyle(style.Radius(0)).
						Key("apps-list").
						Label("应用列表")
				})
			})
		})
	})
}
