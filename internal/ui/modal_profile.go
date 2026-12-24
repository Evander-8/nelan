package workspace

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"nelan/internal/app"
	"nelan/internal/store"
	"nelan/internal/ui/kit"
	"nelan/internal/vpn"
)

func (w *workspace) renderProfileModal() {
	kit.ModalFor(w.form, 500, func(draft *profileModalState, panel ui.Element) {
		c := ui.Current()
		modalAlive := true
		var detectCancel context.CancelFunc
		ui.OnCleanup(func() {
			modalAlive = false
			if detectCancel != nil {
				detectCancel()
			}
		})

		profile := draft.Profile
		hasSavedPW := !draft.IsNew && w.service.HasSavedPassword(profile.ID)
		hasSavedSPA := !draft.IsNew && w.service.HasSavedSPA(profile.ID)

		name := ui.NewSignal(profile.Name)
		protocolLabel := ui.NewSignal(protocolLabelFor(profile.NormalizedProtocol()))
		gateway := ui.NewSignal(profile.Gateway)
		methodLabel := ui.NewSignal(methodLabelFor(profile.Method))
		username := ui.NewSignal(profile.Username)
		password := ui.NewSignal("")
		spa := ui.NewSignal("")
		clearSPA := ui.NewSignal(false)
		phone := ui.NewSignal(profile.Phone)
		domain := ui.NewSignal(profile.Domain)
		hidMAC := ui.NewSignal(profile.HIDMAC)
		hidHostname := ui.NewSignal(profile.HIDHostname)
		hidRegister := ui.NewSignal(profile.HIDRegister)
		hidExpanded := ui.NewSignal(profile.HIDMAC != "" || profile.HIDHostname != "" || profile.HIDRegister)
		defaultHIDMAC, defaultHIDHost := vpn.DetectLocalHIDDefaults()
		hidMACPlaceholder := "AA-BB-CC-DD-EE-FF"
		if defaultHIDMAC != "" {
			hidMACPlaceholder = "默认 " + defaultHIDMAC
		}
		hidHostPlaceholder := "留空使用本机名"
		if defaultHIDHost != "" {
			hidHostPlaceholder = "默认 " + defaultHIDHost
		}
		autoLogin := ui.NewSignal(profile.AutoLogin)
		remember := ui.NewSignal(profile.Remember)
		socksEnabled := ui.NewSignal(profile.SOCKSEnabled)
		initialPort := profile.SOCKSPort
		if initialPort <= 0 {
			initialPort = w.service.ProfileSOCKSPortSuggestion(profile.ID)
		}
		if initialPort <= 0 {
			initialPort = app.DefaultProfileSOCKSPort
		}
		socksPort := ui.NewSignal(strconv.Itoa(initialPort))

		isEasyConnect := func() bool {
			return protocolIDFor(protocolLabel.Get()) == store.ProtocolEasyConnect
		}

		saving := ui.NewSignal(false)
		detecting := ui.NewSignal(false)
		detectFeedback := ui.NewSignal("")
		detectErr := ui.NewSignal("")
		detectedOpts := ui.NewSignalFunc([]vpn.AuthOption(nil), nil)
		errMsg := ui.NewSignal("")

		pwPlaceholder := "输入密码（安全存储）"
		if hasSavedPW {
			pwPlaceholder = "留空保持不变"
		}
		spaPlaceholder := "服务隐身安全码（可选）"
		if hasSavedSPA {
			spaPlaceholder = "已保存（留空保持不变）"
		}

		runDetect := func() {
			if detecting.Peek() {
				return
			}
			gw := strings.TrimSpace(gateway.Peek())
			if gw == "" {
				detectErr.Set("请先输入网关地址再执行检测")
				detectFeedback.Set("")
				return
			}
			detectErr.Set("")
			detectFeedback.Set("")
			detectedOpts.Set(nil)
			detecting.Set(true)

			if detectCancel != nil {
				detectCancel()
			}
			var detectCtx context.Context
			detectCtx, detectCancel = context.WithTimeout(w.ctx, 20*time.Second)
			spaCode := strings.TrimSpace(spa.Peek())
			if spaCode == "" && hasSavedSPA && !clearSPA.Peek() {
				spaCode = w.service.SavedSPA(profile.ID)
			}

			go func() {
				opts, err := w.service.DetectGatewayWithSPA(detectCtx, gw, spaCode)
				c.Post(func() {
					if !modalAlive || w.ctx.Err() != nil {
						return
					}
					detecting.Set(false)
					if err != nil {
						detectErr.Set(err.Error())
						kit.ToastError(c, err.Error())
						return
					}
					detectedOpts.Set(slices.Clone(opts))
					if len(opts) == 0 {
						detectErr.Set("网关未返回可用的认证方式")
						return
					}
					supportedCount := 0
					unsupportedCount := 0
					var firstSupported *vpn.AuthOption
					for i := range opts {
						if opts[i].Supported {
							supportedCount++
							if firstSupported == nil {
								firstSupported = &opts[i]
							}
						} else {
							unsupportedCount++
						}
					}
					if firstSupported != nil {
						methodLabel.Set(methodLabelFor(firstSupported.AuthType))
						domain.Set(firstSupported.LoginDomain)
						if unsupportedCount > 0 {
							detectFeedback.Set(fmt.Sprintf("已检测到 %d 项受支持方式（另有 %d 项暂不支持）", supportedCount, unsupportedCount))
						} else {
							detectFeedback.Set(fmt.Sprintf("已检测到 %d 项受支持方式，已自动填入推荐配置", supportedCount))
						}
						kit.ToastSuccess(c, "网关认证方式检测完成")
					} else {
						detectErr.Set(fmt.Sprintf("网关返回了 %d 项认证方式，但当前均不受支持", len(opts)))
						kit.ToastWarning(c, "网关未提供受支持的认证方式")
					}
				})
			}()
		}

		submitSave := func() {
			if saving.Peek() {
				return
			}
			errMsg.Set("")
			proto := protocolIDFor(protocolLabel.Peek())
			socksOn := socksEnabled.Peek()
			rawPort := strings.TrimSpace(socksPort.Peek())
			if rawPort == "" {
				errMsg.Set("请输入独立 SOCKS5 端口")
				return
			}
			dedicatedPort, parseErr := strconv.Atoi(rawPort)
			if parseErr != nil || dedicatedPort < 1 || dedicatedPort > 65535 {
				errMsg.Set("独立 SOCKS5 端口必须是 1 到 65535 之间的整数")
				return
			}
			next := store.Profile{
				ID:           profile.ID,
				Name:         name.Peek(),
				Protocol:     proto,
				Gateway:      gateway.Peek(),
				Method:       methodIDFor(methodLabel.Peek()),
				Username:     username.Peek(),
				Domain:       domain.Peek(),
				Phone:        phone.Peek(),
				HIDMAC:       hidMAC.Peek(),
				HIDHostname:  hidHostname.Peek(),
				HIDRegister:  hidRegister.Peek(),
				Remember:     remember.Peek(),
				AutoLogin:    autoLogin.Peek(),
				SOCKSEnabled: socksOn,
				SOCKSPort:    dedicatedPort,
			}
			pw := password.Peek()
			if proto == store.ProtocolEasyConnect {
				next.Method = "auth/psw"
				next.Domain = ""
				next.Phone = ""
			} else {
				next.HIDMAC = ""
				next.HIDHostname = ""
				next.HIDRegister = false
			}
			if next.Method == "auth/psw" && pw != "" {
				next.Remember = true
			}
			saving.Set(true)
			go func() {
				err := w.service.SaveProfileWithCredentials(next, pw, spa.Peek(), clearSPA.Peek())
				c.Post(func() {
					if !modalAlive || w.ctx.Err() != nil {
						return
					}
					saving.Set(false)
					if err != nil {
						errMsg.Set(err.Error())
						return
					}
					w.form.Set(nil)
					if w.appsTabID.Peek() == "" {
						w.appsTabID.Set(next.ID)
					}
					if applyErr := w.applySOCKSSettings(w.service.Settings()); applyErr != nil {
						kit.ToastWarning(c, "接入点已保存，但独立 SOCKS5 监听失败："+applyErr.Error())
					} else {
						kit.ToastSuccess(c, "接入点已保存")
					}
				})
			}()
		}

		title := "添加接入点"
		if !draft.IsNew {
			title = "编辑接入点"
		}

		panel.Key("modal-profile").Children(func() {
			ui.Row().Style(style.Width(style.Fill), style.Align(style.Center), style.Justify(style.SpaceBetween), style.NoShrink(true), style.PaddingRight(16)).Children(func() {
				ui.Row().Style(style.Align(style.Center), style.Gap(8)).Children(func() {
					kit.Icon(kit.IconServer, 18, kit.Tokens.AccentFg)
					ui.Text(title).Style(kit.TextTitle)
				})
				kit.IconButton(kit.IconClose, "关闭",
					kit.WithSize(kit.SizeSM),
					kit.WithDisabled(saving),
					kit.WithOnClick(func() { w.form.Set(nil) }),
				)
			})

			ui.ScrollView().Style(style.Width(style.Fill), style.Grow(1), style.MinHeight(0)).Children(func() {
				ui.Column().Style(style.Width(style.Fill), style.Gap(10), style.PaddingRight(16), style.PaddingBottom(4)).Children(func() {
					// Name + Protocol row
					ui.Row().Style(style.Width(style.Fill), style.Align(style.End), style.Gap(10)).Children(func() {
						ui.Box().Style(style.Grow(1), style.MinWidth(0)).Children(func() {
							kit.TextField(name,
								kit.WithLabel("名称"),
								kit.WithPlaceholder("例如：办公网 / 校园网"),
								kit.WithKey("field-profile-name"),
								kit.WithFullWidth(),
							)
						})
						ui.Column().Style(style.Width(148), style.NoShrink(true), style.Gap(6)).Children(func() {
							ui.Text("协议类型").Style(
								style.FontSize(12.5),
								style.FontWeight(style.Medium),
								style.TextColor(kit.Tokens.TextSecondary),
							)
							kit.Select(protocolLabel, profileProtocolLabels,
								kit.WithKey("field-profile-protocol"),
								kit.WithAriaLabel("协议类型"),
								kit.WithSelectWidth(148),
								kit.WithFullWidth(),
							)
						})
					})

					// Gateway + inline Detect button (Detect is aTrust-only)
					ui.Row().Style(style.Width(style.Fill), style.Align(style.End), style.Gap(8)).Children(func() {
						ui.Box().Style(style.Grow(1), style.MinWidth(0)).Children(func() {
							kit.TextField(gateway,
								kit.WithLabel("网关地址"),
								kit.WithPlaceholder("vpn.example.com"),
								kit.WithKey("field-profile-gateway"),
								kit.WithFullWidth(),
							)
						})
						ui.Show(func() bool { return !isEasyConnect() }, func() {
							kit.Button(func() string {
								if detecting.Get() {
									return "检测中"
								}
								return "检测"
							},
								kit.WithVariant(kit.ButtonSecondary),
								kit.WithSize(kit.SizeMD),
								kit.WithIcon(kit.IconSearch),
								kit.WithLoading(detecting),
								kit.WithKey("btn-detect-gateway"),
								kit.WithDisabled(detecting),
								kit.WithOnClick(runDetect),
							)
						})
					})

					ui.Show(isEasyConnect, func() {
						ui.Column().Style(
							style.Width(style.Fill),
							style.Gap(10),
							style.NoShrink(true),
							kit.CollapseTransition,
							style.Enter(style.Collapse(true), style.Opacity(0)),
							style.Exit(style.Collapse(true), style.Opacity(0)),
						).Children(func() {
							ui.Row().Style(style.Width(style.Fill), style.Gap(10), style.NoShrink(true)).Children(func() {
								ui.Box().Style(style.Grow(1), style.Basis(0), style.MinWidth(0)).Children(func() {
									kit.TextField(username,
										kit.WithLabel("账号"),
										kit.WithPlaceholder("输入登录账号"),
										kit.WithKey("field-profile-username"),
										kit.WithFullWidth(),
									)
								})
								ui.Box().Style(style.Grow(1), style.Basis(0), style.MinWidth(0)).Children(func() {
									kit.TextField(password,
										kit.WithLabel("密码"),
										kit.WithPassword(true),
										kit.WithPlaceholder(pwPlaceholder),
										kit.WithKey("field-profile-password"),
										kit.WithFullWidth(),
									)
								})
							})
							ui.Column().Style(
								style.Width(style.Fill),
								style.Gap(8),
								style.NoShrink(true),
								style.Padding(8, 10),
								style.Radius(8),
								style.Background(kit.Tokens.SubCardBg),
								style.BorderWidth(1),
								style.BorderColor(kit.Tokens.Border),
							).Children(func() {
								ui.Row().
									Key("toggle-profile-hid").
									Label("硬件认证（auth/hid）").
									Role(ui.RoleButton).
									Style(
										style.Width(style.Fill),
										style.Align(style.Center),
										style.Justify(style.SpaceBetween),
										style.Cursor(style.CursorPointer),
									).
									OnClick(func() {
										hidExpanded.Set(!hidExpanded.Peek())
									}).
									Children(func() {
										ui.Row().Style(style.Align(style.Center), style.Gap(6)).Children(func() {
											ui.Text("硬件认证（auth/hid）").Style(
												style.FontSize(12.5),
												style.FontWeight(style.Medium),
												style.TextColor(kit.Tokens.TextSecondary),
											)
											ui.Text(func() string {
												custom := strings.TrimSpace(hidMAC.Get()) != "" || strings.TrimSpace(hidHostname.Get()) != ""
												autoReg := hidRegister.Get()
												switch {
												case custom && autoReg:
													return "已自定义 · 自动申请"
												case custom:
													return "已自定义"
												case autoReg:
													return "自动获取本机 · 自动申请"
												default:
													return "自动获取本机"
												}
											}).Style(kit.TextCaption)
										})
										kit.Icon(kit.IconChevronDown, 14, kit.Tokens.TextMuted).Style(
											thanksChevronRotateTransition,
											style.When(hidExpanded, style.Rotate(180)),
										)
									})

								ui.Show(hidExpanded, func() {
									ui.Column().Style(
										style.Width(style.Fill),
										style.Gap(8),
										style.PaddingTop(2),
										style.NoShrink(true),
										kit.CollapseTransition,
										style.Enter(style.Collapse(true), style.Opacity(0)),
										style.Exit(style.Collapse(true), style.Opacity(0)),
									).Children(func() {
										ui.Row().Style(style.Width(style.Fill), style.Gap(10), style.NoShrink(true)).Children(func() {
											ui.Box().Style(style.Grow(1), style.Basis(0), style.MinWidth(0)).Children(func() {
												kit.TextField(hidMAC,
													kit.WithLabel("设备 MAC"),
													kit.WithPlaceholder(hidMACPlaceholder),
													kit.WithKey("field-profile-hid-mac"),
													kit.WithFullWidth(),
												)
											})
											ui.Box().Style(style.Grow(1), style.Basis(0), style.MinWidth(0)).Children(func() {
												kit.TextField(hidHostname,
													kit.WithLabel("设备主机名"),
													kit.WithPlaceholder(hidHostPlaceholder),
													kit.WithKey("field-profile-hid-hostname"),
													kit.WithFullWidth(),
												)
											})
										})
										kit.Checkbox(hidRegister, "未绑定时自动提交绑定申请（需管理员审批）", "field-profile-hid-register")
										ui.Text("留空时自动读取本机网卡 MAC 与主机名；仅在网关要求 auth/hid 时使用。").Style(kit.TextCaption)
									})
								})
							})
						})
					})

					ui.Show(func() bool { return !isEasyConnect() }, func() {
						ui.Column().Style(style.Width(style.Fill), style.Gap(10), style.NoShrink(true)).Children(func() {
							// Detected options quick-fill pills
							ui.Show(func() bool { return detectFeedback.Get() != "" }, func() {
								ui.Text(detectFeedback).Style(
									kit.TextCaption,
									style.TextColor(kit.Tokens.Success),
									style.NoShrink(true),
									kit.CollapseTransition,
									style.Enter(style.Collapse(true), style.Opacity(0)),
									style.Exit(style.Collapse(true), style.Opacity(0)),
								)
							})
							ui.Show(func() bool { return detectErr.Get() != "" }, func() {
								ui.Text(detectErr).Style(
									kit.TextCaption,
									style.TextColor(kit.Tokens.Danger),
									style.NoShrink(true),
									kit.CollapseTransition,
									style.Enter(style.Collapse(true), style.Opacity(0)),
									style.Exit(style.Collapse(true), style.Opacity(0)),
								)
							})
							ui.Show(func() bool { return len(detectedOpts.Get()) > 0 }, func() {
								ui.Row().Style(
									style.Width(style.Fill),
									style.Wrap(true),
									style.Gap(6),
									style.NoShrink(true),
									kit.CollapseTransition,
									style.Enter(style.Collapse(true), style.Opacity(0)),
									style.Exit(style.Collapse(true), style.Opacity(0)),
								).Children(func() {
									ui.For(detectedOpts.Get, func(opt vpn.AuthOption) string {
										return opt.AuthType + "|" + opt.LoginDomain + "|" + opt.AuthName
									}, func(opt vpn.AuthOption) {
										pillLabel := formatDetectedOption(opt)
										if opt.Supported {
											kit.Button(pillLabel,
												kit.WithSize(kit.SizeSM),
												kit.WithVariant(kit.ButtonSoftAccent),
												kit.WithOnClick(func() {
													methodLabel.Set(methodLabelFor(opt.AuthType))
													domain.Set(opt.LoginDomain)
												}),
											)
										} else {
											kit.Button("不支持："+pillLabel,
												kit.WithSize(kit.SizeSM),
												kit.WithVariant(kit.ButtonSecondary),
												kit.WithDisabled(true),
											)
										}
									})
								})
							})

							// Auth Method select
							ui.Column().Style(style.Width(style.Fill), style.Gap(6)).Children(func() {
								ui.Text("认证方式").Style(
									style.FontSize(12.5),
									style.FontWeight(style.Medium),
									style.TextColor(kit.Tokens.TextSecondary),
								)
								kit.Select(methodLabel, loginMethodLabels,
									kit.WithKey("field-profile-method"),
									kit.WithAriaLabel("认证方式"),
									kit.WithFullWidth(),
								)
							})

							// Method-specific credentials
							ui.Show(func() bool { return methodLabel.Get() == loginMethodLabels[0] }, func() {
								ui.Row().Style(
									style.Width(style.Fill),
									style.Gap(10),
									style.NoShrink(true),
									kit.CollapseTransition,
									style.Enter(style.Collapse(true), style.Opacity(0)),
									style.Exit(style.Collapse(true), style.Opacity(0)),
								).Children(func() {
									ui.Box().Style(style.Grow(1), style.Basis(0), style.MinWidth(0)).Children(func() {
										kit.TextField(username,
											kit.WithLabel("账号"),
											kit.WithPlaceholder("输入登录账号"),
											kit.WithKey("field-profile-username"),
											kit.WithFullWidth(),
										)
									})
									ui.Box().Style(style.Grow(1), style.Basis(0), style.MinWidth(0)).Children(func() {
										kit.TextField(password,
											kit.WithLabel("密码"),
											kit.WithPassword(true),
											kit.WithPlaceholder(pwPlaceholder),
											kit.WithKey("field-profile-password"),
											kit.WithFullWidth(),
										)
									})
								})
							})

							ui.Show(func() bool { return methodLabel.Get() == loginMethodLabels[1] }, func() {
								kit.TextField(phone,
									kit.WithLabel("手机号"),
									kit.WithPlaceholder("输入接收短信的手机号"),
									kit.WithKey("field-profile-phone"),
									kit.WithFullWidth(),
								).Style(
									style.NoShrink(true),
									kit.CollapseTransition,
									style.Enter(style.Collapse(true), style.Opacity(0)),
									style.Exit(style.Collapse(true), style.Opacity(0)),
								)
							})

							ui.Row().Style(style.Width(style.Fill), style.Gap(10), style.NoShrink(true)).Children(func() {
								ui.Box().Style(style.Grow(1), style.Basis(0), style.MinWidth(0)).Children(func() {
									kit.TextField(domain,
										kit.WithLabel("认证域"),
										kit.WithPlaceholder("认证域（可选）"),
										kit.WithKey("field-profile-domain"),
										kit.WithFullWidth(),
									)
								})
								ui.Box().Style(style.Grow(1), style.Basis(0), style.MinWidth(0)).Children(func() {
									kit.TextField(spa,
										kit.WithLabel("安全码（SPA）"),
										kit.WithPlaceholder(spaPlaceholder),
										kit.WithKey("field-profile-spa"),
										kit.WithFullWidth(),
									)
								})
							})
						})
					})

					ui.Row().Style(style.Width(style.Fill), style.Align(style.Center), style.Gap(18), style.Wrap(true), style.PaddingTop(2)).Children(func() {
						kit.Checkbox(autoLogin, "应用启动时自动登录", "field-profile-autologin")
						kit.Checkbox(remember, "记住登录信息", "field-profile-remember")
						kit.Checkbox(socksEnabled, "启用独立 SOCKS5 端口", "field-profile-socks-enabled")
						ui.Show(func() bool { return hasSavedSPA }, func() {
							kit.Checkbox(clearSPA, "清除已保存的安全码", "field-profile-spa-clear")
						})
					})

					ui.Column().Style(style.Width(style.Fill), style.Gap(6)).Children(func() {
						ui.Text("独立 SOCKS5 端口").Style(
							style.FontSize(12.5),
							style.FontWeight(style.Medium),
							style.TextColor(kit.Tokens.TextSecondary),
						)
						kit.TextField(socksPort,
							kit.WithPlaceholder("端口"),
							kit.WithKey("field-profile-socks-port"),
							kit.WithAriaLabel("独立 SOCKS5 端口"),
							kit.WithDisabled(func() bool { return !socksEnabled.Get() }),
							kit.WithFullWidth(),
						)
					})
				})
			})

			ui.Show(func() bool { return errMsg.Get() != "" }, func() {
				ui.Text(errMsg).Style(
					kit.TextCaption,
					style.TextColor(kit.Tokens.Danger),
					style.NoShrink(true),
					style.PaddingRight(16),
					kit.CollapseTransition,
					style.Enter(style.Collapse(true), style.Opacity(0)),
					style.Exit(style.Collapse(true), style.Opacity(0)),
				)
			})

			ui.Row().Style(style.Width(style.Fill), style.Align(style.Center), style.Justify(style.SpaceBetween), style.Gap(8), style.NoShrink(true), style.PaddingRight(16)).Children(func() {
				if !draft.IsNew {
					isProfileActive := func() bool {
						p := lookup(w.state.Get(), profile.ID)
						return p.ID != "" && p.Status != app.Offline
					}
					ui.Row().Style(style.Align(style.Center), style.Gap(8), style.NoShrink(true)).Children(func() {
						kit.Button("删除接入点",
							kit.WithVariant(kit.ButtonDangerOutline),
							kit.WithSize(kit.SizeMD),
							kit.WithIcon(kit.IconTrash),
							kit.WithKey("btn-delete-profile-in-modal"),
							kit.WithDisabled(func() bool {
								return saving.Get() || w.busy.Get() || isProfileActive()
							}),
							kit.WithOnClick(func() {
								cur := lookup(w.state.Peek(), profile.ID)
								if cur.ID != "" && cur.Status != app.Offline {
									return
								}
								target := profile
								if cur.ID != "" {
									target = cur.Profile
								}
								w.form.Set(nil)
								w.deleteTarget.Set(&target)
							}),
						)
						ui.Show(func() bool {
							m := profile.Method
							if m == "" {
								m = "auth/psw"
							}
							return !isProfileActive() && (isEasyConnect() || m == "auth/psw")
						}, func() {
							kit.Button("修改密码",
								kit.WithVariant(kit.ButtonSecondary),
								kit.WithSize(kit.SizeMD),
								kit.WithKey("btn-open-change-password"),
								kit.WithDisabled(saving),
								kit.WithOnClick(func() {
									if isProfileActive() {
										return
									}
									id := profile.ID
									w.form.Set(nil)
									w.changePasswordTarget.Set(id)
								}),
							)
						})
						ui.Show(isProfileActive, func() {
							ui.Text("断开后可删除").Style(kit.TextCaption)
						})
					})
				} else {
					ui.Box()
				}

				ui.Row().Style(style.Align(style.Center), style.Gap(8), style.NoShrink(true)).Children(func() {
					kit.Button("取消",
						kit.WithVariant(kit.ButtonSecondary),
						kit.WithSize(kit.SizeMD),
						kit.WithKey("btn-cancel-profile"),
						kit.WithDisabled(saving),
						kit.WithOnClick(func() { w.form.Set(nil) }),
					)
					kit.Button("保存接入点",
						kit.WithVariant(kit.ButtonPrimary),
						kit.WithSize(kit.SizeMD),
						kit.WithLoading(saving),
						kit.WithKey("btn-save-profile"),
						kit.WithDisabled(saving),
						kit.WithOnClick(submitSave),
					)
				})
			})
		})
	}, kit.WithModalTitle("接入点设置"), kit.WithModalStyle(style.Padding(20, 4, 20, 20), style.Gap(12)))
}

func formatDetectedOption(opt vpn.AuthOption) string {
	base := opt.AuthType
	if opt.Supported {
		base = methodLabelFor(opt.AuthType)
	} else if opt.AuthName != "" {
		base = opt.AuthName + " (" + opt.AuthType + ")"
	}
	if opt.LoginDomain != "" {
		return base + " · " + opt.LoginDomain
	}
	return base
}

func (w *workspace) renderDeleteProfileModal() {
	kit.ModalFor(w.deleteTarget, 390, func(target *store.Profile, panel ui.Element) {
		c := ui.Current()
		panel.Key("modal-delete-profile").Children(func() {
			ui.Row().Style(style.Align(style.Center), style.Gap(8)).Children(func() {
				kit.Icon(kit.IconTrash, 18, kit.Tokens.Danger)
				ui.Text("删除接入点？").Style(kit.TextTitle)
			})
			ui.Text("将移除「" + target.Name + "」的配置与已保存的凭据，此操作不可撤销。").Style(kit.TextMuted)
			ui.Row().Style(style.Width(style.Fill), style.Justify(style.End), style.Gap(8)).Children(func() {
				kit.Button("取消",
					kit.WithVariant(kit.ButtonSecondary),
					kit.WithSize(kit.SizeMD),
					kit.WithKey("btn-delete-cancel"),
					kit.WithDisabled(w.busy),
					kit.WithOnClick(func() { w.deleteTarget.Set(nil) }),
				)
				kit.Button("确认删除",
					kit.WithVariant(kit.ButtonDanger),
					kit.WithSize(kit.SizeMD),
					kit.WithKey("btn-delete-confirm"),
					kit.WithDisabled(w.busy),
					kit.WithOnClick(func() {
						id := target.ID
						w.deleteTarget.Set(nil)
						w.run(func() error { return w.service.DeleteProfile(id) }, func() {
							if applyErr := w.applySOCKSSettings(w.service.Settings()); applyErr != nil {
								kit.ToastWarning(c, "已删除接入点，但独立 SOCKS5 监听更新失败："+applyErr.Error())
							} else {
								kit.ToastInfo(c, "已删除接入点")
							}
						})
					}),
				)
			})
		})
	}, kit.WithModalTitle("删除接入点"))
}

func (w *workspace) renderLoginPasswordModal() {
	kit.ModalFor(w.loginPasswordTarget, 390, func(profileID string, panel ui.Element) {
		p := lookup(w.state.Peek(), profileID)
		pw := ui.NewSignal("")
		remember := ui.NewSignal(true)
		errMsg := ui.NewSignal("")

		submit := func() {
			val := pw.Peek()
			if val == "" {
				errMsg.Set("请输入登录密码")
				return
			}
			save := remember.Peek()
			w.loginPasswordTarget.Set("")
			w.run(func() error {
				if save {
					prof := p.Profile
					prof.Remember = true
					if err := w.service.SaveProfileWithPassword(prof, val); err != nil {
						return err
					}
				}
				return w.service.Connect(profileID, val)
			}, nil)
		}

		panel.Key("modal-login-password").Children(func() {
			ui.Row().Style(style.Align(style.Center), style.Gap(8)).Children(func() {
				kit.Icon(kit.IconKey, 18, kit.Tokens.AccentFg)
				ui.Text("输入登录密码").Style(kit.TextTitle)
			})
			ui.Text("接入点「" + p.Name + "」尚未保存密码，请输入密码以继续登录。").Style(kit.TextMuted)

			kit.TextField(pw,
				kit.WithLabel("密码"),
				kit.WithPassword(true),
				kit.WithPlaceholder("输入登录密码"),
				kit.WithKey("field-login-password"),
				kit.WithFullWidth(),
				kit.WithOnSubmit(submit),
			)

			kit.Checkbox(remember, "保存密码以便下次自动登录", "field-login-remember")

			ui.Show(func() bool { return errMsg.Get() != "" }, func() {
				ui.Text(errMsg).Style(
					kit.TextCaption,
					style.TextColor(kit.Tokens.Danger),
					style.NoShrink(true),
					kit.CollapseTransition,
					style.Enter(style.Collapse(true), style.Opacity(0)),
					style.Exit(style.Collapse(true), style.Opacity(0)),
				)
			})

			ui.Row().Style(style.Width(style.Fill), style.Justify(style.End), style.Gap(8)).Children(func() {
				kit.Button("取消",
					kit.WithVariant(kit.ButtonSecondary),
					kit.WithSize(kit.SizeMD),
					kit.WithKey("btn-login-password-cancel"),
					kit.WithOnClick(func() { w.loginPasswordTarget.Set("") }),
				)
				kit.Button("立即登录",
					kit.WithVariant(kit.ButtonPrimary),
					kit.WithSize(kit.SizeMD),
					kit.WithKey("btn-login-password-submit"),
					kit.WithOnClick(submit),
				)
			})
		})
	}, kit.WithModalTitle("输入登录密码"))
}

func (w *workspace) renderChangePasswordModal() {
	kit.ModalFor(w.changePasswordTarget, 420, func(profileID string, panel ui.Element) {
		c := ui.Current()
		modalAlive := true
		var reqCancel context.CancelFunc
		ui.OnCleanup(func() {
			modalAlive = false
			if reqCancel != nil {
				reqCancel()
			}
		})

		p := lookup(w.state.Peek(), profileID)
		hasSavedPW := w.service.HasSavedPassword(profileID)
		protoLabel := protocolLabelFor(p.NormalizedProtocol())

		oldPwd := ui.NewSignal("")
		newPwd := ui.NewSignal("")
		confirmPwd := ui.NewSignal("")
		submitting := ui.NewSignal(false)
		errMsg := ui.NewSignal("")

		oldPlaceholder := "输入当前密码"
		if hasSavedPW {
			oldPlaceholder = "留空使用已保存密码"
		}

		closeModal := func() {
			if reqCancel != nil {
				reqCancel()
				reqCancel = nil
			}
			w.changePasswordTarget.Set("")
		}

		submit := func() {
			if submitting.Peek() {
				return
			}
			oldVal := oldPwd.Peek()
			if oldVal == "" && !hasSavedPW {
				errMsg.Set("请输入当前密码")
				return
			}
			newVal := newPwd.Peek()
			if newVal == "" {
				errMsg.Set("请输入新密码")
				return
			}
			if newVal != confirmPwd.Peek() {
				errMsg.Set("两次输入的新密码不一致")
				return
			}
			errMsg.Set("")
			submitting.Set(true)

			var reqCtx context.Context
			reqCtx, reqCancel = context.WithCancel(w.ctx)
			go func() {
				err := w.service.ChangePassword(reqCtx, profileID, oldVal, newVal)
				c.Post(func() {
					if !modalAlive || w.ctx.Err() != nil {
						return
					}
					submitting.Set(false)
					reqCancel = nil
					if err != nil {
						errMsg.Set(err.Error())
						return
					}
					w.changePasswordTarget.Set("")
					kit.ToastSuccess(c, "接入点「"+p.Name+"」密码修改成功")
				})
			}()
		}

		panel.Key("modal-change-password").Children(func() {
			ui.Row().Style(style.Align(style.Center), style.Gap(8)).Children(func() {
				kit.Icon(kit.IconKey, 18, kit.Tokens.AccentFg)
				ui.Column().Style(style.Grow(1), style.MinWidth(0), style.Gap(2)).Children(func() {
					ui.Text("修改密码").Style(kit.TextTitle)
					ui.Text(p.Name + " · " + protoLabel).Style(kit.TextCaption)
				})
			})

			ui.Text("将直接通过网关提交密码修改；成功后会自动更新本地保存的密码。若网关需要验证码，将自动弹出验证窗口。").Style(kit.TextMuted)

			kit.TextField(oldPwd,
				kit.WithLabel("当前密码"),
				kit.WithPassword(true),
				kit.WithPlaceholder(oldPlaceholder),
				kit.WithKey("field-change-old-password"),
				kit.WithFullWidth(),
			)
			kit.TextField(newPwd,
				kit.WithLabel("新密码"),
				kit.WithPassword(true),
				kit.WithPlaceholder("输入新密码"),
				kit.WithKey("field-change-new-password"),
				kit.WithFullWidth(),
			)
			kit.TextField(confirmPwd,
				kit.WithLabel("确认新密码"),
				kit.WithPassword(true),
				kit.WithPlaceholder("再次输入新密码"),
				kit.WithKey("field-change-confirm-password"),
				kit.WithFullWidth(),
				kit.WithOnSubmit(submit),
			)

			ui.Show(func() bool { return errMsg.Get() != "" }, func() {
				ui.Text(errMsg).Style(
					kit.TextCaption,
					style.TextColor(kit.Tokens.Danger),
					style.NoShrink(true),
					kit.CollapseTransition,
					style.Enter(style.Collapse(true), style.Opacity(0)),
					style.Exit(style.Collapse(true), style.Opacity(0)),
				)
			})

			ui.Show(submitting, func() {
				ui.Row().Style(
					style.Align(style.Center),
					style.Gap(6),
					style.NoShrink(true),
					kit.CollapseTransition,
					style.Enter(style.Collapse(true), style.Opacity(0)),
					style.Exit(style.Collapse(true), style.Opacity(0)),
				).Children(func() {
					kit.Spinner(12, kit.Tokens.AccentFg)
					ui.Text("正在提交修改密码请求…").Style(kit.TextCaption, style.TextColor(kit.Tokens.AccentFg))
				})
			})

			ui.Row().Style(style.Width(style.Fill), style.Justify(style.End), style.Gap(8)).Children(func() {
				kit.Button("取消",
					kit.WithVariant(kit.ButtonSecondary),
					kit.WithSize(kit.SizeMD),
					kit.WithKey("btn-change-password-cancel"),
					kit.WithOnClick(closeModal),
				)
				kit.Button("确认修改",
					kit.WithVariant(kit.ButtonPrimary),
					kit.WithSize(kit.SizeMD),
					kit.WithLoading(submitting),
					kit.WithKey("btn-change-password-submit"),
					kit.WithDisabled(submitting),
					kit.WithOnClick(submit),
				)
			})
		})
	}, kit.WithModalTitle("修改密码"))
}
