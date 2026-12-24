package workspace

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"nelan/internal/app"
	"nelan/internal/vpn"
	"nelan/internal/ui/kit"
)

type clickPoint struct {
	displayX float32
	displayY float32
	natX     int
	natY     int
}

var markerLabelStyle = style.Of(
	style.FontSize(11),
	style.FontWeight(style.Bold),
)

func (w *workspace) challengeModalLocked() bool {
	id := w.challengeProfileID.Peek()
	if id == "" {
		return false
	}
	p := lookup(w.state.Peek(), id)
	return p.ID != "" && p.Status == app.Connecting
}

func challengeStepTitle(ch vpn.Challenge) string {
	switch ch.Kind {
	case "click-captcha":
		return "图形点选验证"
	case "text-captcha":
		return "图形验证码"
	case "external":
		return "浏览器认证"
	case "device-reason":
		return "申请绑定受信任设备"
	case "confirm":
		if ch.CodeKind == "hid-register" {
			return "设备绑定确认"
		}
		return "操作确认"
	case "password-change":
		switch ch.CodeKind {
		case "initial":
			return "修改初始密码"
		case "expired":
			return "密码已过期"
		case "rename":
			return "修改账号与密码"
		default:
			return "修改密码"
		}
	case "code":
		switch ch.CodeKind {
		case "sms":
			return "短信验证码"
		case "totp":
			return "动态口令 (TOTP)"
		case "radius":
			return "RADIUS 验证码"
		case "device":
			return "信任设备验证"
		default:
			return "动态验证码"
		}
	default:
		return "完成登录验证"
	}
}

func (w *workspace) renderChallengeModal() {
	kit.Modal(w.challengeOpen, 440, func(panel ui.Element) {
		c := ui.Current()
		waitingNext := ui.NewSignal(false)

		currentPromptID := func() uint64 {
			id := w.challengeProfileID.Get()
			if id == "" {
				return 0
			}
			p := lookup(w.state.Get(), id)
			if p.Pending == nil {
				return 0
			}
			return p.Pending.ID
		}

		// Reset waitingNext whenever the gateway issues a new prompt.
		ui.Watch(currentPromptID, func(nextID, prevID uint64) {
			if nextID != 0 && nextID != prevID {
				waitingNext.Set(false)
			}
		})

		cancelChallenge := func() {
			id := w.challengeProfileID.Peek()
			w.challengeProfileID.Set("")
			w.challengeOpen.Set(false)
			w.cancelLogin(id, c)
		}

		renderFooter := func(submitDisabled func() bool, onSubmit func()) {
			submitText := "提交验证"
			if id := w.challengeProfileID.Peek(); id != "" {
				if p := lookup(w.state.Peek(), id); p.Pending != nil {
					switch p.Pending.Challenge.Kind {
					case "confirm", "device-reason":
						submitText = "提交申请"
					case "password-change":
						submitText = "修改并继续"
					}
				}
			}
			ui.Row().Style(style.Width(style.Fill), style.Justify(style.SpaceBetween), style.Align(style.Center)).Children(func() {
				kit.Button("取消登录",
					kit.WithVariant(kit.ButtonSecondary),
					kit.WithSize(kit.SizeMD),
					kit.WithKey("btn-cancel-challenge"),
					kit.WithOnClick(cancelChallenge),
				)
				if onSubmit != nil {
					kit.Button(submitText,
						kit.WithVariant(kit.ButtonPrimary),
						kit.WithSize(kit.SizeMD),
						kit.WithLoading(waitingNext),
						kit.WithKey("btn-submit-challenge"),
						kit.WithDisabled(submitDisabled),
						kit.WithOnClick(onSubmit),
					)
				}
			})
		}

		panel.Key("modal-challenge").Children(func() {
			// Header
			ui.Row().Style(style.Width(style.Fill), style.Align(style.Center), style.Justify(style.SpaceBetween), style.Gap(10)).Children(func() {
				ui.Row().Style(style.Grow(1), style.MinWidth(0), style.Align(style.Center), style.Gap(8)).Children(func() {
					kit.Icon(kit.IconKey, 18, kit.Tokens.AccentFg)
					ui.Column().Style(style.Grow(1), style.MinWidth(0), style.Gap(2)).Children(func() {
						ui.Text(func() string {
							id := w.challengeProfileID.Get()
							p := lookup(w.state.Get(), id)
							if p.Pending != nil {
								return challengeStepTitle(p.Pending.Challenge)
							}
							return "登录验证"
						}).Style(kit.TextTitle)

						ui.Text(func() string {
							id := w.challengeProfileID.Get()
							p := lookup(w.state.Get(), id)
							if p.Name != "" {
								return "接入点「" + p.Name + "」"
							}
							return "请完成安全验证"
						}).Style(kit.TextCaption)
					})
				})
				isWaiting := func() bool {
					return waitingNext.Get() || currentPromptID() == 0
				}
				kit.StatusBadgeLoading(func() string {
					if isWaiting() {
						return "验证中"
					}
					return "待验证"
				}, func() kit.StatusTone {
					if isWaiting() {
						return kit.ToneWarning
					}
					return kit.ToneAccent
				}, isWaiting)
			})

			// Body dynamically swaps between challenge steps inside the same modal.
			ui.DynamicOn(currentPromptID, func(promptID uint64) {
				if promptID == 0 {
					ui.Box().Style(
						style.Width(style.Fill),
						style.Padding(24, 16),
						style.Radius(12),
						style.Background(kit.Tokens.SubCardBg),
						style.BorderWidth(1),
						style.BorderColor(kit.Tokens.Border),
						style.Align(style.Center),
						style.Justify(style.Center),
					).Children(func() {
						ui.Row().Style(style.Align(style.Center), style.Gap(8)).Children(func() {
							kit.Spinner(14, kit.Tokens.TextMuted)
							ui.Text("正在验证，等待下一步…").Style(kit.TextMuted)
						})
					})
					renderFooter(nil, nil)
					return
				}

				id := w.challengeProfileID.Peek()
				p := lookup(w.state.Peek(), id)
				if p.Pending == nil {
					renderFooter(nil, nil)
					return
				}
				prompt := *p.Pending
				ch := prompt.Challenge
				errMsg := ui.NewSignal("")

				if ch.Message != "" {
					ui.Text(ch.Message).Style(kit.TextBody)
				}

				if ch.Kind == "click-captcha" {
					w.renderClickCaptchaStep(id, prompt, ch, waitingNext, errMsg, renderFooter)
					return
				}

				if ch.Kind == "password-change" {
					w.renderPasswordChangeStep(c, id, prompt, ch, waitingNext, errMsg, cancelChallenge)
					return
				}

				if ch.Kind == "confirm" {
					ui.Show(waitingNext, func() {
						ui.Row().Style(
							style.Align(style.Center),
							style.Gap(6),
							style.NoShrink(true),
							kit.CollapseTransition,
							style.Enter(style.Collapse(true), style.Opacity(0)),
							style.Exit(style.Collapse(true), style.Opacity(0)),
						).Children(func() {
							kit.Spinner(12, kit.Tokens.AccentFg)
							ui.Text("正在提交绑定申请…").Style(kit.TextCaption, style.TextColor(kit.Tokens.AccentFg))
						})
					})
					renderFooter(waitingNext.Get, func() {
						if waitingNext.Peek() {
							return
						}
						waitingNext.Set(true)
						w.service.Answer(id, prompt.ID, vpn.Answer{Confirm: true})
					})
					return
				}

				w.renderCodeChallengeStep(c, id, prompt, ch, waitingNext, errMsg, renderFooter)
			})
		})
	}, kit.WithModalLocked(w.challengeModalLocked), kit.WithModalTitle("登录验证"))
}

func (w *workspace) renderClickCaptchaStep(
	profileID string,
	prompt app.Prompt,
	ch vpn.Challenge,
	waitingNext *ui.Signal[bool],
	errMsg *ui.Signal[string],
	renderFooter func(submitDisabled func() bool, onSubmit func()),
) {
	points := ui.NewSignalFunc([]clickPoint(nil), nil)
	pointsSeq := ui.NewSignal(0)
	var natW, natH float32

	if len(ch.Image) > 0 {
		bitmap, err := ui.DecodeBitmap(ch.Image)
		if err != nil {
			ui.Text("无法解析点选验证码图片，请取消后重试。").Style(kit.TextCaption, style.TextColor(kit.Tokens.Danger))
		} else {
			natW, natH = ui.ImageSize(bitmap)
			dispW, dispH := natW, natH
			if dispW > 360 {
				dispH = dispH * 360 / dispW
				dispW = 360
			}

			ui.Box().Style(
				style.Padding(6),
				style.Radius(12),
				style.Background(kit.Tokens.SubCardBg),
				style.BorderWidth(1),
				style.BorderColor(kit.Tokens.Border),
				style.Align(style.Center),
				style.Justify(style.Center),
			).Children(func() {
				imgEl := ui.Image(bitmap).Style(
					style.Width(dispW),
					style.Height(dispH),
					style.Radius(8),
					style.Cursor(style.CursorPointer),
				)
				imgEl.Key("captcha-click-image").Label("点选验证码图片")

				ui.Watch(pointsSeq.Get, func(_, _ int) {
					imgEl.Repaint()
				})

				imgEl.DrawOver(func(p *ui.Painter, r ui.Rect) {
					pts := points.Peek()
					accent := p.Theme().Resolve(kit.Tokens.Accent)
					halo := style.Hex("#FFFFFF")
					fg := style.Hex("#FFFFFF")
					for i, pt := range pts {
						cx := r.X + pt.displayX
						cy := r.Y + pt.displayY
						outer := ui.Rect{X: cx - 11, Y: cy - 11, W: 22, H: 22}
						inner := ui.Rect{X: cx - 9, Y: cy - 9, W: 18, H: 18}
						p.Fill(outer, halo, 11)
						p.Fill(inner, accent, 9)

						label := strconv.Itoa(i + 1)
						layout := p.ShapeText(label, markerLabelStyle, 0)
						p.Text(layout, cx-layout.Width/2, cy-layout.Height/2, fg)
					}
				})

				imgEl.OnPointer(func(ev ui.PointerEvent) {
					if waitingNext.Peek() {
						return
					}
					if ev.Kind == ui.PointerPress && ev.Button == 0 && ev.X >= 0 && ev.X < dispW && ev.Y >= 0 && ev.Y < dispH {
						errMsg.Set("")
						nx := int(ev.X * natW / dispW)
						ny := int(ev.Y * natH / dispH)
						next := append(slices.Clone(points.Peek()), clickPoint{
							displayX: ev.X,
							displayY: ev.Y,
							natX:     nx,
							natY:     ny,
						})
						points.Set(next)
						pointsSeq.Set(pointsSeq.Peek() + 1)
					}
				})
			})
		}
	}

	ui.Row().Style(style.Width(style.Fill), style.Align(style.Center), style.Justify(style.SpaceBetween)).Children(func() {
		ui.Text(func() string {
			return fmt.Sprintf("已选 %d 处", len(points.Get()))
		}).Style(kit.TextCaption)

		ui.Row().Style(style.Gap(8)).Children(func() {
			kit.Button("撤销",
				kit.WithSize(kit.SizeSM),
				kit.WithVariant(kit.ButtonSecondary),
				kit.WithKey("btn-captcha-undo"),
				kit.WithDisabled(func() bool { return len(points.Get()) == 0 || waitingNext.Get() }),
				kit.WithOnClick(func() {
					cur := points.Peek()
					if len(cur) == 0 {
						return
					}
					points.Set(slices.Clone(cur[:len(cur)-1]))
					pointsSeq.Set(pointsSeq.Peek() + 1)
				}),
			)
			kit.Button("重选",
				kit.WithSize(kit.SizeSM),
				kit.WithVariant(kit.ButtonSecondary),
				kit.WithKey("btn-captcha-reset"),
				kit.WithDisabled(func() bool { return len(points.Get()) == 0 || waitingNext.Get() }),
				kit.WithOnClick(func() {
					points.Set(nil)
					pointsSeq.Set(pointsSeq.Peek() + 1)
				}),
			)
		})
	})

	ui.Show(func() bool { return errMsg.Get() != "" }, func() {
		ui.Text(errMsg).Style(kit.TextCaption, style.TextColor(kit.Tokens.Danger))
	})

	ui.Show(waitingNext, func() {
		ui.Row().Style(
			style.Align(style.Center),
			style.Gap(6),
			style.NoShrink(true),
			kit.CollapseTransition,
			style.Enter(style.Collapse(true), style.Opacity(0)),
			style.Exit(style.Collapse(true), style.Opacity(0)),
		).Children(func() {
			kit.Spinner(12, kit.Tokens.AccentFg)
			ui.Text("正在验证，等待下一步…").Style(kit.TextCaption, style.TextColor(kit.Tokens.AccentFg))
		})
	})

	renderFooter(
		func() bool { return len(points.Get()) == 0 || waitingNext.Get() },
		func() {
			cur := points.Peek()
			if len(cur) == 0 {
				errMsg.Set("请先点击图片中的目标位置")
				return
			}
			ansPts := make([][2]int, len(cur))
			for i, pt := range cur {
				ansPts[i] = [2]int{pt.natX, pt.natY}
			}
			waitingNext.Set(true)
			w.service.Answer(profileID, prompt.ID, vpn.Answer{
				Points: ansPts,
				Width:  int(natW),
				Height: int(natH),
			})
		},
	)
}

func (w *workspace) renderCodeChallengeStep(
	c *ui.Context,
	profileID string,
	prompt app.Prompt,
	ch vpn.Challenge,
	waitingNext *ui.Signal[bool],
	errMsg *ui.Signal[string],
	renderFooter func(submitDisabled func() bool, onSubmit func()),
) {
	codeText := ui.NewSignal("")
	skipSecondaryAuth := ui.NewSignal(ch.CanSkipSecondaryAuth)

	if len(ch.Image) > 0 {
		bitmap, err := ui.DecodeBitmap(ch.Image)
		if err == nil {
			w0, h0 := ui.ImageSize(bitmap)
			if w0 > 320 {
				h0 = h0 * 320 / w0
				w0 = 320
			}
			ui.Box().Style(
				style.Padding(8),
				style.Radius(10),
				style.Background(kit.Tokens.SubCardBg),
				style.BorderWidth(1),
				style.BorderColor(kit.Tokens.Border),
				style.Align(style.Center),
			).Children(func() {
				ui.Image(bitmap).Style(style.Width(w0), style.Height(h0), style.Radius(6))
			})
		}
	}

	if ch.Kind == "external" && ch.URL != "" {
		ui.Row().Style(style.Width(style.Fill)).Children(func() {
			kit.Button("打开浏览器",
				kit.WithVariant(kit.ButtonSoftAccent),
				kit.WithIcon(kit.IconExternalLink),
				kit.WithKey("btn-open-external"),
				kit.WithOnClick(func() { c.OpenURL(ch.URL) }),
			)
		})
	}

	label := challengeStepTitle(ch)
	placeholder := "请输入验证码"
	if ch.Kind == "external" {
		label = "回调地址"
		placeholder = "粘贴认证完成后的回调地址"
	} else if ch.Kind == "device-reason" {
		label = "申请理由"
		placeholder = "请填写 5 至 512 个字符"
	} else if ch.CodeKind == "device" {
		label = "要解绑的设备序号"
		placeholder = "多个序号用逗号分隔"
	}

	submitCode := func() {
		if waitingNext.Peek() {
			return
		}
		val := strings.TrimSpace(codeText.Peek())
		if ch.Kind == "device-reason" {
			if err := vpn.ValidateBindingReason(val); err != nil {
				errMsg.Set(err.Error())
				return
			}
		}
		if val == "" {
			errMsg.Set("请输入验证内容")
			return
		}
		errMsg.Set("")
		waitingNext.Set(true)
		codeText.Set("")
		w.service.Answer(profileID, prompt.ID, vpn.Answer{
			Text:              val,
			SkipSecondaryAuth: ch.CanSkipSecondaryAuth && skipSecondaryAuth.Peek(),
		})
	}

	kit.TextField(codeText,
		kit.WithLabel(label),
		kit.WithPlaceholder(placeholder),
		kit.WithPassword(false),
		kit.WithKey("input-challenge-code"),
		kit.WithFullWidth(),
		kit.WithOnSubmit(submitCode),
	)

	if ch.CanSkipSecondaryAuth {
		kit.Checkbox(skipSecondaryAuth, "信任此设备，短时间内免二次验证", "field-challenge-skip-secondary-auth").Disabled(waitingNext)
	}

	ui.Show(func() bool { return errMsg.Get() != "" }, func() {
		ui.Text(errMsg).Style(kit.TextCaption, style.TextColor(kit.Tokens.Danger))
	})

	ui.Show(waitingNext, func() {
		ui.Row().Style(
			style.Align(style.Center),
			style.Gap(6),
			style.NoShrink(true),
			kit.CollapseTransition,
			style.Enter(style.Collapse(true), style.Opacity(0)),
			style.Exit(style.Collapse(true), style.Opacity(0)),
		).Children(func() {
			kit.Spinner(12, kit.Tokens.AccentFg)
			ui.Text("正在验证，等待下一步…").Style(kit.TextCaption, style.TextColor(kit.Tokens.AccentFg))
		})
	})

	renderFooter(waitingNext.Get, submitCode)
}

func (w *workspace) renderPasswordChangeStep(
	c *ui.Context,
	profileID string,
	prompt app.Prompt,
	ch vpn.Challenge,
	waitingNext *ui.Signal[bool],
	errMsg *ui.Signal[string],
	onCancel func(),
) {
	oldPwd := ui.NewSignal("")
	newPwd := ui.NewSignal("")
	confirmPwd := ui.NewSignal("")
	newUsername := ui.NewSignal("")

	if strings.TrimSpace(ch.PolicyHint) != "" {
		ui.Text(ch.PolicyHint).Style(kit.TextCaption, style.TextColor(kit.Tokens.TextMuted))
	}
	if strings.TrimSpace(ch.URL) != "" {
		portalURL := strings.TrimSpace(ch.URL)
		ui.Row().Style(style.Width(style.Fill), style.Align(style.Center), style.Gap(8)).Children(func() {
			kit.Button("打开网关门户",
				kit.WithVariant(kit.ButtonSoftAccent),
				kit.WithSize(kit.SizeSM),
				kit.WithIcon(kit.IconExternalLink),
				kit.WithKey("btn-open-pwd-portal"),
				kit.WithOnClick(func() { c.OpenURL(portalURL) }),
			)
			ui.Text("也可在浏览器登录后修改").Style(kit.TextCaption)
		})
	}

	submit := func() {
		if waitingNext.Peek() {
			return
		}
		if ch.ShowNewUsername && strings.TrimSpace(newUsername.Peek()) == "" {
			errMsg.Set("请输入新账号名")
			return
		}
		if ch.RequireOldPassword && oldPwd.Peek() == "" {
			errMsg.Set("请输入当前密码")
			return
		}
		next := newPwd.Peek()
		if next == "" {
			errMsg.Set("请输入新密码")
			return
		}
		if next != confirmPwd.Peek() {
			errMsg.Set("两次输入的新密码不一致")
			return
		}
		errMsg.Set("")
		waitingNext.Set(true)
		ans := vpn.Answer{
			OldPassword: oldPwd.Peek(),
			NewPassword: next,
			NewUsername: strings.TrimSpace(newUsername.Peek()),
		}
		oldPwd.Set("")
		newPwd.Set("")
		confirmPwd.Set("")
		w.service.Answer(profileID, prompt.ID, ans)
	}

	if ch.ShowNewUsername {
		kit.TextField(newUsername,
			kit.WithLabel("新账号名"),
			kit.WithPlaceholder("输入新账号名"),
			kit.WithKey("field-challenge-new-username"),
			kit.WithFullWidth(),
		)
	}
	if ch.RequireOldPassword {
		kit.TextField(oldPwd,
			kit.WithLabel("当前密码"),
			kit.WithPassword(true),
			kit.WithPlaceholder("输入当前密码"),
			kit.WithKey("field-challenge-old-password"),
			kit.WithFullWidth(),
		)
	}
	kit.TextField(newPwd,
		kit.WithLabel("新密码"),
		kit.WithPassword(true),
		kit.WithPlaceholder("输入新密码"),
		kit.WithKey("field-challenge-new-password"),
		kit.WithFullWidth(),
	)
	kit.TextField(confirmPwd,
		kit.WithLabel("确认新密码"),
		kit.WithPassword(true),
		kit.WithPlaceholder("再次输入新密码"),
		kit.WithKey("field-challenge-confirm-password"),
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

	ui.Show(waitingNext, func() {
		ui.Row().Style(
			style.Align(style.Center),
			style.Gap(6),
			style.NoShrink(true),
			kit.CollapseTransition,
			style.Enter(style.Collapse(true), style.Opacity(0)),
			style.Exit(style.Collapse(true), style.Opacity(0)),
		).Children(func() {
			kit.Spinner(12, kit.Tokens.AccentFg)
			ui.Text("正在提交新密码…").Style(kit.TextCaption, style.TextColor(kit.Tokens.AccentFg))
		})
	})

	ui.Row().Style(style.Width(style.Fill), style.Justify(style.SpaceBetween), style.Align(style.Center)).Children(func() {
		kit.Button("取消登录",
			kit.WithVariant(kit.ButtonSecondary),
			kit.WithSize(kit.SizeMD),
			kit.WithKey("btn-cancel-challenge"),
			kit.WithOnClick(onCancel),
		)
		ui.Row().Style(style.Align(style.Center), style.Gap(8), style.NoShrink(true)).Children(func() {
			if ch.CanSkipPasswordChange {
				kit.Button("暂不修改",
					kit.WithVariant(kit.ButtonSecondary),
					kit.WithSize(kit.SizeMD),
					kit.WithKey("btn-skip-password-change"),
					kit.WithDisabled(waitingNext),
					kit.WithOnClick(func() {
						if waitingNext.Peek() {
							return
						}
						waitingNext.Set(true)
						w.service.Answer(profileID, prompt.ID, vpn.Answer{SkipPasswordChange: true})
					}),
				)
			}
			kit.Button("修改并继续",
				kit.WithVariant(kit.ButtonPrimary),
				kit.WithSize(kit.SizeMD),
				kit.WithLoading(waitingNext),
				kit.WithKey("btn-submit-challenge"),
				kit.WithDisabled(waitingNext),
				kit.WithOnClick(submit),
			)
		})
	})
}
