package kit

import (
	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// StatusTone chooses the semantic color scheme of a StatusBadge.
type StatusTone uint8

const (
	ToneNeutral StatusTone = iota
	ToneSuccess
	ToneWarning
	ToneDanger
	ToneAccent
)

var (
	floatingMainCardStyle = style.Of(
		style.Direction(style.Vertical),
		style.Padding(24),
		style.Gap(16),
		style.Radius(16),
		style.Background(Tokens.CardBg),
		style.BorderWidth(1),
		style.BorderColor(Tokens.Border),
		style.Shadow(FloatingShadow),
	)

	innerCardStyle = style.Of(
		style.Direction(style.Vertical),
		style.Padding(16),
		style.Gap(12),
		style.Radius(12),
		style.Background(Tokens.SubCardBg),
		style.BorderWidth(1),
		style.BorderColor(Tokens.Border),
	)

	badgeBaseStyle = style.Of(
		style.Direction(style.Horizontal),
		style.Align(style.Center),
		style.Justify(style.Center),
		style.Height(22),
		style.Gap(5),
		style.Padding(0, 8),
		style.Radius(999),
		style.BorderWidth(1),
		style.BorderColor(style.Transparent),
		style.NoShrink(true),
		style.FontSize(11),
		style.FontWeight(style.Medium),
	)

	badgeTextStyle = style.Of(
		style.FontSize(11),
		style.FontWeight(style.Medium),
		style.SingleLine(true),
		style.NoWrap(true),
		style.PaddingBottom(1),
	)

	toneStyles = map[StatusTone]struct {
		bg          style.Color
		fg          style.Color
		dot         style.Color
		badgeBorder style.Color
		tileBg      style.Color
	}{
		ToneNeutral: {
			bg: Tokens.ControlHover, fg: Tokens.TextMuted, dot: Tokens.TextMuted,
			badgeBorder: style.Transparent, tileBg: Tokens.SidebarHoverBg,
		},
		ToneSuccess: {
			bg: Tokens.SuccessSoft, fg: Tokens.Success, dot: Tokens.Success,
			badgeBorder: style.Transparent, tileBg: Tokens.SuccessSoft,
		},
		ToneWarning: {
			bg: Tokens.WarningSoft, fg: Tokens.Warning, dot: Tokens.Warning,
			badgeBorder: style.Transparent, tileBg: Tokens.WarningSoft,
		},
		ToneDanger: {
			bg: Tokens.DangerSoft, fg: Tokens.Danger, dot: Tokens.Danger,
			badgeBorder: style.Transparent, tileBg: Tokens.DangerSoft,
		},
		ToneAccent: {
			bg: Tokens.AccentSoft, fg: Tokens.AccentFg, dot: Tokens.Accent,
			badgeBorder: Tokens.AccentBorder, tileBg: Tokens.AccentSoft,
		},
	}
)

func toneLook(t StatusTone) (bg, fg, dot, badgeBorder, tileBg style.Color) {
	c, ok := toneStyles[t]
	if !ok {
		c = toneStyles[ToneNeutral]
	}
	return c.bg, c.fg, c.dot, c.badgeBorder, c.tileBg
}

func resolveTone(tone func() StatusTone) StatusTone {
	if tone == nil {
		return ToneNeutral
	}
	return tone()
}

// FloatingMainCard renders the signature elevated right-hand workspace card.
func FloatingMainCard(children func(), extra ...style.Attr) ui.Element {
	el := ui.Column().BaseStyle(floatingMainCardStyle)
	if len(extra) > 0 {
		el.Style(extra...)
	}
	if children != nil {
		el.Children(children)
	}
	return el
}

// Card renders a nested surface card for grouping controls and status rows.
func Card(children func(), extra ...style.Attr) ui.Element {
	el := ui.Column().BaseStyle(innerCardStyle)
	if len(extra) > 0 {
		el.Style(extra...)
	}
	if children != nil {
		el.Children(children)
	}
	return el
}

func statusDot(tone func() StatusTone) ui.Element {
	return ui.Box().Style(
		style.Size(7, 7),
		style.Radius(999),
		style.NoShrink(true),
		style.Dynamic(func() style.Attr {
			_, _, dot, _, _ := toneLook(resolveTone(tone))
			return style.Background(dot)
		}),
	)
}

// Badge renders a compact dot-free 22px pill badge matching StatusBadge height.
func Badge[V ui.StringValue](text V, tone StatusTone, extra ...style.Attr) ui.Element {
	bg, fg, _, border, _ := toneLook(tone)
	el := ui.Row().BaseStyle(
		badgeBaseStyle,
		style.Background(bg),
		style.TextColor(fg),
		style.BorderColor(border),
	)
	if len(extra) > 0 {
		el.Style(extra...)
	}
	el.Children(func() {
		ui.Text(text).Style(badgeTextStyle)
	})
	return el
}

// StatusBadge renders a 22px pill badge with a colored status indicator dot and label.
func StatusBadge[V ui.StringValue](text V, tone StatusTone, extra ...style.Attr) ui.Element {
	bg, fg, dot, border, _ := toneLook(tone)
	el := ui.Row().BaseStyle(
		badgeBaseStyle,
		style.Background(bg),
		style.TextColor(fg),
		style.BorderColor(border),
	)
	if len(extra) > 0 {
		el.Style(extra...)
	}
	el.Children(func() {
		ui.Box().Style(
			style.Size(7, 7),
			style.Radius(999),
			style.Background(dot),
			style.NoShrink(true),
		)
		ui.Text(text).Style(badgeTextStyle)
	})
	return el
}

// StatusBadgeDynamic renders a 22px pill badge whose tone updates reactively
// with a clean static 7×7 dot.
func StatusBadgeDynamic[V ui.StringValue](text V, tone func() StatusTone, extra ...style.Attr) ui.Element {
	return StatusBadgeLoading(text, tone, nil, extra...)
}

// StatusBadgeLoading renders a 22px pill badge with reactive tone that shows a
// 10px Spinner while loading() is true and a 7×7 dot otherwise.
func StatusBadgeLoading[V ui.StringValue](text V, tone func() StatusTone, loading func() bool, extra ...style.Attr) ui.Element {
	el := ui.Row().BaseStyle(badgeBaseStyle).Style(
		style.Dynamic(func() style.Attr {
			bg, fg, _, border, _ := toneLook(resolveTone(tone))
			return style.Of(style.Background(bg), style.TextColor(fg), style.BorderColor(border))
		}),
	)
	if len(extra) > 0 {
		el.Style(extra...)
	}
	el.Children(func() {
		if loading != nil {
			ui.Show(loading, func() {
				newSpinner(10, Tokens.TextMuted, tone)
			}, func() {
				statusDot(tone)
			})
		} else {
			statusDot(tone)
		}
		ui.Text(text).Style(badgeTextStyle)
	})
	return el
}

func iconTileMetrics(size float32) (boxSize, radius, iconSize float32) {
	if size <= 0 {
		size = 36
	}
	switch {
	case size <= 28:
		radius = 8
	case size <= 32:
		radius = 9
	case size <= 36:
		radius = 10
	case size <= 44:
		radius = 12
	default:
		radius = 14
	}
	iconSize = max(12, float32(int(size*0.5+0.5)))
	return size, radius, iconSize
}

// IconTile renders a semantic rounded-square icon tile with a subtle borderless soft tint.
func IconTile(svg *ui.SVG, tone StatusTone, size float32, extra ...style.Attr) ui.Element {
	boxSize, radius, iconSize := iconTileMetrics(size)
	_, fg, _, _, bg := toneLook(tone)
	el := ui.Box().BaseStyle(
		style.Size(boxSize),
		style.Radius(radius),
		style.Align(style.Center),
		style.Justify(style.Center),
		style.NoShrink(true),
		style.Background(bg),
		style.TextColor(fg),
	)
	if len(extra) > 0 {
		el.Style(extra...)
	}
	el.Children(func() {
		if svg != nil {
			Icon(svg, iconSize, style.Color{})
		}
	})
	return el
}

// IconTileDynamic renders a semantic borderless icon tile whose tone updates reactively.
func IconTileDynamic(svg *ui.SVG, tone func() StatusTone, size float32, extra ...style.Attr) ui.Element {
	boxSize, radius, iconSize := iconTileMetrics(size)
	el := ui.Box().BaseStyle(
		style.Size(boxSize),
		style.Radius(radius),
		style.Align(style.Center),
		style.Justify(style.Center),
		style.NoShrink(true),
	).Style(
		style.Dynamic(func() style.Attr {
			_, fg, _, _, bg := toneLook(resolveTone(tone))
			return style.Of(style.Background(bg), style.TextColor(fg))
		}),
	)
	if len(extra) > 0 {
		el.Style(extra...)
	}
	el.Children(func() {
		if svg != nil {
			Icon(svg, iconSize, style.Color{})
		}
	})
	return el
}

// EmptyState renders a centered empty placeholder with an optional icon and action.
func EmptyState(icon *ui.SVG, title, subtitle string, action func()) ui.Element {
	return ui.Column().BaseStyle(
		style.Width(style.Fill),
		style.Align(style.Center),
		style.Justify(style.Center),
		style.Padding(36, 24),
		style.Gap(10),
	).Children(func() {
		if icon != nil {
			ui.Box().Style(
				style.Size(48, 48),
				style.Radius(14),
				style.Align(style.Center),
				style.Justify(style.Center),
				style.Background(Tokens.SidebarHoverBg),
			).Children(func() {
				Icon(icon, 22, Tokens.TextMuted)
			})
		}
		if title != "" {
			ui.Text(title).Style(
				style.FontSize(16),
				style.FontWeight(style.Semibold),
				style.TextColor(Tokens.TextPrimary),
				style.TextAlign(style.Center),
			)
		}
		if subtitle != "" {
			ui.Text(subtitle).Style(
				style.FontSize(13),
				style.TextColor(Tokens.TextMuted),
				style.TextAlign(style.Center),
				style.MaxWidth(360),
			)
		}
		if action != nil {
			ui.Box().Style(style.PaddingTop(6)).Children(action)
		}
	})
}
