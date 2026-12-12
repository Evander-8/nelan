package kit

import "github.com/egoist/mygo/style"
import "github.com/egoist/mygo/ui"

// PaletteTokens holds nelan's semantic adaptive colors. Each adaptive token
// is constructed once with style.LightDark so styles follow light/dark mode
// without running reactive bindings. Keep the total LightDark count lean
// (well below MyGo's 224-pair budget).
type PaletteTokens struct {
	WindowBg       style.Color
	CardBg         style.Color
	SubCardBg      style.Color
	SubCardHover   style.Color
	ControlBg      style.Color
	ControlHover   style.Color
	ControlPressed style.Color

	Border       style.Color
	BorderStrong style.Color

	TextPrimary   style.Color
	TextSecondary style.Color
	TextMuted     style.Color

	Accent          style.Color
	AccentHover     style.Color
	AccentPressed   style.Color
	AccentSoft      style.Color
	AccentSoftHover style.Color
	AccentBorder    style.Color
	AccentText      style.Color
	AccentFg        style.Color

	Success     style.Color
	SuccessSoft style.Color

	Warning     style.Color
	WarningSoft style.Color

	Danger        style.Color
	DangerHover   style.Color
	DangerPressed style.Color
	DangerSoft    style.Color
	DangerBorder  style.Color
	DangerText    style.Color

	Info     style.Color
	InfoSoft style.Color

	SwitchTrackOff  style.Color
	SidebarActiveBg style.Color
	SidebarHoverBg  style.Color
	TabTrackBg      style.Color
	TabPillBg       style.Color
	Backdrop        style.Color
}

// Tokens is the shared semantic color palette for nelan's UI kit.
var Tokens = func() PaletteTokens {
	windowBg := style.LightDark(style.Hex("#EEF3FB"), style.Hex("#0E121B"))
	cardBg := style.LightDark(style.Hex("#FFFFFF"), style.Hex("#151B28"))
	accent := style.LightDark(style.Hex("#4F80E3"), style.Hex("#6392F2"))
	accentSoft := style.LightDark(style.Hex("#EBF2FF"), style.RGBA(79, 128, 227, 0.20))
	white := style.Hex("#FFFFFF")

	return PaletteTokens{
		WindowBg:        windowBg,
		CardBg:          cardBg,
		SubCardBg:       style.LightDark(style.Hex("#F7FAFF"), style.Hex("#1C2333")),
		SubCardHover:    style.LightDark(style.Hex("#EDF4FF"), style.Hex("#232C40")),
		ControlBg:       style.LightDark(style.Hex("#FFFFFF"), style.Hex("#1F2739")),
		ControlHover:    style.LightDark(style.Hex("#EDF4FF"), style.Hex("#263047")),
		ControlPressed:  style.LightDark(style.Hex("#DFEAFD"), style.Hex("#303D59")),
		Border:          style.LightDark(style.Hex("#DFE8F6"), style.Hex("#263047")),
		BorderStrong:    style.LightDark(style.Hex("#C2D3EE"), style.Hex("#384768")),
		TextPrimary:     style.LightDark(style.Hex("#0F172A"), style.Hex("#F1F5F9")),
		TextSecondary:   style.LightDark(style.Hex("#475569"), style.Hex("#CBD5E1")),
		TextMuted:       style.LightDark(style.Hex("#64748B"), style.Hex("#8B96AA")),
		Accent:          accent,
		AccentHover:     style.LightDark(style.Hex("#3C6ED4"), style.Hex("#7AA4FA")),
		AccentPressed:   style.LightDark(style.Hex("#2F5EC2"), style.Hex("#4F80E3")),
		AccentSoft:      accentSoft,
		AccentSoftHover: style.LightDark(style.Hex("#DCE9FF"), style.RGBA(79, 128, 227, 0.30)),
		AccentBorder:    style.LightDark(style.Hex("#BDD3FC"), style.RGBA(99, 146, 242, 0.42)),
		AccentText:      white,
		AccentFg:        style.LightDark(style.Hex("#2B59C3"), style.Hex("#9CC0FF")),
		Success:         style.LightDark(style.Hex("#15803D"), style.Hex("#22C55E")),
		SuccessSoft:     style.LightDark(style.RGBA(22, 163, 74, 0.11), style.RGBA(34, 197, 94, 0.18)),
		Warning:         style.LightDark(style.Hex("#B45309"), style.Hex("#F59E0B")),
		WarningSoft:     style.LightDark(style.RGBA(217, 119, 6, 0.12), style.RGBA(245, 158, 11, 0.18)),
		Danger:          style.LightDark(style.Hex("#DC2626"), style.Hex("#EF4444")),
		DangerHover:     style.LightDark(style.Hex("#B91C1C"), style.Hex("#F87171")),
		DangerPressed:   style.LightDark(style.Hex("#991B1B"), style.Hex("#DC2626")),
		DangerSoft:      style.LightDark(style.RGBA(220, 38, 38, 0.10), style.RGBA(239, 68, 68, 0.18)),
		DangerBorder:    style.LightDark(style.Hex("#FCA5A5"), style.RGBA(239, 68, 68, 0.45)),
		DangerText:      white,
		Info:            style.LightDark(style.Hex("#2F6DB8"), style.Hex("#67A4E6")),
		InfoSoft:        style.LightDark(style.RGBA(47, 109, 184, 0.11), style.RGBA(103, 164, 230, 0.18)),
		SwitchTrackOff:  style.LightDark(style.Hex("#C2D3EE"), style.Hex("#35415C")),
		SidebarActiveBg: style.LightDark(style.Hex("#E6EFFE"), style.RGBA(79, 128, 227, 0.22)),
		SidebarHoverBg:  style.LightDark(style.RGBA(47, 94, 194, 0.055), style.RGBA(79, 128, 227, 0.10)),
		TabTrackBg:      style.LightDark(style.Hex("#E7EFFB"), style.Hex("#131824")),
		TabPillBg:       style.LightDark(style.Hex("#FFFFFF"), style.Hex("#253047")),
		Backdrop:        style.LightDark(style.RGBA(15, 23, 42, 0.36), style.RGBA(6, 9, 15, 0.62)),
	}
}()

// Shared shadow presets, hero gradients, and typography bundles.
var (
	shadowKeyAmbient = style.LightDark(style.RGBA(47, 94, 194, 0.05), style.RGBA(0, 0, 0, 0.30))
	shadowKeyDirect  = style.LightDark(style.RGBA(47, 94, 194, 0.08), style.RGBA(0, 0, 0, 0.42))

	// HeroGradient is nelan's adaptive 135° Roxy Migurdia Blue hero gradient.
	// Its LightDark stops react to light and dark mode inside a single ui.GradientFill.
	HeroGradient ui.Gradient = ui.LinearGradient{
		Angle: 135,
		Oklab: true,
		Stops: []ui.GradientStop{
			{Color: style.LightDark(style.Hex("#5C8EF0"), style.Hex("#29488E")), At: 0},
			{Color: style.LightDark(style.Hex("#4575DC"), style.Hex("#1E3770")), At: 0.5},
			{Color: style.LightDark(style.Hex("#345EC4"), style.Hex("#172B59")), At: 1},
		},
	}

	heroGradientLight ui.Gradient = ui.LinearGradient{
		Angle: 135,
		Oklab: true,
		Stops: []ui.GradientStop{
			{Color: style.Hex("#5C8EF0"), At: 0},
			{Color: style.Hex("#4575DC"), At: 0.5},
			{Color: style.Hex("#345EC4"), At: 1},
		},
	}

	heroGradientDark ui.Gradient = ui.LinearGradient{
		Angle: 135,
		Oklab: true,
		Stops: []ui.GradientStop{
			{Color: style.Hex("#29488E"), At: 0},
			{Color: style.Hex("#1E3770"), At: 0.5},
			{Color: style.Hex("#172B59"), At: 1},
		},
	}

	// FloatingShadow gives main cards, modals, and toasts crisp elevation.
	FloatingShadow = []style.BoxShadow{
		{Y: 1, Blur: 3, Color: shadowKeyAmbient},
		{Y: 10, Blur: 28, Spread: -4, Color: shadowKeyDirect},
	}

	// CardShadow gives popovers and nested elevated surfaces subtle depth.
	CardShadow = []style.BoxShadow{
		{Y: 1, Blur: 2, Color: shadowKeyAmbient},
		{Y: 4, Blur: 14, Spread: -2, Color: shadowKeyDirect},
	}

	// Typography bundles.
	TextHeading = style.Of(style.FontSize(22), style.FontWeight(style.Bold), style.TextColor(Tokens.TextPrimary), style.LetterSpacing(-0.3), style.PaddingBottom(2))
	TextTitle   = style.Of(style.FontSize(17), style.FontWeight(style.Semibold), style.TextColor(Tokens.TextPrimary), style.LetterSpacing(-0.2))
	TextSection = style.Of(style.FontSize(14), style.FontWeight(style.Semibold), style.TextColor(Tokens.TextPrimary))
	TextBody    = style.Of(style.FontSize(13.5), style.FontWeight(style.Regular), style.TextColor(Tokens.TextPrimary))
	TextMuted   = style.Of(style.FontSize(13), style.FontWeight(style.Regular), style.TextColor(Tokens.TextMuted))
	TextCaption = style.Of(style.FontSize(12), style.FontWeight(style.Regular), style.TextColor(Tokens.TextMuted))
)

// HeroCardGradient returns the light or dark 135° Roxy Migurdia Blue hero gradient.
func HeroCardGradient(dark bool) ui.Gradient {
	if dark {
		return heroGradientDark
	}
	return heroGradientLight
}

// LightTheme returns nelan's refined light ui.Theme.
func LightTheme() *ui.Theme {
	t := ui.LightTheme()
	t.Dark = false
	t = t.WithAccent(style.Hex("#4F80E3"))
	t.Background = style.Hex("#EEF3FB")
	t.Surface = style.Hex("#FFFFFF")
	t.SurfaceHover = style.Hex("#EDF4FF")
	t.SurfacePressed = style.Hex("#DFEAFD")
	t.Border = style.Hex("#DFE8F6")
	t.BorderStrong = style.Hex("#C2D3EE")
	t.Text = style.Hex("#0F172A")
	t.TextMuted = style.Hex("#64748B")
	t.AccentHover = style.Hex("#3C6ED4")
	t.AccentPressed = style.Hex("#2F5EC2")
	t.AccentText = style.Hex("#FFFFFF")
	t.InactiveAccent = style.Hex("#94A3B8")
	t.Danger = style.Hex("#DC2626")
	t.Warning = style.Hex("#D97706")
	t.Success = style.Hex("#16A34A")
	t.Selection = style.RGBA(79, 128, 227, 0.22)
	t.Focus = style.RGBA(79, 128, 227, 0.52)
	t.FocusRingWidth = 2
	t.FocusRingOffset = 1
	t.Scrollbar = style.RGBA(15, 23, 42, 0.22)
	t.Inverse = style.Hex("#0F172A")
	t.InverseText = style.Hex("#F8FAFC")
	t.Radius = 10
	t.Spacing = 4
	return t
}

// DarkTheme returns nelan's refined dark ui.Theme.
func DarkTheme() *ui.Theme {
	t := ui.DarkTheme()
	t.Dark = true
	t = t.WithAccent(style.Hex("#6392F2"))
	t.Background = style.Hex("#0E121B")
	t.Surface = style.Hex("#1F2739")
	t.SurfaceHover = style.Hex("#263047")
	t.SurfacePressed = style.Hex("#303D59")
	t.Border = style.Hex("#263047")
	t.BorderStrong = style.Hex("#384768")
	t.Text = style.Hex("#F1F5F9")
	t.TextMuted = style.Hex("#8B96AA")
	t.AccentHover = style.Hex("#7AA4FA")
	t.AccentPressed = style.Hex("#4F80E3")
	t.AccentText = style.Hex("#FFFFFF")
	t.InactiveAccent = style.Hex("#64748B")
	t.Danger = style.Hex("#EF4444")
	t.Warning = style.Hex("#F59E0B")
	t.Success = style.Hex("#22C55E")
	t.Selection = style.RGBA(99, 146, 242, 0.34)
	t.Focus = style.RGBA(122, 164, 250, 0.58)
	t.FocusRingWidth = 2
	t.FocusRingOffset = 1
	t.Scrollbar = style.RGBA(241, 245, 249, 0.24)
	t.Inverse = style.Hex("#1E2430")
	t.InverseText = style.Hex("#F8FAFC")
	t.Radius = 10
	t.Spacing = 4
	return t
}
