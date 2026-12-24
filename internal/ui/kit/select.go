package kit

import (
	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// SelectOption configures Select and SelectDynamic.
type SelectOption interface {
	isSelectOption()
}

type selectOption struct {
	fn func(*selectConfig)
}

func (selectOption) isSelectOption() {}

type selectConfig struct {
	common      commonConfig
	placeholder string
	minWidth    float32
	size        ControlSize
	format      func(string) (label, detail string)
}

// WithSelectFormat displays a label and optional secondary text while keeping
// the selected value independent of the display text.
func WithSelectFormat(format func(string) (label, detail string)) SelectOption {
	return selectOption{fn: func(c *selectConfig) { c.format = format }}
}

// WithSelectWidth sets the minimum width of the Select trigger.
func WithSelectWidth(w float32) SelectOption {
	return selectOption{fn: func(c *selectConfig) { c.minWidth = w }}
}

// WithSelectSize sets the ControlSize of the Select trigger.
func WithSelectSize(size ControlSize) SelectOption {
	return selectOption{fn: func(c *selectConfig) { c.size = size }}
}

func selectSizeMetrics(sz ControlSize) (attr style.Attr, fontSize float32) {
	sc := controlScaleOf(sz)
	var padX float32 = 12
	switch sz {
	case SizeSM:
		padX = 10
	case SizeLG:
		padX = 14
	}
	return style.Of(
		style.Height(sc.height),
		style.Padding(0, padX),
		style.Radius(sc.radius),
	), sc.fontSize
}

var (
	selectTriggerStyle = style.Of(
		style.Direction(style.Horizontal),
		style.Align(style.Center),
		style.Justify(style.SpaceBetween),
		style.NoShrink(true),
		style.Gap(8),
		style.Cursor(style.CursorPointer),
		style.Background(Tokens.ControlBg),
		style.BorderWidth(1),
		style.BorderColor(Tokens.Border),
		style.TextColor(Tokens.TextPrimary),
		style.Hover(style.Background(Tokens.ControlHover), style.BorderColor(Tokens.BorderStrong)),
		style.Pressed(style.Scale(0.985)),
		style.Disabled(style.Cursor(style.CursorDefault)),
		PressTransition,
	)

	selectPanelStyle = style.Of(
		style.Direction(style.Vertical),
		style.Padding(4),
		style.Gap(2),
		style.Radius(12),
		style.Background(Tokens.CardBg),
		style.BorderWidth(1),
		style.BorderColor(Tokens.Border),
		style.Shadow(FloatingShadow),
		style.Enter(style.Opacity(0), style.Scale(0.96), style.Y(-4)),
		style.Exit(style.Opacity(0), style.Scale(0.96), style.Y(-4)),
		PopupTransition,
	)

	selectOptionStyle = style.Of(
		style.Direction(style.Horizontal),
		style.Align(style.Center),
		style.Gap(8),
		style.Padding(7, 10),
		style.Radius(8),
		style.Cursor(style.CursorPointer),
		style.TextColor(Tokens.TextPrimary),
		style.Checked(style.FontWeight(style.Medium)),
		HoverTransition,
	)

	chevronRotateTransition = ui.Animate(&ui.Transition{
		Animation: ui.Animation{Duration: DurSelect, Ease: EaseOut},
		Pose:      true,
	})
)

// Select creates an animated single-choice dropdown bound to selected.
func Select(selected *ui.Signal[string], options []string, opts ...SelectOption) ui.Element {
	return buildSelect(selected, func() []string { return options }, opts...)
}

// SelectDynamic creates an animated single-choice dropdown whose option list is
// evaluated reactively each time the menu opens.
func SelectDynamic(selected *ui.Signal[string], options func() []string, opts ...SelectOption) ui.Element {
	return buildSelect(selected, options, opts...)
}

func buildSelect(selected *ui.Signal[string], options func() []string, opts ...SelectOption) ui.Element {
	cfg := selectConfig{minWidth: 160, size: SizeMD}
	for _, opt := range opts {
		switch o := opt.(type) {
		case CommonOption:
			if o.fn != nil {
				o.fn(&cfg.common)
			}
		case PlaceholderOption:
			cfg.placeholder = o.static
		case selectOption:
			if o.fn != nil {
				o.fn(&cfg)
			}
		}
	}

	sizeAttr, fontSize := selectSizeMetrics(cfg.size)
	open := ui.NewSignal(false)
	sel := ui.SelectBaseOpen(selected, open)
	format := func(value string) (string, string) {
		if cfg.format != nil {
			return cfg.format(value)
		}
		return value, ""
	}
	accessible := func(value string) string {
		label, detail := format(value)
		if detail != "" {
			return label + " · " + detail
		}
		return label
	}
	trigger := sel.Trigger.BaseStyle(selectTriggerStyle, sizeAttr, style.MinWidth(cfg.minWidth)).
		Value(func() string { return accessible(selected.Get()) })
	cfg.common.applyTo(trigger, true)

	trigger.Children(func() {
		ui.Text(func() string {
			if label, _ := format(selected.Get()); label != "" {
				return label
			}
			return cfg.placeholder
		}).Style(
			style.SingleLine(true),
			style.Grow(1),
			style.MinWidth(0),
			style.FontSize(fontSize),
			style.When(func() bool {
				label, _ := format(selected.Get())
				return label == ""
			}, style.TextColor(Tokens.TextMuted)),
		)
		if cfg.format != nil {
			ui.Text(func() string {
				_, detail := format(selected.Get())
				return detail
			}).Style(TextCaption, style.SingleLine(true), style.MaxWidth(148))
		}
		Icon(IconChevronDown, 14, Tokens.TextMuted).Style(
			chevronRotateTransition,
			style.When(open, style.Rotate(180)),
		)
	})

	sel.Popup(func(panel ui.Element) {
		minW := max(trigger.LayoutBounds().W, cfg.minWidth)
		panel.BaseStyle(selectPanelStyle, style.MinWidth(minW))
		var list []string
		if options != nil {
			list = ui.Untrack(options)
		}
		if cfg.format != nil {
			panel.Style(style.Width(minW))
		}
		if len(list) > 6 {
			panel.Style(style.MaxHeight(240), style.Overflow(style.Scroll)).ScrollbarAxes(false, true)
		}
		for _, opt := range list {
			item := sel.Item(opt).Label(func() string { return accessible(opt) }).BaseStyle(selectOptionStyle)
			item.Style(style.NoShrink(true), style.When(item.Focused, style.Background(Tokens.AccentSoft), style.TextColor(Tokens.AccentFg)))
			item.Children(func() {
				ui.Box().Style(style.Size(14, 14), style.Align(style.Center), style.Justify(style.Center), style.NoShrink(true)).Children(func() {
					ui.Show(func() bool { return selected.Get() == opt }, func() {
						Icon(IconCheck, 14, Tokens.AccentFg)
					})
				})
				label := ui.Text(func() string {
					name, _ := format(opt)
					return name
				}).Style(style.SingleLine(true), style.FontSize(13.5))
				if cfg.format != nil {
					label.Style(style.Grow(1), style.MinWidth(0))
					ui.Text(func() string {
						_, detail := format(opt)
						return detail
					}).Style(TextCaption, style.SingleLine(true), style.MaxWidth(148))
				}
			})
		}
	})

	return trigger
}
