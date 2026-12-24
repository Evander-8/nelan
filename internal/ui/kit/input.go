package kit

import (
	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// InputOption configures TextField.
type InputOption interface {
	isInputOption()
}

type inputOption struct {
	fn func(*inputConfig)
}

func (inputOption) isInputOption() {}

type inputConfig struct {
	common           commonConfig
	size             ControlSize
	label            string
	ref              *ui.Element
	applyPlaceholder func(*ui.TextInputElement)
	password         func() bool
	applyReadOnly    func(*ui.TextInputElement)
	applyInvalid     func(*ui.TextInputElement)
	onSubmit         func()
	leadingIcon      *ui.SVG
	errorText        func() string
	hasError         bool
}

// WithInputSize sets the ControlSize of TextField.
func WithInputSize(size ControlSize) InputOption {
	return inputOption{fn: func(c *inputConfig) { c.size = size }}
}

// WithInputRef binds a ref to the underlying TextInput element so callers can call Focus().
func WithInputRef(ref *ui.Element) InputOption {
	return inputOption{fn: func(c *inputConfig) { c.ref = ref }}
}

// WithLabel sets a visible field label above TextField.
func WithLabel(label string) InputOption {
	return inputOption{fn: func(c *inputConfig) { c.label = label }}
}

// WithPassword enables masking and a per-field visibility toggle while v is true.
func WithPassword[V ui.BoolValue](v V) InputOption {
	return inputOption{fn: func(c *inputConfig) {
		switch x := any(v).(type) {
		case func() bool:
			c.password = x
		case interface{ Get() bool }:
			c.password = x.Get
		default:
			c.password = boolReaderPeek(v)
			if !c.password() {
				c.password = nil
			}
		}
	}}
}

// WithReadOnly prevents editing in TextField while v is true.
func WithReadOnly[V ui.BoolValue](v V) InputOption {
	return inputOption{fn: func(c *inputConfig) {
		c.applyReadOnly = func(el *ui.TextInputElement) { el.ReadOnly(v) }
	}}
}

// WithOnSubmit sets the Enter-key submit handler on TextField.
func WithOnSubmit(fn func()) InputOption {
	return inputOption{fn: func(c *inputConfig) { c.onSubmit = fn }}
}

// WithLeadingIcon places a 16px icon inside the left edge of TextField.
func WithLeadingIcon(svg *ui.SVG) InputOption {
	return inputOption{fn: func(c *inputConfig) { c.leadingIcon = svg }}
}

// WithInvalid marks TextField as invalid while v is true without rendering inline error text.
func WithInvalid[V ui.BoolValue](v V) InputOption {
	return inputOption{fn: func(c *inputConfig) {
		c.applyInvalid = func(el *ui.TextInputElement) {
			el.Invalid(v)
		}
	}}
}

// WithError displays a validation message below TextField and highlights its border.
func WithError[V ui.StringValue](v V) InputOption {
	return inputOption{fn: func(c *inputConfig) {
		c.hasError = true
		switch x := any(v).(type) {
		case string:
			c.errorText = func() string { return x }
		case func() string:
			c.errorText = x
		case *ui.Signal[string]:
			c.errorText = x.Get
		case *ui.Memo[string]:
			c.errorText = x.Get
		case *ui.Async[string]:
			c.errorText = x.Get
		}
		c.applyInvalid = func(el *ui.TextInputElement) {
			el.Invalid(func() bool { return c.errorText != nil && c.errorText() != "" })
		}
	}}
}

func inputSizeMetrics(sz ControlSize, hasLeadingIcon bool) (attr style.Attr, iconLeft, iconSize float32) {
	sc := controlScaleOf(sz)
	var padX, padLeftWithIcon float32 = 12, 36
	switch sz {
	case SizeSM:
		padX, padLeftWithIcon = 10, 30
	case SizeLG:
		padX, padLeftWithIcon = 14, 40
	}
	padLeft := padX
	if hasLeadingIcon {
		padLeft = padLeftWithIcon
	}
	return style.Of(
		style.Height(sc.height),
		style.Padding(0, padX, 0, padLeft),
		style.Radius(sc.radius),
		style.FontSize(sc.fontSize),
	), padX, sc.iconSize
}

var (
	inputFrameStyle = style.Of(
		style.MinWidth(120),
		style.Overflow(style.Clip),
		style.Background(Tokens.ControlBg),
		style.BorderWidth(1),
		style.BorderColor(Tokens.Border),
		style.TextColor(Tokens.TextPrimary),
		style.Cursor(style.CursorText),
		style.Hover(style.BorderColor(Tokens.BorderStrong)),
		style.Focused(style.BorderColor(Tokens.Accent)),
		style.Invalid(style.BorderColor(Tokens.Danger)),
		HoverTransition,
	)

	checkboxBoxStyle = style.Of(
		style.Width(18),
		style.Height(18),
		style.Radius(5),
		style.Align(style.Center),
		style.Justify(style.Center),
		style.NoShrink(true),
		style.Background(Tokens.ControlBg),
		style.BorderWidth(1.5),
		style.BorderColor(Tokens.BorderStrong),
		style.GroupHover(style.BorderColor(Tokens.Accent)),
		PressTransition,
	)

	checkboxCheckedStyle = style.Of(
		style.Background(Tokens.Accent),
		style.BorderColor(Tokens.Accent),
		style.GroupHover(style.BorderColor(Tokens.AccentHover)),
	)
)

// TextField renders a rounded text input with optional label, placeholder,
// leading icon, password masking, and validation error text.
func TextField(value *ui.Signal[string], opts ...InputOption) ui.Element {
	cfg := inputConfig{size: SizeMD}
	for _, opt := range opts {
		switch o := opt.(type) {
		case CommonOption:
			if o.fn != nil {
				o.fn(&cfg.common)
			}
		case PlaceholderOption:
			cfg.applyPlaceholder = o.apply
		case inputOption:
			if o.fn != nil {
				o.fn(&cfg)
			}
		}
	}

	buildInput := func() *ui.TextInputElement {
		sizeAttr, iconLeft, iconSize := inputSizeMetrics(cfg.size, cfg.leadingIcon != nil)
		ed := ui.TextInput(value)
		ed.BaseStyle(inputFrameStyle, sizeAttr)
		if cfg.leadingIcon != nil {
			ed.Children(func() {
				ui.Box().Style(
					style.Position(style.Absolute),
					style.Left(iconLeft),
					style.Top(0),
					style.Bottom(0),
					style.Align(style.Center),
					style.Justify(style.Center),
				).IgnoreInput(true).Children(func() {
					Icon(cfg.leadingIcon, iconSize, Tokens.TextMuted)
				})
			})
		}
		if cfg.applyPlaceholder != nil {
			cfg.applyPlaceholder(ed)
		}
		if cfg.applyReadOnly != nil {
			cfg.applyReadOnly(ed)
		}
		if cfg.applyInvalid != nil {
			cfg.applyInvalid(ed)
		}
		if cfg.onSubmit != nil {
			ed.OnSubmit(cfg.onSubmit)
		}
		if cfg.ref != nil {
			ed.Ref(cfg.ref)
		}
		if cfg.common.applyAria != nil {
			cfg.common.applyAria(ed.Element)
		} else if cfg.label != "" {
			ed.Label(cfg.label)
		}
		cfg.common.applyTo(ed.Element, false)
		return ed
	}

	buildField := func() ui.Element {
		if cfg.password == nil {
			return buildInput().Element
		}
		// Keep the button beside the editor in the input tree. Otherwise
		// keyboard events on the eye can edit or submit the password.
		field := ui.Box()
		if cfg.common.fullWidth {
			field.Style(style.Width(style.Fill))
		}
		return field.Children(func() {
			ed := buildInput()
			ed.Style(style.When(cfg.password, style.PaddingRight(ControlHeight(cfg.size))))
			ui.Show(cfg.password, func() {
				passwordToggle(ed, cfg)
			}, func() { ed.Password(false) })
		})
	}

	if cfg.label == "" && !cfg.hasError {
		return buildField()
	}

	col := ui.Column().BaseStyle(style.Gap(6))
	if cfg.common.fullWidth {
		col.Style(style.Width(style.Fill))
	}
	col.Children(func() {
		if cfg.label != "" {
			ui.Text(cfg.label).Style(
				style.FontSize(12.5),
				style.FontWeight(style.Medium),
				style.TextColor(Tokens.TextSecondary),
			)
		}
		buildField()
		if cfg.hasError {
			ui.Show(func() bool { return cfg.errorText != nil && cfg.errorText() != "" }, func() {
				ui.Text(cfg.errorText).Style(
					style.FontSize(12),
					style.TextColor(Tokens.Danger),
				)
			})
		}
	})
	return col
}

// Keep the editor mounted so revealing a value preserves its selection and
// undo history. Re-entering password mode always starts with the text hidden.
func passwordToggle(ed *ui.TextInputElement, cfg inputConfig) {
	revealed := ui.NewSignal(false)
	ed.Password(func() bool { return !revealed.Get() })
	name := cfg.label
	if name == "" {
		name = "密码"
	}
	action := func() string {
		if revealed.Get() {
			return "隐藏" + name
		}
		return "显示" + name
	}
	sc := controlScaleOf(cfg.size)
	button := ui.ButtonBase().KeepFocus().FocusRingOffset(-3).Label(action).Tooltip(action).
		Style(iconButtonBaseStyle,
			style.Position(style.Absolute), style.Top(0), style.Right(0),
			style.Size(sc.height), style.Radius(sc.radius),
			style.TextColor(Tokens.TextMuted),
			style.When(revealed, style.TextColor(Tokens.AccentFg)),
			style.Hover(style.TextColor(Tokens.TextPrimary)),
			style.Pressed(style.Scale(0.92)),
		).OnClick(func() { revealed.Set(!revealed.Peek()) })
	if cfg.common.applyDisabled != nil {
		cfg.common.applyDisabled(button)
	}
	if key, ok := cfg.common.key.(string); ok && key != "" {
		button.Key(key + "-visibility")
	}
	button.Children(func() {
		ui.Icon(func() *ui.SVG {
			if revealed.Get() {
				return IconEyeOff
			}
			return IconEye
		}).Style(style.Size(sc.iconSize), style.NoShrink(true))
	})
}

// Checkbox renders a rounded checkbox bound to checked with a crisp animated checkmark.
func Checkbox(checked *ui.Signal[bool], label string, key string) ui.Element {
	el := ui.CheckboxBase(checked).BaseStyle(
		style.Direction(style.Horizontal),
		style.Align(style.Center),
		style.Gap(8),
		style.Cursor(style.CursorPointer),
		style.NoShrink(true),
		style.Disabled(style.Cursor(style.CursorDefault)),
	).Group().FocusRing(false)

	if label != "" {
		el.Label(label)
	}
	if key != "" {
		el.Key(key)
	}

	el.Children(func() {
		box := ui.Box().BaseStyle(checkboxBoxStyle).Style(
			style.When(checked, checkboxCheckedStyle),
		)
		focusVis := false
		box.DrawOver(func(p *ui.Painter, r ui.Rect) {
			if focusVis {
				p.FocusRing(r, 5)
			}
		})
		ui.Effect(func() {
			focusVis = el.FocusVisible()
			box.Repaint()
		})
		box.Children(func() {
			ui.Show(checked, func() {
				Icon(IconCheck, 12, Tokens.AccentText).Style(
					PressTransition,
					style.Enter(style.Opacity(0), style.Scale(0.85)),
					style.Exit(style.Opacity(0), style.Scale(0.85)),
				)
			})
		})
		if label != "" {
			ui.Text(label).Style(TextBody)
		}
	})
	return el
}
