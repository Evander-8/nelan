package kit

import (
	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// ModalOption configures Modal and ModalFor.
type ModalOption interface {
	isModalOption()
}

type modalOption struct {
	fn func(*modalConfig)
}

func (modalOption) isModalOption() {}

type modalConfig struct {
	locked      func() bool
	extraStyles []style.Attr
	title       string
}

// WithModalLocked prevents Escape or backdrop presses from closing the modal
// while v is true (for example, while an async operation is in flight).
func WithModalLocked[V ui.BoolValue](v V) ModalOption {
	return modalOption{fn: func(c *modalConfig) {
		switch x := any(v).(type) {
		case bool:
			c.locked = func() bool { return x }
		case func() bool:
			c.locked = x
		case *ui.Signal[bool]:
			c.locked = x.Peek
		case *ui.Memo[bool]:
			c.locked = x.Get
		case *ui.Async[bool]:
			c.locked = x.Get
		}
	}}
}

// WithModalStyle appends extra style attributes to the modal panel.
func WithModalStyle(attrs ...style.Attr) ModalOption {
	return modalOption{fn: func(c *modalConfig) {
		c.extraStyles = append(c.extraStyles, attrs...)
	}}
}

// WithModalTitle sets the accessibility label on the modal panel.
func WithModalTitle(title string) ModalOption {
	return modalOption{fn: func(c *modalConfig) { c.title = title }}
}

var (
	modalBackdropStyle = style.Of(
		style.Align(style.Center),
		style.Justify(style.Center),
		style.Padding(24),
		style.Background(Tokens.Backdrop),
	)

	modalPanelStyle = style.Of(
		style.Direction(style.Vertical),
		style.MinWidth(280),
		style.MaxWidth(style.Fill),
		style.MaxHeight(600),
		style.Padding(22),
		style.Gap(16),
		style.Radius(16),
		style.Background(Tokens.CardBg),
		style.BorderWidth(1),
		style.BorderColor(Tokens.Border),
		style.Shadow(FloatingShadow),
		style.Enter(style.Opacity(0), style.Scale(0.96)),
		style.Exit(style.Opacity(0), style.Scale(0.96)),
		ModalTransition,
	)
)

func collectModalConfig(opts []ModalOption) modalConfig {
	var cfg modalConfig
	for _, opt := range opts {
		if o, ok := opt.(modalOption); ok && o.fn != nil {
			o.fn(&cfg)
		}
	}
	return cfg
}

func applyModalPanelStyle(panel ui.Element, width float32, cfg modalConfig) {
	panel.BaseStyle(modalPanelStyle)
	if width > 0 {
		panel.Style(style.Width(width), style.MaxWidth(style.Fill))
	} else {
		panel.Style(style.Width(440), style.MaxWidth(style.Fill))
	}
	if cfg.title != "" {
		panel.Label(cfg.title)
	}
	if len(cfg.extraStyles) > 0 {
		panel.Style(cfg.extraStyles...)
	}
}

// Modal shows an animated modal dialog while open is true, built on ui.DialogBase.
func Modal(open *ui.Signal[bool], width float32, fn func(panel ui.Element), opts ...ModalOption) {
	cfg := collectModalConfig(opts)
	if cfg.locked != nil {
		ui.Watch(open.Get, func(on, _ bool) {
			if !on && cfg.locked() {
				open.Set(true)
			}
		})
	}
	ui.DialogBase(open, func(backdrop, panel ui.Element) {
		backdrop.Style(modalBackdropStyle)
		applyModalPanelStyle(panel, width, cfg)
		if fn != nil {
			fn(panel)
		}
	})
}

// ModalFor shows an animated modal dialog whenever item holds a non-zero value,
// built on ui.DialogBase so its backdrop and transitions match Modal.
func ModalFor[T comparable](item *ui.Signal[T], width float32, fn func(v T, panel ui.Element), opts ...ModalOption) {
	cfg := collectModalConfig(opts)
	c := ui.Current()
	var zero T
	open := ui.NewSignal(item.Peek() != zero)
	var shown T

	ui.Watch(item.Get, func(v, prev T) {
		if v == zero {
			if prev != zero && cfg.locked != nil && cfg.locked() {
				item.Set(prev)
				return
			}
			open.Set(false)
			return
		}
		if prev != zero && v != prev {
			open.Set(false)
			c.Post(func() {
				if item.Peek() == v {
					open.Set(true)
				}
			})
			return
		}
		open.Set(true)
	})

	ui.Watch(open.Get, func(on, _ bool) {
		// During a switch the old dialog closes before the new one opens.
		// Only an actual dismissal of the displayed item may clear it.
		if !on && shown != zero && item.Peek() == shown {
			if cfg.locked != nil && cfg.locked() {
				open.Set(true)
				return
			}
			item.Set(zero)
		}
	})

	ui.DialogBase(open, func(backdrop, panel ui.Element) {
		backdrop.Style(modalBackdropStyle)
		applyModalPanelStyle(panel, width, cfg)
		shown = item.Peek()
		if shown != zero && fn != nil {
			fn(shown, panel)
		}
	})
}
