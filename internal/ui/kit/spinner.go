package kit

import (
	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// Spinner renders an animated circular loading indicator. Under ReduceMotion,
// it draws a static resting arc without requesting animation frames.
func Spinner(size float32, color style.Color) ui.Element {
	return newSpinner(size, color, nil)
}

func newSpinner(size float32, color style.Color, tone func() StatusTone) ui.Element {
	if size <= 0 {
		size = 14
	}
	c := ui.Current()
	start := c.Now()
	curColor := color

	el := ui.Box().BaseStyle(style.Size(size), style.NoShrink(true)).Role(ui.RoleProgress)
	if tone != nil {
		el.Style(style.Dynamic(func() style.Attr {
			_, _, dot, _, _ := toneLook(resolveTone(tone))
			curColor = dot
			return style.TextColor(dot)
		}))
	}
	ui.Effect(func() {
		_ = c.Preferences().ReduceMotion
		el.Repaint()
	})

	var cachedRadius float32
	var trackPath, arcPath *ui.Path

	el.Draw(func(p *ui.Painter, r ui.Rect) {
		col := p.Theme().Resolve(curColor)
		if !col.IsSet() {
			col = p.Theme().Resolve(Tokens.Accent)
		}
		dim := min(r.W, r.H)
		if dim <= 0 {
			dim = size
		}
		strokeW := max(1.4, min(dim*0.14, 2.4))
		radius := dim/2 - strokeW/2
		if radius <= 0.5 {
			return
		}
		if radius != cachedRadius {
			cachedRadius = radius
			trackPath = (&ui.Path{}).Circle(0, 0, radius)
			arcPath = (&ui.Path{}).Circle(0, 0, radius).Trim(0, 0.72).Cap(ui.RoundCap)
		}

		cx, cy := r.X+r.W/2, r.Y+r.H/2
		p.Transform(ui.Translation(cx, cy), func() {
			p.StrokePath(trackPath, strokeW, col.Alpha(0.22))
		})

		deg := float32(-45)
		if !p.ReduceMotion() {
			deg = float32(p.Now().Sub(start).Seconds() * 420)
			p.AnimationFrame()
		}
		p.Transform(ui.Rotation(deg).Then(ui.Translation(cx, cy)), func() {
			p.StrokePath(arcPath, strokeW, col)
		})
	})

	return el
}
