package kit

import (
	"time"

	"github.com/egoist/mygo/ui"
)

// Curated easing curves (Emil Kowalski animation system).
var (
	// EaseOut is used for entrances, exits, press feedback, and dropdowns.
	EaseOut = ui.CubicBezier(0.23, 1, 0.32, 1)
	// EaseInOut is used for on-screen sliding (tab indicator, switch thumb, sidebar).
	EaseInOut = ui.CubicBezier(0.77, 0, 0.175, 1)
	// EaseDrawer is used for modals, drawers, and toasts.
	EaseDrawer = ui.CubicBezier(0.32, 0.72, 0, 1)
)

// Curated durations (all UI motions <= 220ms).
const (
	DurPress  = 120 * time.Millisecond
	DurFast   = 160 * time.Millisecond
	DurSelect = 180 * time.Millisecond
	DurTab    = 200 * time.Millisecond
	DurModal  = 220 * time.Millisecond
)

// Shared transition style attributes. MyGo's ui.Transition automatically snaps
// Pose/Position/Size under ReduceMotion while keeping Opacity and Colors smooth.
var (
	PressTransition = ui.Animate(&ui.Transition{
		Animation: ui.Animation{Duration: DurPress, Ease: EaseOut},
		Pose:      true,
		Colors:    true,
	})

	HoverTransition = ui.Animate(&ui.Transition{
		Animation: ui.Animation{Duration: DurFast, Ease: EaseOut},
		Colors:    true,
	})

	SwitchTrackTransition = ui.Animate(&ui.Transition{
		Animation: ui.Animation{Duration: DurSelect, Ease: EaseInOut},
		Colors:    true,
	})

	SwitchThumbTransition = ui.Animate(&ui.Transition{
		Animation: ui.Animation{Duration: DurSelect, Ease: EaseInOut},
		Pose:      true,
	})

	PopupTransition = ui.Animate(&ui.Transition{
		Animation: ui.Animation{Duration: DurSelect, Ease: EaseOut},
		Opacity:   true,
		Pose:      true,
		Flip:      true,
	})

	ModalTransition = ui.Animate(&ui.Transition{
		Animation: ui.Animation{Duration: DurModal, Ease: EaseDrawer},
		Opacity:   true,
		Pose:      true,
	})

	ToastTransition = ui.Animate(&ui.Transition{
		Animation: ui.Animation{Duration: DurModal, Ease: EaseDrawer},
		Opacity:   true,
		Pose:      true,
	})

	CollapseTransition = ui.Animate(&ui.Transition{
		Animation:    ui.Animation{Duration: DurSelect, Ease: EaseOut},
		ExitDuration: 150 * time.Millisecond,
		ExitEase:     EaseOut,
	})

	PageTransition = ui.Animate(&ui.Transition{
		Animation: ui.Animation{Duration: DurFast, Ease: EaseOut},
		Opacity:   true,
	})
)

// rectTween smoothly interpolates a ui.Rect inside a Draw callback without
// allocating or writing reactive signals during paint.
type rectTween struct {
	init               bool
	from, to, shown    ui.Rect
	start              time.Time
	duration           time.Duration
	ease               ui.Easing
}

func newRectTween(d time.Duration, ease ui.Easing) *rectTween {
	if ease == nil {
		ease = EaseInOut
	}
	return &rectTween{duration: d, ease: ease}
}

// Step advances the tween toward target for the current frame and requests the
// next animation frame while still in flight.
func (rt *rectTween) Step(p *ui.Painter, target ui.Rect) ui.Rect {
	if !rt.init {
		rt.init = true
		rt.from, rt.to, rt.shown = target, target, target
		return target
	}
	if p.ReduceMotion() || rt.duration <= 0 {
		rt.from, rt.to, rt.shown = target, target, target
		return target
	}
	now := p.Now()
	if target != rt.to {
		// Retarget cleanly from where the rectangle currently sits.
		rt.from = rt.shown
		rt.to = target
		rt.start = now
	}
	if rt.from == rt.to {
		rt.shown = rt.to
		return rt.shown
	}
	elapsed := now.Sub(rt.start)
	if elapsed >= rt.duration {
		rt.from = rt.to
		rt.shown = rt.to
		return rt.shown
	}
	if elapsed <= 0 {
		p.AnimationFrame()
		rt.shown = rt.from
		return rt.shown
	}
	t := rt.ease(float32(elapsed) / float32(rt.duration))
	rt.shown = ui.Rect{
		X: rt.from.X + (rt.to.X-rt.from.X)*t,
		Y: rt.from.Y + (rt.to.Y-rt.from.Y)*t,
		W: rt.from.W + (rt.to.W-rt.from.W)*t,
		H: rt.from.H + (rt.to.H-rt.from.H)*t,
	}
	p.AnimationFrame()
	return rt.shown
}
