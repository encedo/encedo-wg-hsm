package main

// The modals, as Encedo Bridge's and hem-ssh-agent's: an icon, a centred title,
// what it says, and the buttons side by side over the whole width, Cancel
// first. An approval is one of two: with a paired phone the phone is asked at
// once and a countdown is shown (Cancel, Use password); without one, the
// passphrase in a modal.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"image/color"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

//go:embed phone.svg
var phoneSVG []byte

//go:embed lock.svg
var lockSVG []byte

// Single-colour shapes: a modal paints its icon in the primary colour, which
// would flatten the application's own mark.
var (
	phoneIcon = fyne.NewStaticResource("phone.svg", phoneSVG)
	lockIcon  = fyne.NewStaticResource("lock.svg", lockSVG)
)

// The inside of a modal: its width, and the margin around what it holds.
const (
	modalWidth  = 300 * uiScale
	modalMargin = 20 * uiScale
)

// phoneTimeout is how long the countdown runs: the time a phone request is
// left open for an answer (session.Device's poll timeout).
const phoneTimeout = 60 * time.Second

// errCancelled is an approval somebody closed.
var errCancelled = errors.New("cancelled")

func isCancelled(err error) bool { return errors.Is(err, errCancelled) }

func (u *ui) modal(icon fyne.Resource, title string, body []fyne.CanvasObject, buttons ...fyne.CanvasObject) *widget.PopUp {
	space := func(w, h float32) fyne.CanvasObject {
		r := canvas.NewRectangle(color.Transparent)
		r.SetMinSize(fyne.NewSize(w, h))
		return r
	}
	picture := canvas.NewImageFromResource(theme.NewPrimaryThemedResource(icon))
	picture.FillMode = canvas.ImageFillContain
	picture.SetMinSize(fyne.NewSquareSize(40))
	t := widget.NewLabelWithStyle(title, fyne.TextAlignCenter, fyne.TextStyle{Bold: true})
	t.SizeName = theme.SizeNameSubHeadingText
	t.Wrapping = fyne.TextWrapWord
	rows := append([]fyne.CanvasObject{space(modalWidth, 0), picture, t}, body...)
	rows = append(rows, space(0, 8), container.NewGridWithColumns(len(buttons), buttons...))
	return widget.NewModalPopUp(container.New(
		layout.NewCustomPaddedLayout(modalMargin, modalMargin, modalMargin, modalMargin),
		container.NewVBox(rows...)), u.win.Canvas())
}

// waitModal is the phone's countdown, kept so the session's notices can be
// written into it.
type waitModal struct {
	pop    *widget.PopUp
	status *widget.Label
	stop   chan struct{}
}

func (w *waitModal) say(s string) {
	if w != nil && w.status != nil {
		w.status.SetText(s)
		show(w.status, s != "")
	}
}

func show(o fyne.CanvasObject, on bool) {
	if on {
		o.Show()
	} else {
		o.Hide()
	}
}

func (u *ui) showWait(what string, cancel, usePass func()) *waitModal {
	w := &waitModal{stop: make(chan struct{})}
	which := centred(widget.NewLabel(what))
	which.Truncation = fyne.TextTruncateEllipsis
	left := centred(widget.NewLabel(""))
	left.Importance = widget.LowImportance
	w.status = centred(muted(""))
	w.status.SizeName = theme.SizeNameCaptionText
	w.status.Hide()
	until := time.Now().Add(phoneTimeout)
	tick := func() {
		d := max(time.Until(until).Round(time.Second), 0)
		left.SetText(fmt.Sprintf("%d:%02d left", int(d.Minutes()), int(d.Seconds())%60))
	}
	tick()
	buttons := []fyne.CanvasObject{widget.NewButton("Cancel", func() { cancel(); u.hideWait(w) })}
	if usePass != nil {
		buttons = append(buttons, widget.NewButton("Use password", func() { u.hideWait(w); usePass() }))
	}
	w.pop = u.modal(phoneIcon, "Approve on your phone", []fyne.CanvasObject{which, left, w.status}, buttons...)
	w.pop.Show()
	u.wait = w
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-w.stop:
				return
			case <-t.C:
				fyne.Do(tick)
			}
		}
	}()
	return w
}

func (u *ui) hideWait(w *waitModal) {
	if w == nil || w.pop == nil {
		return
	}
	w.pop.Hide()
	w.pop = nil
	close(w.stop)
	if u.wait == w {
		u.wait = nil
	}
}

// approve gets one approval and runs op with it: the phone when one is
// paired, else the passphrase. done is called on the window's goroutine with
// what op returned, or errCancelled when somebody closed the modal.
func (u *ui) approve(title, what, confirm string, op func(ctx context.Context, pass []byte) error, done func(error)) {
	if !u.phone {
		u.askPassword(title, what, confirm, op, done)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	// What the person did with the countdown; read on this goroutine only.
	const (
		running = iota
		cancelled
		switched
	)
	state := running
	var w *waitModal
	w = u.showWait(what,
		func() { state = cancelled; cancel() },
		func() {
			state = switched
			cancel()
			u.askPassword(title, what, confirm, op, done)
		})
	go func() {
		err := op(ctx, nil)
		cancel()
		fyne.Do(func() {
			u.hideWait(w)
			switch {
			case state == switched:
				// The password modal reports from here on.
			case state == cancelled && err != nil:
				done(errCancelled)
			default:
				done(err)
			}
		})
	}()
}

// askPassword is the passphrase modal: the field, Cancel and the action.
func (u *ui) askPassword(title, what, confirm string, op func(ctx context.Context, pass []byte) error, done func(error)) {
	pass := widget.NewPasswordEntry()
	pass.SetPlaceHolder("HEM passphrase")
	var pop *widget.PopUp
	submit := func() {
		if pass.Text == "" {
			u.win.Canvas().Focus(pass)
			return
		}
		secret := []byte(pass.Text)
		pass.SetText("")
		pop.Hide()
		go func() {
			err := op(context.Background(), secret)
			fyne.Do(func() { done(err) })
		}()
	}
	pass.OnSubmitted = func(string) { submit() }
	what2 := centred(widget.NewLabel(what))
	what2.Wrapping = fyne.TextWrapWord
	pop = u.modal(lockIcon, title, []fyne.CanvasObject{what2, pass},
		widget.NewButton("Cancel", func() { pop.Hide(); done(errCancelled) }),
		primary(confirm, submit))
	pop.Show()
	u.win.Canvas().Focus(pass)
}
