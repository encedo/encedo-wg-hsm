package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
)

// A new version is looked up only when the person wants it, once a day, and
// said in a notification, on the main page and in About.
func TestNewVersion(t *testing.T) {
	u := newPageUI(t)
	u.render(Event{State: Ready, Profiles: threeProfiles()})
	// The answer waits for the gate, so it is taken in while the test waits
	// for it and not beside whatever the test does next: the test driver runs
	// fyne.Do on the calling goroutine, not on one main thread.
	asked := 0
	answer, fail := "99.0.0", error(nil)
	gate, done := make(chan struct{}), make(chan struct{})
	u.lookup = func(context.Context) (string, error) { <-gate; asked++; return answer, fail }
	u.answered = func() { done <- struct{}{} }
	answer1 := func() { t.Helper(); gate <- struct{}{}; <-done }

	u.checkVersion()
	u.openSettings()
	if u.checking || u.updateBox.Checked {
		t.Fatal("on without being asked for")
	}
	u.updateBox.SetChecked(true)
	said := &fyne.Notification{Title: windowTitle, Content: "Version 99.0.0 is available. Open the window for the download."}
	test.AssertNotificationSent(t, said, func() {
		test.Tap(findButton(t, u.win.Content(), "Save"))
		answer1()
	})
	if asked != 1 || u.newer != "99.0.0" || !u.wantsUpdates() {
		t.Fatalf("turned on: asked %d, newer %q", asked, u.newer)
	}
	if u.newerLink(fyne.TextAlignLeading) == nil {
		t.Fatal("no link to the new version")
	}
	if dir := shotDir(t); dir != "" {
		u.openSettings()
		writeShot(t, dir, "11-settings-updates", 2, u.win.Canvas().Capture())
		u.closeSettings()
		writeShot(t, dir, "12-new-version", 2, u.win.Canvas().Capture())
		u.about()
		writeShot(t, dir, "13-about-new-version", 2, u.win.Canvas().Capture())
		u.win.Canvas().Overlays().Top().Hide()
	}

	// Not again within the day; the next day again. No answer changes nothing
	// and is asked again in an hour.
	u.checkVersion()
	if u.checking {
		t.Fatal("asked twice in a day")
	}
	fail = errors.New("no network")
	u.checked = time.Now().Add(-25 * time.Hour)
	u.checkVersion()
	answer1()
	if asked != 2 || u.newer != "99.0.0" || time.Since(u.checked) < checkEvery {
		t.Fatalf("no answer: asked %d, newer %q, checked %v", asked, u.newer, u.checked)
	}
	answer, fail = "0.9.0", nil
	test.AssertNotificationSent(t, nil, func() {
		u.checkVersion()
		answer1()
	})
	if asked != 3 || u.newer != "" || u.newerLink(fyne.TextAlignLeading) != nil {
		t.Fatalf("an older release: asked %d, newer %q", asked, u.newer)
	}

	// Off is off.
	u.setUpdates(false)
	u.checked = time.Time{}
	u.checkVersion()
	if u.checking || asked != 3 || u.wantsUpdates() {
		t.Fatalf("asked %d times", asked)
	}
}

// findButton is the button with this text anywhere on the page.
func findButton(t *testing.T, o fyne.CanvasObject, text string) *widget.Button {
	t.Helper()
	var walk func(fyne.CanvasObject) *widget.Button
	walk = func(o fyne.CanvasObject) *widget.Button {
		switch v := o.(type) {
		case *widget.Button:
			if v.Text == text {
				return v
			}
		case *fyne.Container:
			for _, k := range v.Objects {
				if b := walk(k); b != nil {
					return b
				}
			}
		case *container.Scroll:
			return walk(v.Content)
		}
		return nil
	}
	b := walk(o)
	if b == nil {
		t.Fatalf("no %q button", text)
	}
	return b
}
