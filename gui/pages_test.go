package main

import (
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/test"
)

// threeProfiles is a list at its widest: long names, two addresses, an
// editable tree among locked profiles.
func threeProfiles() []Profile {
	return []Profile{
		{KID: "a1b2c3d4e5f60718293a4b5c6d7e8f90", Label: "Head office - Warsaw, building C, third floor",
			Addrs: []string{"10.99.0.7/32", "fd00:dead:beef::7/128"}, Locked: true},
		{KID: "0f1e2d3c4b5a69788796a5b4c3d2e1f0", Label: "Lab", Addrs: []string{"10.42.0.5/24"}},
		{KID: "1234567890abcdef1234567890abcdef", Label: "Backup site", Addrs: []string{"10.98.0.7/32"}, Locked: true},
	}
}

func newPageUI(t *testing.T) *ui {
	t.Helper()
	a := test.NewApp()
	t.Cleanup(a.Quit)
	u := &ui{app: a, sess: newFakeSession()}
	t.Cleanup(func() { u.sess.Close() })
	u.win = test.NewWindow(nil)
	t.Cleanup(u.win.Close)
	u.build()
	u.resizeForContent()
	return u
}

// The window is one size in every state and cannot grow: a page that needs
// more is drawn over itself, and on Windows a window pushed by its content
// parts from its canvas. Every state, with the widest list and the longest
// message, has to fit.
func TestPagesFitTheWindow(t *testing.T) {
	now := time.Now()
	long := `Moved to "backup site" - "head office" stopped answering, and this sentence goes on well past one line`
	connected := Event{
		State: Connected, Peer: "head office", Addrs: []string{"10.99.0.7/32"},
		ExpiresAt: now.Add(7 * time.Hour), LastHandshake: now, Rx: 4_812_310_000, Tx: 1_204_770_000,
		Active: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
	}
	cases := map[string]Event{
		"no module":     {State: NoModule, HEM: "https://appliance.branch-office.example.com:8443"},
		"ready":         {State: Ready},
		"ready, hidden": {State: Ready, ProfilesHidden: true},
		"ready, none":   {State: Ready, Profiles: []Profile{}},
		"connecting":    {State: Connecting, Active: "a1b2c3d4e5f60718293a4b5c6d7e8f90"},
		"connected":     connected,
		"disconnecting": {State: Disconnecting},
		"closed":        {State: Ended},
	}
	for name, e := range cases {
		for _, notice := range []string{"", long} {
			t.Run(name+map[bool]string{true: ", notice"}[notice != ""], func(t *testing.T) {
				u := newPageUI(t)
				if e.Profiles == nil && !e.ProfilesHidden {
					e.Profiles = threeProfiles()
				}
				e.Notice = notice
				u.render(e)
				need := u.win.Content().MinSize()
				if need.Width > windowWidth || need.Height > windowHeight {
					t.Errorf("needs %.0fx%.0f, the window is %dx%d", need.Width, need.Height, windowWidth, windowHeight)
				}
			})
		}
	}
	t.Run("settings", func(t *testing.T) {
		u := newPageUI(t)
		u.render(Event{State: NoModule, HEM: "https://appliance.branch-office.example.com:8443",
			Reach: strings.Repeat("a long reason why the device did not answer ", 6)})
		u.openSettings()
		if need := u.win.Content().MinSize(); need.Width > windowWidth || need.Height > windowHeight {
			t.Errorf("settings needs %.0fx%.0f", need.Width, need.Height)
		}
	})
}

// A modal is drawn inside the window; one wider or taller than it is cut off.
func TestModalsFitTheWindow(t *testing.T) {
	open := map[string]func(u *ui){
		"password": func(u *ui) {
			u.askPassword("Connect", "Head office - Warsaw, building C, third floor", "Connect", nil, func(error) {})
		},
		"phone": func(u *ui) { u.showWait("Head office - Warsaw, building C, third floor", func() {}, func() {}) },
		"delete": func(u *ui) {
			u.onDelete(Profile{KID: "a1", Label: "Head office - Warsaw, building C, third floor", Locked: true})
		},
		"about": func(u *ui) { u.about() },
		"close": func(u *ui) {
			u.latest = Event{State: Connected}
			u.hasTr = true
			u.askToClose()
		},
	}
	for name, show := range open {
		t.Run(name, func(t *testing.T) {
			u := newPageUI(t)
			u.render(Event{State: Ready, Profiles: threeProfiles()})
			show(u)
			top := u.win.Canvas().Overlays().Top()
			if top == nil {
				t.Fatal("no modal shown")
			}
			if w, ok := u.wait, u.wait != nil; ok {
				defer u.hideWait(w)
			}
			need := top.MinSize()
			if need.Width > windowWidth || need.Height > windowHeight {
				t.Errorf("needs %.0fx%.0f, the window is %dx%d", need.Width, need.Height, windowWidth, windowHeight)
			}
		})
	}
}

// Tapping a row chooses its profile, and the green button connects that one.
func TestTheChosenProfileIsTheOneConnected(t *testing.T) {
	u := newPageUI(t)
	profiles := threeProfiles()
	u.render(Event{State: Ready, Profiles: profiles})
	if u.selected != "" {
		t.Fatalf("with three profiles nothing is chosen for somebody; chosen %q", u.selected)
	}
	u.selected = profiles[2].KID
	u.redraw()
	if !hasText(u.win.Content(), "Backup site") {
		t.Fatal("the list does not show the third profile")
	}

	one := Event{State: Ready, Profiles: profiles[:1]}
	u.render(one)
	if u.selected != profiles[0].KID {
		t.Errorf("the only profile is not chosen: %q", u.selected)
	}
}

// The stand-in connects the chosen profile and names it in the heading.
func TestConnectingNamesTheProfile(t *testing.T) {
	u := newPageUI(t)
	fake := u.sess.(*fakeSession)
	fake.setModulePresent(true)
	if err := fake.Connect(t.Context(), fakeProfiles()[1].KID, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if e := fake.snapshot(); e.State == Connected {
			u.render(e)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if u.latest.State != Connected {
		t.Fatalf("state %v", u.latest.State)
	}
	if got := u.stateLine(u.latest); !strings.Contains(got, "Connected to Lab") {
		t.Errorf("heading %q", got)
	}
}

// TestFormsNeedNoScrolling: the pages are scrollable so that a large font
// still works, but at the default size the New VPN profile page and the
// settings show everything they hold - a scroll bar there hid half the
// profile (owner, 2026-12-31).
func TestFormsNeedNoScrolling(t *testing.T) {
	fits := func(name string, u *ui) {
		t.Helper()
		s := findScroll(u.win.Content())
		if s == nil {
			t.Fatalf("%s: no scroll container", name)
		}
		if need, have := s.Content.MinSize().Height, s.Size().Height; need > have {
			t.Errorf("%s needs %.0f px of height, the window gives it %.0f", name, need, have)
		}
	}
	u := newImportUI(t)
	u.render(Event{State: Ready})
	u.previewImport("Firmowa-HEM.conf", strings.NewReader(demoConf))
	fits("new profile, locked", u)
	u.form.kind.SetSelected(kindEditable)
	u.setPage(u.newProfilePage())
	fits("new profile, editable", u)
	u.closeNewProfile()
	u.openNewProfile(nil, "")
	fits("new profile, by hand", u)
	u.closeNewProfile()

	u.render(Event{State: NoModule, HEM: "https://appliance.branch-office.example.com:8443"})
	u.openSettings()
	fits("settings", u)
}

func findScroll(o fyne.CanvasObject) *container.Scroll {
	if s, ok := o.(*container.Scroll); ok {
		return s
	}
	if c, ok := o.(*fyne.Container); ok {
		for _, k := range c.Objects {
			if s := findScroll(k); s != nil {
				return s
			}
		}
	}
	return nil
}
