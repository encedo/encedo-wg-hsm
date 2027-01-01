package main

// A newer version, as Encedo Bridge tells of one (owner, 2027-01-01): off until
// the person turns it on in Settings, then GitHub is asked once a day, and a
// newer version is a notification and a link on the main page and in About.
// Nothing is downloaded or installed by itself.

import (
	"context"
	"net/url"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/widget"

	"github.com/encedo/encedo-wg-hsm/internal/version"
)

// prefUpdates: look for a new version. Off until the person turns it on,
// because GitHub then sees this computer's address.
const prefUpdates = "check-updates"

const checkEvery = 24 * time.Hour

// updates is what is known about a newer version. Touched only on the main
// goroutine, through fyne.Do.
type updates struct {
	lookup   func(context.Context) (string, error) // asks GitHub; a test stands in for it
	newer    string                                // the version that is there, "" when this is the newest
	checked  time.Time                             // the last answer
	checking bool
	answered func() // after each answer is taken in; a test waits on it
}

// watchVersion looks soon after the start, then every hour whether a day has
// passed: one long wait would stand still while the computer sleeps. Without
// an answer it asks again in an hour.
func (u *ui) watchVersion() {
	for wait := 10 * time.Second; ; wait = time.Hour {
		time.Sleep(wait)
		fyne.Do(u.checkVersion)
	}
}

// checkVersion asks for the newest version when it is time to, and says so
// when it is newer than this one: once a day, until it is installed.
func (u *ui) checkVersion() {
	if !u.wantsUpdates() || u.checking || u.lookup == nil || time.Since(u.checked) < checkEvery {
		return
	}
	u.checking = true
	go func() {
		v, err := u.lookup(context.Background())
		fyne.Do(func() { u.versionAnswer(v, err) })
	}()
}

func (u *ui) versionAnswer(v string, err error) {
	if u.answered != nil {
		defer u.answered()
	}
	u.checking = false
	if !u.wantsUpdates() || err != nil { // turned off meanwhile, or no answer: again in an hour
		return
	}
	u.checked = time.Now().Round(0) // by the wall clock, which goes on during sleep
	u.newer = ""
	if version.Newer(v) {
		u.newer = v
		u.app.SendNotification(fyne.NewNotification(windowTitle,
			"Version "+v+" is available. Open the window for the download."))
	}
	u.redraw()
}

func (u *ui) wantsUpdates() bool { return u.app.Preferences().Bool(prefUpdates) }

func (u *ui) setUpdates(on bool) {
	u.app.Preferences().SetBool(prefUpdates, on)
	u.newer, u.checked = "", time.Time{}
	u.checkVersion()
}

// newerLink leads to the download of the newer version; nil when there is none.
func (u *ui) newerLink(align fyne.TextAlign) *widget.Hyperlink {
	if u.newer == "" {
		return nil
	}
	page, err := url.Parse(version.Page(u.newer))
	if err != nil {
		return nil
	}
	return widget.NewHyperlinkWithStyle("Version "+u.newer+" is available", page, align, fyne.TextStyle{})
}
