// Command gui is the skeleton of the graphical client: the flow, on a fake
// session, so it can be run on all three platforms before any of it touches a
// device. Nothing here talks to a HEM.
package main

import (
	_ "embed"

	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	hem "github.com/encedo/hem-sdk-go"

	"github.com/encedo/encedo-wg-hsm/internal/ipc"
	"github.com/encedo/encedo-wg-hsm/internal/session"
	"github.com/encedo/encedo-wg-hsm/internal/version"
)

// defaultHEM is where a personal appliance answers, the same constant the
// command-line client uses. A name rather than the address behind it, because
// the connection is TLS and certificates are issued for names. An enterprise
// appliance sits somewhere else on the network entirely, which is why the window
// has to let somebody say where.
const defaultHEM = "https://my.ence.do"

// prefHEM is the key the address is remembered under. It is set once per machine
// and never again, so remembering it is kinder than asking every launch.
const prefHEM = "hem-url"

// legacyHEM is what the default used to be, before the appliance was reached by
// name. Finding it stored is not somebody's choice - it is the old default,
// written the first time the window was opened - so it is read as unset rather
// than carried forward into a certificate that was never issued for it. Anything
// else stored is a decision and is left alone.
const legacyHEM = "https://192.168.7.1"

// appID identifies the application to the desktop it runs on, and it is not
// decoration. Without it the toolkit refuses to load or save preferences at all
// - the address typed into the window was written nowhere and read back never -
// and it is the name under which the settings of this application, and no other,
// are kept.
const appID = "com.encedo.wg"

// windowTitle is the name a person sees: in the title bar, in the task bar, in
// the alt-tab list, and on every notification this program sends.
//
// It is the product name and not the package name. encedo-wg stays as the
// service, the package and the binary - identifiers for a machine to match on -
// but a window sitting beside Firefox and Files should not be the only one
// announcing itself in lower case with a hyphen.
//
// It is also what the window announces as WM_CLASS, and that is load-bearing.
// GLFW takes both parts of WM_CLASS from the window title when nothing else
// sets them, so this title announces ("Encedo WG", "Encedo WG") - and a desktop
// entry has to name the same string in StartupWMClass or GNOME cannot tell the
// launcher and the window are one application: an entry with an icon, a window
// without one, and a placeholder in the dash beside a correct tray icon.
// packaging keeps the matching value, and the two move together or not at all.
const windowTitle = "Encedo WG"

// The window used to carry a number of its own, 0.9, on the grounds that the two
// halves are built differently - the command-line client is static and
// cross-compiled from one machine, this one needs cgo and a build per platform -
// and so would not move in step.
//
// They do move in step, and not by convention: ipc.Build.Matches compares the
// release and the record length, and the component refuses to take instructions
// from a window that does not agree with it. Two artifacts that must agree to
// work at all do not have two versions. So the window reports what the check
// reports, in the shape `wg-hem version` uses, and the number nobody compared
// against anything is gone - it was a second answer to a question with one, and
// the wrong one to read out when the two halves refuse each other.

// warnBefore is how much of the session is left when the warning appears. Long
// enough to finish a call and reconnect; short enough not to nag.
const warnBefore = 5 * time.Minute

//go:embed icon.svg
var iconSVG []byte

// appIcon is the mark in the dock, the task bar and the tray. SVG rather than a
// bitmap so it is drawn at whatever size each of them asks for.
var appIcon = fyne.NewStaticResource("encedo-wg.svg", iconSVG)

type ui struct {
	app fyne.App
	win fyne.Window
	// sess is the interface rather than the fake, which is what the interface
	// was written for: the window drives one shape, and what is behind it is a
	// scripted stand-in or a real appliance and a privileged component.
	sess Session
	// faked is set when the session behind this window is the scripted stand-in.
	// It is not a debug detail: a stand-in draws "Connected", a byte counter, a
	// countdown and a desktop notification, and none of it is a tunnel. Somebody
	// who believes that has no VPN and thinks they do.
	faked bool
	// phone is whether the module last seen Ready has an Authenticator app
	// paired with it: then an approval asks the phone first.
	phone  bool
	hasTr  bool
	latest Event
	// heard records whether the session has ever reported. Without it the first
	// frame and a broken reporter look identical, which cost an evening.
	heard bool

	page page
	// selected is the profile the green button connects: picked in the list,
	// or the only one there is.
	selected string

	// message is the footer's one line: a notice from the session, or what an
	// action of the window ended with. msgBad paints it as a failure.
	message string
	msgBad  bool

	warned    bool
	renewOpen bool

	// form is the New VPN profile page while it is open.
	form *newForm

	// wait is the modal of an approval in flight (the phone's countdown), so
	// the session's notices can be written into it.
	wait *waitModal

	// Settings: the address the module is looked for at, the appearance, and
	// the diagnostics the old Advanced panel held.
	hemEntry  *widget.Entry
	look      *widget.Select
	updateBox *widget.Check // look for new versions
	advText   *widget.Label

	updates // a newer version (update.go)

	// The tray: its menu, rebuilt only when what it says changes, and the
	// icon it shows.
	desk      desktop.App
	trayMenu  *fyne.Menu
	trayKey   string
	trayShown fyne.Resource
}

func main() {
	// Before the flags are read, because the first thing that might want to
	// print is the parser refusing one. On Windows this window has no console
	// of its own - see console_windows.go, and the installer that read an empty
	// version string because of it.
	attachConsole()

	// -scenario plays the life of a session end to end so somebody can watch it
	// once rather than learn which debug button produces which state.
	auto := flag.Bool("scenario", false, "play a scripted session instead of waiting for input")
	showVersion := flag.Bool("version", false, "print the version and exit")
	// -theme exists because the desktop's answer is not always the right one:
	// under sudo the appearance setting consulted is root's, not the one whose
	// desktop this is. See variantChoice. Without it, Settings decides.
	themeFlag := flag.String("theme", "", "colour scheme for this run: auto, dark or light (default: Settings, Appearance)")
	// A real appliance is what this program is for, so it is what it does when
	// asked for nothing. -live still names the channel, for a component
	// somebody started by hand somewhere else.
	live := flag.String("live", defaultControl, controlFlagUsage)
	standIn := flag.Bool("stand-in", false,
		"run the scripted stand-in instead of an appliance: no device, no tunnel, nothing reaches anything")
	flag.Parse()
	if *showVersion {
		// One line, the same shape `wg-hem version` prints, because the two are
		// meant to be compared.
		fmt.Println("encedo-wg-gui", ipc.Current())
		return
	}
	// Before the toolkit starts, because that is when it reads the variable.
	alignScaleWithDesktop()

	if *themeFlag != "" {
		if _, err := themeFor(*themeFlag); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	}

	// Before anything is drawn: a window that appears and vanishes is worse than
	// no window. A failure to tell either way is not a reason to refuse to
	// start - it leaves the rule unenforced, which is where this began.
	var ln net.Listener
	if dir, derr := instanceDir(); derr != nil {
		fmt.Fprintf(os.Stderr, "WARNING: cannot tell whether another window is open: %v\n", derr)
	} else {
		var handedOver bool
		var err error
		ln, handedOver, err = claimInstance(dir)
		if handedOver {
			return
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "WARNING: cannot tell whether another window is open: %v\n", err)
		}
	}

	// Metadata before the application exists, because it is read while it is
	// being built. Declaring the fyneDo migration is not a formality either: the
	// toolkit otherwise prints three lines of warning to the terminal at every
	// launch, about a threading model this program already follows.
	app.SetMetadata(fyne.AppMetadata{
		ID:         appID,
		Name:       windowTitle,
		Version:    ipc.Current().Release,
		Migrations: map[string]bool{"fyneDo": true},
	})

	a := app.NewWithID(appID)
	a.SetIcon(appIcon)
	name := *themeFlag
	if name == "" {
		name = a.Preferences().StringWithFallback(prefTheme, "system")
	}
	th, err := themeFor(name)
	if err != nil {
		th = encedoTheme{}
	}
	a.Settings().SetTheme(th)

	u := &ui{app: a, win: a.NewWindow(windowTitle)}
	// -scenario plays a scripted session, which is the stand-in by definition.
	if *standIn || *auto {
		u.sess = newFakeSession()
	} else {
		ls := newLiveSession(rememberedHEM(a.Preferences().StringWithFallback(prefHEM, defaultHEM)), *live)
		go ls.watch(context.Background())
		u.sess = ls
	}
	u.build()
	// After build, because asking which profile to use needs a window to ask in.
	u.installChoosers()
	// Now that there is a window to show, start answering the launches that ask
	// for it. Through fyne.Do: the request arrives on the listener's goroutine.
	if ln != nil {
		go serveInstance(ln, func() { fyne.Do(u.present) })
	}
	u.installTray()
	u.installCloseIntercept()
	u.lookup = version.Latest
	go u.watchVersion()

	go u.consume()
	go u.tickCountdown()
	if *auto {
		u.onFake(func(f *fakeSession) { go f.play(func(what string) { println("scenario:", what) }) })
	}

	u.win.ShowAndRun()
}

// build makes the window: one size in every state (the owner's rule for
// hem-ssh-agent and this window alike), and the few widgets that keep state
// between redraws. Everything else is drawn afresh by redraw.
func (u *ui) build() {
	// From the session, not from whoever constructed the window, so the render
	// tests get the stand-in marker too.
	_, u.faked = u.sess.(*fakeSession)

	u.hemEntry = widget.NewEntry()
	u.hemEntry.SetPlaceHolder(defaultHEM)
	u.hemEntry.SetText(rememberedHEM(u.app.Preferences().StringWithFallback(prefHEM, defaultHEM)))

	// OnChanged only after SetSelected, which calls it: a theme set while the
	// window is being built would be applied before it exists.
	u.look = widget.NewSelect(themeLabels, nil)
	u.look.SetSelected(themeLabel(u.app.Preferences().StringWithFallback(prefTheme, "system")))
	u.look.OnChanged = func(label string) {
		name := themeName(label)
		u.app.Preferences().SetString(prefTheme, name)
		if th, err := themeFor(name); err == nil {
			u.app.Settings().SetTheme(th)
		}
	}

	u.updateBox = widget.NewCheck("", nil)

	u.advText = widget.NewLabel("")
	u.advText.TextStyle = fyne.TextStyle{Monospace: true}
	u.advText.SizeName = theme.SizeNameCaptionText

	u.win.SetFixedSize(true) // a small dialog: no maximise, no resize
	u.win.Resize(fyne.NewSize(windowWidth, windowHeight))
	if f, ok := u.sess.(*fakeSession); ok {
		u.render(f.snapshot())
	} else {
		u.redraw()
	}
}

// consume is the only writer of interface state. Fyne requires updates to come
// through fyne.Do when they originate off the main goroutine.
func (u *ui) consume() {
	for e := range u.sess.Events() {
		e := e
		fyne.Do(func() { u.heard = true; u.render(e) })
	}
}

// tickCountdown redraws the remaining time once a second. The value comes from
// the session's ExpiresAt and is never computed from a requested duration - see
// the comment on Event.ExpiresAt.
func (u *ui) tickCountdown() {
	for range time.Tick(time.Second) {
		fyne.Do(func() {
			u.checkExpiry(u.latest)
			if u.latest.State == Connected {
				u.redraw()
			}
		})
	}
}

// render takes in what the session says and redraws.
func (u *ui) render(e Event) {
	prev := u.latest
	u.latest = e
	if e.State == Ready {
		u.phone = e.Phone
	}

	// A notice outlives the events around it but not the state it belongs to.
	// Clearing it on the next event carrying none made every notice flash and
	// vanish, since the component reports once a second; never clearing it left
	// "Connecting to ..." sitting in front of a tunnel that had been up for an
	// hour.
	if e.State != prev.State {
		u.message, u.msgBad = "", false
	}
	if e.Notice != "" && e.Notice != prev.Notice {
		u.message, u.msgBad = e.Notice, e.Err != nil
		if u.wait != nil {
			u.wait.say(e.Notice)
		}
	}

	// The selection follows what is there: the profile in use, else the only
	// one, else what was picked if it still exists.
	switch {
	case e.Active != "":
		u.selected = e.Active
	case len(e.Profiles) == 1:
		u.selected = e.Profiles[0].KID
	default:
		if _, ok := e.ProfileByKID(u.selected); !ok {
			u.selected = ""
		}
	}

	// Notifications only where the state changed, and only for the two changes
	// worth interrupting somebody over.
	if e.State != prev.State {
		switch e.State {
		case Connected:
			u.app.SendNotification(fyne.NewNotification(windowTitle, "Connected."))
		case Ended:
			u.app.SendNotification(fyne.NewNotification(windowTitle, "Disconnected."))
		}
	}

	u.checkExpiry(e)
	u.renderTray()
	// The build, not a number of the window's own: this is the line somebody
	// reads out when the component has refused the window, and it has to be the
	// one the component compared against.
	u.advText.SetText(panel(panelColumns(), [][2]string{
		{"version", fmt.Sprint(ipc.Current())},
		{"session", u.sessionKind()},
		{"state", e.State.String()},
		{"hem", dash(e.HEM)},
		{"reach", u.reach(e)},
		{"profiles", u.profilesLine(e)},
		{"peer", dash(e.Peer)},
		{"last handshake", stamp(e.LastHandshake)},
		{"expires", stamp(e.ExpiresAt)},
		{"tray", fmt.Sprint(u.hasTr)},
	}))
	u.redraw()
}

// say puts a line in the footer from the window's own actions.
func (u *ui) say(text string, bad bool) {
	u.message, u.msgBad = text, bad
	u.redraw()
}

// checkExpiry warns once, five minutes before the session ends, and offers to
// renew it: the tunnel does not renew itself, so the end of a session arrives as
// a disconnection in the middle of an afternoon unless somebody is told while
// there is still time to act.
func (u *ui) checkExpiry(e Event) {
	if e.State != Connected || e.ExpiresAt.IsZero() {
		return
	}
	left := time.Until(e.ExpiresAt)
	if left > 0 && left <= warnBefore && !u.warned {
		u.warned = true
		u.app.SendNotification(fyne.NewNotification(windowTitle,
			"The tunnel will disconnect in "+fmtLeft(left)+"."))
		u.askToRenew()
	}
	if left > warnBefore {
		u.warned = false
	}
}

// onConnect is the green button on the main page.
func (u *ui) onConnect() {
	e := u.latest
	kid := u.selected
	if kid == "" && !e.ProfilesHidden {
		u.say("Choose a profile first.", false)
		return
	}
	label := "the profile the module holds"
	if p, ok := e.ProfileByKID(kid); ok {
		label = p.Label
	}
	u.approve("Connect", label, "Connect",
		func(ctx context.Context, pass []byte) error { return u.sess.Connect(ctx, kid, pass) },
		func(err error) {
			if err != nil {
				u.say(humanError(err), !errors.Is(err, errNoProfileChosen))
			}
		})
}

// askToRenew offers another session before this one ends. It asks for an
// approval rather than taking a click, and that is the point rather than an
// inconvenience: a session has an end because an authorised one is a window in
// which anything on this host can use the key through it.
func (u *ui) askToRenew() {
	if u.renewOpen {
		return
	}
	u.renewOpen = true
	u.present()
	u.approve("Stay connected?", "The session is ending - approve another one, the tunnel stays up.", "Renew",
		func(ctx context.Context, pass []byte) error { return u.sess.Renew(ctx, pass) },
		func(err error) {
			u.renewOpen = false
			switch {
			case err == nil:
				u.warned = false
				u.say("Session renewed.", false)
			case errors.Is(err, errCancelled):
				u.say("The session was not renewed; the tunnel closes when it ends.", false)
			default:
				u.say(humanError(err), true)
			}
		})
}

// onDelete removes a locked profile after a confirmation and an approval.
func (u *ui) onDelete(p Profile) {
	var pop *widget.PopUp
	pop = u.modal(theme.DeleteIcon(), "Delete this profile?", []fyne.CanvasObject{
		centred(bold(p.Label)),
		centred(muted("Its identity key is erased from the HEM and cannot be recovered. The servers keep a peer nobody can use.")),
	},
		widget.NewButton("Cancel", func() { pop.Hide() }),
		danger("Delete", func() {
			pop.Hide()
			u.approve("Delete profile", p.Label, "Delete",
				func(ctx context.Context, pass []byte) error { return u.sess.Delete(ctx, p.KID, pass) },
				func(err error) {
					if err != nil && !errors.Is(err, errCancelled) {
						u.say(humanError(err), true)
					}
				})
		}))
	pop.Show()
}

// installCloseIntercept makes the architecture visible at the one moment it
// matters. Closing the window ends the tunnel, because the process holding the
// token is this one; minimising keeps it, where there is a tray to minimise to.
func (u *ui) installCloseIntercept() {
	u.win.SetCloseIntercept(u.askToClose)
}

// onClose is the footer's Close: into the tray where there is one, the tunnel
// staying up; without a tray it is leaving, asked the way the title bar asks.
func (u *ui) onClose() {
	if u.hasTr {
		u.win.Hide()
		return
	}
	u.askToClose()
}

// askToClose is the single place that decides what leaving means, because there
// is more than one way to ask for it and they were not agreeing.
func (u *ui) askToClose() {
	if u.latest.State != Connected {
		u.quit()
		return
	}
	// The question needs a window to be asked in. Reached from the tray the
	// window may be hidden, and a modal drawn on a hidden window is, from the
	// outside, an application that has stopped responding.
	u.present()
	msg := "Closing this window disconnects the tunnel."
	stay := "Stay connected"
	if u.hasTr {
		msg = "Closing this window disconnects the tunnel. It can wait in the tray instead, with the tunnel up."
		stay = "Keep in tray"
	}
	var pop *widget.PopUp
	pop = u.modal(theme.LogoutIcon(), "Disconnect?", []fyne.CanvasObject{centred(muted(msg))},
		widget.NewButton(stay, func() {
			pop.Hide()
			if u.hasTr {
				u.win.Hide()
			}
		}),
		danger("Disconnect", func() { pop.Hide(); u.quit() }))
	pop.Show()
}

// present brings the window back from wherever it went. Show on its own is not
// enough on Windows, where a window put down by the task bar is minimised
// rather than hidden; asking for focus is what raises it.
func (u *ui) present() {
	u.win.Show()
	u.win.RequestFocus()
	u.centre()
}

// centre puts the window in the middle of the screen. With the display asleep
// or none connected Fyne finds no monitor and panics (Encedo Bridge): the
// window then stays where it is.
func (u *ui) centre() {
	defer func() { _ = recover() }()
	u.win.CenterOnScreen()
}

// quit ends the session and the process together: the window is the session,
// and a process that survives it is one holding a credential nobody is
// watching, which is the thing this client exists not to do.
func (u *ui) quit() {
	_ = u.sess.Close()
	u.app.Quit()
}

// installTray records whether a tray exists rather than assuming one. Stock
// GNOME has none, and on such a desktop the gesture that means "keep the
// session" does not exist.
func (u *ui) installTray() {
	desk, ok := u.app.(desktop.App)
	if !ok {
		return
	}
	if !trayAvailable() {
		return
	}
	u.desk = desk
	u.trayMenu = fyne.NewMenu(windowTitle)
	u.hasTr = true
	u.renderTray()
}

// renderTray draws the tray as hem-ssh-agent's: the state (a line that does
// nothing), one action that follows it, the window, Quit. Quit asks the
// window's question, so a live tunnel is never ended from a menu without one;
// it is last and named Quit, which is what keeps the toolkit from adding a
// Quit of its own that would skip the question.
func (u *ui) renderTray() {
	if u.desk == nil {
		return
	}
	e := u.latest
	if i := trayIcon(e.State == Connected); i != u.trayShown {
		u.trayShown = i
		u.desk.SetSystemTrayIcon(i)
	}
	action := u.trayAction(e)
	key := u.stateLine(e)
	if action != nil {
		key += "|" + action.Label
	}
	if key == u.trayKey {
		return
	}
	u.trayKey = key
	state := fyne.NewMenuItem(u.stateLine(e), nil)
	state.Disabled = true
	items := []*fyne.MenuItem{state, fyne.NewMenuItemSeparator()}
	if action != nil {
		items = append(items, action)
	}
	items = append(items, fyne.NewMenuItem("Open window", u.present),
		fyne.NewMenuItemSeparator(), fyne.NewMenuItem("Quit", u.askToClose))
	u.trayMenu.Items = items
	u.desk.SetSystemTrayMenu(u.trayMenu)
}

// trayAction is the tray's one action for the state: Disconnect while
// connected, Connect the chosen profile while ready, nothing otherwise. An
// approval needs the window, so Connect brings it up first.
func (u *ui) trayAction(e Event) *fyne.MenuItem {
	switch {
	case e.State == Connected:
		return fyne.NewMenuItem("Disconnect", func() { _ = u.sess.Disconnect() })
	case e.State != Ready:
		return nil
	case u.selected != "":
		label := "Connect"
		if p, ok := e.ProfileByKID(u.selected); ok {
			label = "Connect " + oneLine(p.Label)
		}
		return fyne.NewMenuItem(label, func() { u.present(); u.onConnect() })
	case e.ProfilesHidden:
		return fyne.NewMenuItem("Connect", func() { u.present(); u.onConnect() })
	}
	return nil
}

// rememberedHEM is what was stored, unless what was stored is the address the
// default used to be. See legacyHEM.
func rememberedHEM(stored string) string {
	if strings.TrimSpace(stored) == legacyHEM {
		return defaultHEM
	}
	return stored
}

// applyHEM remembers the address and points the session at it. Remembered
// because it is set once per machine: asking again every launch would be asking
// somebody to retype a constant.
func (u *ui) applyHEM(url string) {
	url = strings.TrimSpace(url)
	if url == "" {
		url = defaultHEM
		u.hemEntry.SetText(url)
	}
	u.app.Preferences().SetString(prefHEM, url)
	// Only something that has not connected yet can be pointed elsewhere, and
	// both implementations happen to offer it.
	if h, ok := u.sess.(interface{ setHEM(string) }); ok {
		h.setHEM(url)
	}
}

// fmtLeft renders a remaining time the way somebody reads a clock, not the way
// Go prints a duration: "7h 32m", not "7h32m0s".
func fmtLeft(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d >= time.Hour:
		return fmt.Sprintf("%dh %02dm", int(d.Hours()), int(d.Minutes())%60)
	case d >= time.Minute:
		return fmt.Sprintf("%dm %02ds", int(d.Minutes()), int(d.Seconds())%60)
	default:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
}

// ago renders a moment as distance from now, which is how a person reads a
// handshake: "41s ago" answers the question, a timestamp makes them do
// arithmetic first.
func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return fmtLeft(time.Since(t)) + " ago"
}

func human(n uint64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KiB", float64(n)/1024)
	default:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1024*1024))
	}
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format("15:04:05")
}

// panelLabel is the width of the advanced panel's name column: "last handshake"
// and a space.
const panelLabel = 15

// panelColumns is how many characters of value fit beside the name column
// before the panel is wider than the window.
//
// Measured rather than written down, and the reason is the screenshot that
// prompted it: the window is fixed at windowWidth, but a label's minimum is its
// longest line, and a fixed-size window gives way to its content rather than
// clipping it. One dial error - "GET https://my.ence.do/api/system/version: Get
// ..." - took the window to two thousand pixels, and the stand-in's own session
// line was already seventy past the edge.
func panelColumns() int {
	glyph := fyne.MeasureText("0000000000", theme.TextSize(), fyne.TextStyle{Monospace: true}).Width / 10
	// The content's padding and the label's own, both sides.
	room := float32(windowWidth) - 2*theme.Padding() - 2*theme.InnerPadding()
	return int(room/glyph) - panelLabel - 1
}

// panel draws the advanced panel's rows, folding a value that does not fit onto
// lines of its own under the value column, so the names stay a column.
func panel(cols int, rows [][2]string) string {
	var b strings.Builder
	for i, r := range rows {
		if i > 0 {
			b.WriteByte('\n')
		}
		for j, line := range fold(r[1], cols) {
			if j > 0 {
				b.WriteByte('\n')
			}
			name := ""
			if j == 0 {
				name = r[0]
			}
			fmt.Fprintf(&b, "%-*s%s", panelLabel, name, line)
		}
	}
	return b.String()
}

// fold breaks s into lines of at most cols characters, at a space where there
// is one and mid-word where there is not - a URL has none.
func fold(s string, cols int) []string {
	if cols < 1 {
		cols = 1
	}
	var out []string
	rs := []rune(s)
	for len(rs) > cols {
		cut := cols
		for k := cols; k > cols/2; k-- {
			if rs[k] == ' ' {
				cut = k
				break
			}
		}
		out = append(out, strings.TrimRight(string(rs[:cut]), " "))
		rs = []rune(strings.TrimLeft(string(rs[cut:]), " "))
	}
	return append(out, string(rs))
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// humanError is what the window says instead of what the error says.
//
// The command line prints the error as it came, and should: somebody at a
// terminal is debugging, and "authorizing keymgmt:get: auth failed: invalid
// credentials" names the scope, the call and the device's own words. In a window
// it is four pieces of jargon in front of somebody who mistyped a passphrase,
// and none of the four changes what they do next.
//
// So the kind is translated and the text is dropped, for the two kinds where the
// person can act and the wording is the SDK's rather than ours. A refused
// credential and an unreachable device are the whole of what a connect attempt
// does wrong from a window; everything else - a configuration that does not
// authenticate, a module holding no identity - this repository already words
// itself, and passing those through keeps the sentence somebody wrote for the
// occasion.
func humanError(err error) string {
	// Before the switch, because this one is not a kind of failure: it is the
	// answer "not now" to a question the window asked.
	if errors.Is(err, errNoProfileChosen) {
		return "No profile chosen. Connect again to pick one."
	}
	// The phone's own answers. Without this a declined push would be met with
	// "that passphrase was not accepted", about a passphrase nobody typed.
	var phone viaPhone
	if errors.As(err, &phone) {
		var he *hem.HemError
		switch {
		case errors.Is(err, session.ErrNoPhone):
			return "No Authenticator app is paired with this module - type the passphrase instead."
		case errors.As(err, &he) && he.Code == "denied":
			return "The request was declined on the phone."
		case errors.As(err, &he) && he.Code == "timeout":
			return "The phone did not answer in time - try again."
		case session.KindOf(err) == session.KindAuth:
			return "The approval on the phone was not accepted - try again, or type the passphrase."
		}
	}
	switch session.KindOf(err) {
	case session.KindAuth:
		return "That passphrase was not accepted - check it and try again."
	case session.KindNetwork:
		return "The module did not answer. Check that it is plugged in."
	default:
		return err.Error()
	}
}

// reach says why the device did not answer, for the advanced panel.
//
// "no module" is four facts wearing one word - nothing plugged in, no route to
// it, a name that does not resolve, a certificate the system will not accept -
// and on Windows they are especially easy to confuse, because the adapter, the
// name and the certificate store are all different from the machine this was
// written on. The main screen keeps its one friendly sentence; this line is for
// the person who has opened the panel because that sentence was not true.
// sessionKind names what is behind the window, because the two look alike and
// only one of them is a VPN. -live is opt-in, so the stand-in is what a person
// gets by double-clicking, and it was mistaken for the real thing.
func (u *ui) sessionKind() string {
	if u.faked {
		return "stand-in - nothing here reaches a device"
	}
	return "live"
}

func (u *ui) reach(e Event) string {
	switch {
	case e.Reach != "":
		return e.Reach
	case !u.heard:
		// Nothing has arrived from the session at all. The presence check runs
		// every three seconds, so this is either the first second of the
		// window's life or something is wrong upstream of the check.
		return "waiting for the first report"
	case e.State == NoModule:
		// The session said the device is absent and gave no reason, which the
		// presence check cannot do: every failure it reports carries the error
		// it got. Saying so plainly beats a placeholder that reads like a
		// normal state.
		return "reported absent with no reason - that is a bug, please report it"
	default:
		return "answering"
	}
}

// addrs draws the interface's addresses in one row. Every configuration written
// so far has one, so the row is built for that and does not lie when there are
// more: the second and later are counted rather than listed, because a row that
// grows with the configuration is a row that eventually overruns the window.
func addrs(list []string) string {
	switch len(list) {
	case 0:
		return "-"
	case 1:
		return list[0]
	default:
		return fmt.Sprintf("%s  +%d more", list[0], len(list)-1)
	}
}

// onFake runs something only the scripted stand-in can do.
//
// The debug panel drives states that are awkward to reach on real hardware - a
// module pulled out, a peer going quiet, a token running out - which is the
// point of having a stand-in at all. Against a real appliance those buttons have
// nothing to do, and doing nothing quietly is better than offering a control
// that would have to lie about what it did.
func (u *ui) onFake(fn func(*fakeSession)) {
	if f, ok := u.sess.(*fakeSession); ok {
		fn(f)
	}
}
