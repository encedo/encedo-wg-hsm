package main

// The window's pages, in the style of hem-ssh-agent and Encedo Bridge (owner,
// 2026-12-31): a heading with the state's icon, the host in grey under it, a
// card with the list - VPN profiles here, where the agent lists keys - and a
// footer with Settings and About as icons on the left, the message in the
// middle and the buttons on the right, one green and last.

import (
	"fmt"
	"image/color"
	"net/url"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/encedo/encedo-wg-hsm/internal/ipc"
)

// The window: one size in every state, and the margin around what it holds.
// TestPagesFitTheWindow checks every page against it with the longest message,
// and TestFormsNeedNoScrolling that the New VPN profile page and the settings
// show all of themselves: 660 rather than hem-ssh-agent's 520, which left the
// profile page a scroll bar (owner, 2026-12-31).
const (
	windowWidth  = 460 * uiScale
	windowHeight = 660 * uiScale
	margin       = 12 * uiScale
)

type page int

const (
	pageMain page = iota
	pageSettings
	pageNew
)

// redraw draws the current page. Settings is drawn once when opened and left
// alone after, so a field being typed in keeps its focus while the session
// reports once a second; its diagnostics label updates in place.
func (u *ui) redraw() {
	if u.win == nil {
		return
	}
	if u.page != pageMain {
		return
	}
	u.setPage(u.mainPage())
}

func (u *ui) setPage(c fyne.CanvasObject) {
	u.win.SetContent(container.New(layout.NewCustomPaddedLayout(margin, margin, margin, margin), c))
}

func (u *ui) openSettings() {
	u.page = pageSettings
	u.hemEntry.SetText(rememberedHEM(u.app.Preferences().StringWithFallback(prefHEM, defaultHEM)))
	u.updateBox.SetChecked(u.wantsUpdates())
	u.setPage(u.settingsPage())
}

func (u *ui) closeSettings() {
	u.page = pageMain
	u.redraw()
}

// --- helpers ---

// frame: a page - its content on top, its buttons at the bottom.
func frame(body fyne.CanvasObject, footer fyne.CanvasObject) fyne.CanvasObject {
	return container.NewBorder(nil, vbox(widget.NewSeparator(), gap(margin-theme.Padding()), footer), nil, nil, body)
}

// heading is one line: a heading that wraps inside the top of a border is
// measured as one line and its second runs into what is below it.
func heading(s string) *widget.Label {
	l := widget.NewLabelWithStyle(s, fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	l.SizeName = theme.SizeNameSubHeadingText
	l.Truncation = fyne.TextTruncateEllipsis
	return l
}

func bold(s string) *widget.Label {
	return widget.NewLabelWithStyle(s, fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
}

func muted(s string) *widget.Label {
	l := widget.NewLabel(s)
	l.Wrapping = fyne.TextWrapWord
	l.Importance = widget.LowImportance
	return l
}

// mutedLine is muted text kept to one line, for above a list.
func mutedLine(s string) *widget.Label {
	l := widget.NewLabel(s)
	l.Truncation = fyne.TextTruncateEllipsis
	l.Importance = widget.LowImportance
	return l
}

func primary(s string, f func()) *widget.Button {
	b := widget.NewButton(s, f)
	b.Importance = widget.HighImportance
	return b
}

func danger(s string, f func()) *widget.Button {
	b := widget.NewButton(s, f)
	b.Importance = widget.DangerImportance
	return b
}

func centred(l *widget.Label) *widget.Label {
	l.Alignment = fyne.TextAlignCenter
	return l
}

func gap(h float32) fyne.CanvasObject {
	r := canvas.NewRectangle(color.Transparent)
	r.SetMinSize(fyne.NewSize(0, h))
	return r
}

func vbox(objs ...fyne.CanvasObject) *fyne.Container {
	var keep []fyne.CanvasObject
	for _, o := range objs {
		if o != nil {
			keep = append(keep, o)
		}
	}
	return container.NewVBox(keep...)
}

// centerV: o at its own height, in the middle of the row.
func centerV(o fyne.CanvasObject) fyne.CanvasObject {
	if o == nil {
		return nil
	}
	return container.NewVBox(layout.NewSpacer(), o, layout.NewSpacer())
}

func host(u string) string {
	h := strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	return strings.TrimSuffix(h, "/")
}

// footer: the buttons on the right, the main one last; on the left lead and the
// message - one line beside the buttons when it fits there, otherwise a line of
// its own above them, longer still an ellipsis, so a message never makes the
// page taller than the window.
func (u *ui) footer(lead fyne.CanvasObject, bs ...fyne.CanvasObject) fyne.CanvasObject {
	right := container.NewHBox(bs...)
	if u.message == "" {
		return container.NewBorder(nil, nil, centerV(lead), centerV(right), nil)
	}
	l := widget.NewLabel(u.message)
	l.Truncation = fyne.TextTruncateEllipsis
	if u.msgBad {
		l.Importance = widget.DangerImportance
	}
	room := float32(windowWidth) - 2*margin - 2*theme.Padding() - right.MinSize().Width - theme.Padding()
	if lead != nil {
		room -= lead.MinSize().Width + theme.Padding()
	}
	if fyne.MeasureText(u.message, theme.TextSize(), fyne.TextStyle{}).Width+2*theme.InnerPadding() <= room {
		return container.NewBorder(nil, nil, centerV(lead), centerV(right), l)
	}
	return container.NewVBox(l, container.NewBorder(nil, nil, centerV(lead), centerV(right), nil))
}

// --- the main page ---

// stateLine is the heading: where the tunnel stands, and with which profile.
func (u *ui) stateLine(e Event) string {
	name := "the profile"
	if p, ok := e.ProfileByKID(e.Active); ok {
		name = p.Label
	}
	var s string
	switch e.State {
	case NoModule:
		s = "Plug in your HEM"
	case Ready:
		s = "Not connected"
	case Connecting:
		s = "Connecting to " + name + "..."
	case Connected:
		s = "Connected to " + name
	case Disconnecting:
		s = "Disconnecting..."
	default:
		s = "Closed"
	}
	// Said on the line that is read: the heading is where somebody looks to
	// learn whether they are protected, so it is where a stand-in admits it.
	if u.faked {
		s += " (stand-in)"
	}
	return s
}

func stateIcon(s State) fyne.Resource {
	switch s {
	case Connected:
		return theme.NewSuccessThemedResource(theme.ConfirmIcon())
	case Connecting, Disconnecting:
		return theme.NewPrimaryThemedResource(theme.HistoryIcon())
	case Ready:
		return theme.NewThemedResource(theme.RadioButtonIcon())
	}
	return theme.NewWarningThemedResource(theme.WarningIcon())
}

// subLine is the grey line under the heading: the HEM, and while connected how
// long the session has left.
func (u *ui) subLine(e Event) string {
	h := host(e.HEM)
	if h == "" {
		h = host(rememberedHEM(u.app.Preferences().StringWithFallback(prefHEM, defaultHEM)))
	}
	switch e.State {
	case NoModule:
		return "Looking for it at " + h
	case Connected:
		if !e.ExpiresAt.IsZero() {
			return h + "  -  session ends in " + fmtLeft(time.Until(e.ExpiresAt))
		}
	}
	return h
}

func (u *ui) mainPage() fyne.CanvasObject {
	e := u.latest
	head := container.NewBorder(nil, nil, widget.NewIcon(stateIcon(e.State)), nil, heading(u.stateLine(e)))
	body := vbox(head, mutedLine(u.subLine(e)))
	if l := u.newerLink(fyne.TextAlignLeading); l != nil {
		body.Add(l)
	}

	ready := e.State == Ready
	switch {
	case e.State == NoModule:
	case e.ProfilesHidden && len(e.Profiles) == 0:
		body.Add(muted("This HEM lists its profiles only after sign-in. Connect, and choose one if it holds several."))
	case len(e.Profiles) == 0:
		if u.message == "" && ready {
			u.message, u.msgBad = "No VPN profile in the HEM yet.", false
		}
	default:
		if ready && u.selected == "" && u.message == "" {
			u.message, u.msgBad = "Choose a profile to connect.", false
		}
		rows := container.NewVBox()
		for i, p := range e.Profiles {
			if i > 0 {
				rows.Add(widget.NewSeparator())
			}
			rows.Add(u.profileRow(p, e))
		}
		body.Add(widget.NewCard("", "", rows))
	}
	if e.State != NoModule {
		add := widget.NewButtonWithIcon("New profile...", theme.ContentAddIcon(), func() { u.openNewProfile(nil, "") })
		imp := widget.NewButtonWithIcon("Import a .conf file...", theme.FolderOpenIcon(), u.onImport)
		for _, b := range []*widget.Button{add, imp} {
			b.Importance = widget.LowImportance
			b.Alignment = widget.ButtonAlignLeading
			if !ready {
				b.Disable()
			}
		}
		body.Add(container.NewHBox(add, imp))
	}

	settings := widget.NewButtonWithIcon("", theme.SettingsIcon(), u.openSettings)
	about := widget.NewButtonWithIcon("", theme.InfoIcon(), u.about)
	bs := []fyne.CanvasObject{widget.NewButton("Close", u.onClose)}
	switch e.State {
	case Connected:
		bs = append(bs, primary("Disconnect", func() { _ = u.sess.Disconnect() }))
	default:
		b := primary("Connect", u.onConnect)
		if !ready || (u.selected == "" && !e.ProfilesHidden) {
			b.Disable()
		}
		bs = append(bs, b)
	}
	return frame(container.NewVScroll(body), u.footer(container.NewHBox(settings, about), bs...))
}

// profileRow is one profile: a mark for the chosen one, its name, what it
// claims for addresses (or the live counters while it is connected), and a
// menu. Tapping the row chooses it.
func (u *ui) profileRow(p Profile, e Event) fyne.CanvasObject {
	active := p.KID == e.Active && e.State != Ready
	var mark fyne.Resource = theme.NewThemedResource(theme.RadioButtonIcon())
	if p.KID == u.selected {
		mark = theme.NewPrimaryThemedResource(theme.RadioButtonCheckedIcon())
	}
	name := bold(oneLine(p.Label))
	name.Truncation = fyne.TextTruncateEllipsis
	detail := strings.Join(p.Addrs, ", ")
	if detail == "" {
		detail = "unreadable record"
	}
	if !p.Locked {
		detail += "  -  editable"
	}
	if active && e.State == Connected {
		detail = fmt.Sprintf("%s in, %s out  -  handshake %s", human(e.Rx), human(e.Tx), ago(e.LastHandshake))
	}
	sub := widget.NewLabel(detail)
	sub.TextStyle = fyne.TextStyle{Monospace: true}
	sub.SizeName = theme.SizeNameCaptionText
	sub.Importance = widget.LowImportance
	sub.Truncation = fyne.TextTruncateEllipsis
	text := container.New(layout.NewCustomPaddedVBoxLayout(-theme.Padding()*2), name, sub)

	more := widget.NewButtonWithIcon("", theme.MoreVerticalIcon(), nil)
	more.Importance = widget.LowImportance
	more.OnTapped = func() {
		var items []*fyne.MenuItem
		switch {
		case active && e.State == Connected:
			items = append(items, fyne.NewMenuItem("Disconnect", func() { _ = u.sess.Disconnect() }))
		case e.State == Ready:
			items = append(items, fyne.NewMenuItem("Connect", func() { u.selected = p.KID; u.onConnect() }))
		}
		items = append(items, fyne.NewMenuItem("Copy key id", func() {
			u.win.Clipboard().SetContent(p.KID)
			u.say("Key id copied.", false)
		}))
		if p.Locked && !active && e.State == Ready {
			items = append(items, fyne.NewMenuItemSeparator(),
				fyne.NewMenuItem("Delete...", func() { u.onDelete(p) }))
		}
		widget.ShowPopUpMenuAtRelativePosition(fyne.NewMenu("", items...), u.win.Canvas(),
			fyne.NewPos(0, more.Size().Height), more)
	}

	pick := widget.NewButton("", func() {
		if e.State == Ready {
			u.selected = p.KID
			u.redraw()
		}
	})
	pick.Importance = widget.LowImportance
	row := container.NewBorder(nil, nil, centerV(widget.NewIcon(mark)), centerV(more), text)
	return container.NewStack(pick, row)
}

// oneLine keeps a label to its first line: a label is the device's text.
func oneLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	if s == "" {
		return "(unnamed)"
	}
	return s
}

// --- Settings ---

func (u *ui) settingsPage() fyne.CanvasObject {
	hint := muted("Where the HEM answers. A personal one is at " + defaultHEM + "; an enterprise one is wherever its administrator put it.")
	hint.SizeName = theme.SizeNameCaptionText
	updHint := muted("Ask GitHub once a day and tell me. Nothing is installed by itself.")
	updHint.SizeName = theme.SizeNameCaptionText
	fields := container.New(layout.NewFormLayout(),
		bold("HEM address"), container.New(layout.NewCustomPaddedVBoxLayout(-theme.Padding()), u.hemEntry, hint),
		bold("Appearance"), u.look,
		bold("New versions"), container.New(layout.NewCustomPaddedVBoxLayout(-theme.Padding()), u.updateBox, updHint),
	)
	diag := vbox(bold("Diagnostics"), u.advText)
	if u.faked {
		diag.Add(container.NewGridWithColumns(2,
			widget.NewButton("Module in", func() { u.onFake(func(f *fakeSession) { f.setModulePresent(true) }) }),
			widget.NewButton("Module out", func() { u.onFake(func(f *fakeSession) { f.setModulePresent(false) }) }),
			widget.NewButton("Peer fails", func() { u.onFake(func(f *fakeSession) { f.triggerFailover() }) }),
			widget.NewButton("Expire now", func() { u.onFake(func(f *fakeSession) { f.expireNow() }) }),
		))
	}
	body := vbox(heading("Settings"), fields, gap(theme.Padding()), widget.NewSeparator(), diag)
	save := primary("Save", func() {
		u.applyHEM(u.hemEntry.Text)
		if u.updateBox.Checked != u.wantsUpdates() {
			u.setUpdates(u.updateBox.Checked)
		}
		u.closeSettings()
	})
	cancel := widget.NewButton("Cancel", u.closeSettings)
	return frame(container.NewVScroll(body), u.footer(nil, cancel, save))
}

// --- About ---

// projectURL is where the commit in About links to.
var projectURL = &url.URL{Scheme: "https", Host: "github.com", Path: "/encedo/encedo-wg-hsm"}

// about says what this program is: its version, the commit it was built from
// and who makes it, as hem-ssh-agent and Encedo Bridge do. The only place the
// version is shown, with a link to a newer one when Settings asks for that.
func (u *ui) about() {
	release := ipc.Current().Release
	number, commit, _ := strings.Cut(release, "+")
	if number == "" {
		number = "unstamped"
	}
	if commit == "" {
		commit = "unknown"
	}
	commitURL := *projectURL
	if commit != "unknown" {
		commitURL.Path += "/commit/" + strings.TrimSuffix(commit, "-dirty")
	}
	body := []fyne.CanvasObject{centred(widget.NewLabel("Version " + number))}
	if l := u.newerLink(fyne.TextAlignCenter); l != nil {
		body = append(body, l)
	}
	body = append(body,
		widget.NewHyperlinkWithStyle("Commit "+commit, &commitURL, fyne.TextAlignCenter, fyne.TextStyle{}),
		centred(widget.NewLabel("RKV sp. z o.o.")),
		widget.NewHyperlinkWithStyle("rkv.pl", &url.URL{Scheme: "https", Host: "rkv.pl"}, fyne.TextAlignCenter, fyne.TextStyle{}))
	var pop *widget.PopUp
	pop = u.modal(lockIcon, windowTitle, body, widget.NewButton("Close", func() { pop.Hide() }))
	pop.Show()
}

// profilesLine is the diagnostics' account of the list.
func (u *ui) profilesLine(e Event) string {
	switch {
	case e.ProfilesHidden:
		return "listed only after sign-in"
	case len(e.Profiles) == 0:
		return "none"
	}
	locked := 0
	for _, p := range e.Profiles {
		if p.Locked {
			locked++
		}
	}
	return fmt.Sprintf("%d (%d locked)", len(e.Profiles), locked)
}
