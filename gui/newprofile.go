package main

// New VPN profile: one page for both ways in. Importing a .conf file fills it
// from the file, so it is the summary of what will be written, checked before
// anything reaches the module; adding a tunnel by hand starts it empty. Names
// in the toolkit's own face, values - addresses, keys, endpoints - monospaced,
// as the profile rows show them.

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/encedo/encedo-wg-hsm/internal/provision"
	"github.com/encedo/encedo-wg-hsm/internal/wgconf"
)

// The two kinds, as the radio offers them.
const (
	kindLocked   = "Locked - nobody can change it"
	kindEditable = "Editable - peers can be changed later"
)

type newForm struct {
	name, addrs, dns, mtu      *widget.Entry
	pub, endpoint, allowed, ka *widget.Entry
	kind                       *widget.RadioGroup
	from                       string // the file it came from, "" by hand
	hadPrivateKey              bool
}

func valueEntry(text, hint string) *widget.Entry {
	e := widget.NewEntry()
	e.TextStyle = fyne.TextStyle{Monospace: true}
	e.SetPlaceHolder(hint)
	e.SetText(text)
	return e
}

func joinPrefixes(ps []netip.Prefix) string {
	var s []string
	for _, p := range ps {
		s = append(s, p.String())
	}
	return strings.Join(s, ", ")
}

// openNewProfile shows the page, filled from c when there is one.
func (u *ui) openNewProfile(c *wgconf.Conf, file string) {
	f := &newForm{from: file}
	if c == nil {
		c = &wgconf.Conf{}
	} else {
		f.hadPrivateKey = c.HadPrivateKey
	}
	name := ""
	if file != "" {
		name = peerNameFrom(file)
	}
	f.name = widget.NewEntry()
	f.name.SetText(name)
	f.name.SetPlaceHolder("e.g. Head office")
	var dns []string
	for _, d := range c.DNS {
		dns = append(dns, d.String())
	}
	mtu := ""
	if c.MTU != 0 {
		mtu = strconv.Itoa(c.MTU)
	}
	ka := ""
	if c.PeerKeepalive != 0 {
		ka = strconv.Itoa(c.PeerKeepalive)
	}
	f.addrs = valueEntry(joinPrefixes(c.Addresses), "10.0.0.7/32")
	f.dns = valueEntry(strings.Join(dns, ", "), "optional")
	f.mtu = valueEntry(mtu, "1420")
	f.pub = valueEntry(c.PeerPubKey, "the server's public key, base64")
	f.endpoint = valueEntry(c.PeerEndpoint, "vpn.example.com:51820")
	f.allowed = valueEntry(joinPrefixes(c.PeerAllowed), "10.0.0.0/24, or 0.0.0.0/0 for all")
	f.ka = valueEntry(ka, "seconds, optional")
	f.kind = widget.NewRadioGroup([]string{kindLocked, kindEditable}, nil)
	f.kind.Required = true
	f.kind.SetSelected(kindLocked)

	u.form = f
	u.page = pageNew
	u.message, u.msgBad = "", false
	u.setPage(u.newProfilePage())
	u.win.Canvas().Focus(f.name)
}

func (u *ui) closeNewProfile() {
	u.form = nil
	u.page = pageMain
	u.message, u.msgBad = "", false
	u.redraw()
}

func (u *ui) newProfilePage() fyne.CanvasObject {
	f := u.form
	sub := "Added by hand."
	if f.from != "" {
		sub = "From " + f.from + " - check it before it is written."
		if f.hadPrivateKey {
			sub = "From " + f.from + " - its private key is not imported."
		}
	}
	row := func(label string, in fyne.CanvasObject) []fyne.CanvasObject {
		return []fyne.CanvasObject{bold(label), in}
	}
	var cells []fyne.CanvasObject
	for _, r := range [][]fyne.CanvasObject{
		row("Name", f.name),
		row("Address", f.addrs),
		row("DNS", f.dns),
		row("MTU", f.mtu),
	} {
		cells = append(cells, r...)
	}
	peer := []fyne.CanvasObject{}
	for _, r := range [][]fyne.CanvasObject{
		row("Public key", f.pub),
		row("Endpoint", f.endpoint),
		row("Allowed IPs", f.allowed),
		row("Keepalive", f.ka),
	} {
		peer = append(peer, r...)
	}
	body := vbox(
		heading("New VPN profile"),
		mutedLine(sub),
		container.New(layout.NewFormLayout(), cells...),
		widget.NewSeparator(),
		bold("Server"),
		container.New(layout.NewFormLayout(), peer...),
		widget.NewSeparator(),
		f.kind,
		u.kindHint(),
	)
	save := primary("Save", u.onSaveProfile)
	return frame(container.NewVScroll(body), u.footer(nil, widget.NewButton("Cancel", u.closeNewProfile), save))
}

func (u *ui) kindHint() fyne.CanvasObject {
	l := muted("Locked: the HEM keeps it read-only for the life of the key, and an attestation shows it. " +
		"Editable: peers can be changed later, the key stays the same.")
	l.SizeName = theme.SizeNameCaptionText
	return l
}

// params turns the page into what provisioning writes, through the same peer
// specification parser the command line uses, so the rules are one set.
func (f *newForm) params() (provision.Params, error) {
	name := strings.TrimSpace(f.name.Text)
	if err := validPeerName(name); err != nil {
		return provision.Params{}, err
	}
	addrs, err := prefixList(f.addrs.Text, "address")
	if err != nil {
		return provision.Params{}, err
	}
	var dns []netip.Addr
	for _, s := range splitList(f.dns.Text) {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return provision.Params{}, fmt.Errorf("DNS %q is not an address", s)
		}
		dns = append(dns, a)
	}
	mtu := 0
	if s := strings.TrimSpace(f.mtu.Text); s != "" {
		if mtu, err = strconv.Atoi(s); err != nil {
			return provision.Params{}, fmt.Errorf("MTU %q is not a number", s)
		}
	}
	fields := []string{"label=" + name, "pubkey=" + strings.TrimSpace(f.pub.Text)}
	if e := strings.TrimSpace(f.endpoint.Text); e != "" {
		fields = append(fields, "endpoint="+e)
	}
	for _, s := range splitList(f.allowed.Text) {
		fields = append(fields, "allowed-ips="+s)
	}
	if s := strings.TrimSpace(f.ka.Text); s != "" {
		fields = append(fields, "keepalive="+s)
	}
	peer, err := provision.ParsePeerSpec(strings.Join(fields, ","))
	if err != nil {
		return provision.Params{}, err
	}
	p := provision.Params{
		Addrs: addrs, DNS: dns, MTU: mtu, Label: name,
		Peers:    []provision.PeerSpec{peer},
		Editable: f.kind.Selected == kindEditable,
	}
	return p, p.Validate()
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' })
}

// prefixList reads addresses with or without a prefix length; a bare address
// is the one host.
func prefixList(s, what string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range splitList(s) {
		if p, err := netip.ParsePrefix(item); err == nil {
			out = append(out, p)
			continue
		}
		a, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("%s %q is not an address", what, item)
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the profile needs an address")
	}
	return out, nil
}

func (u *ui) onSaveProfile() {
	f := u.form
	if f == nil {
		return
	}
	p, err := f.params()
	if err != nil {
		u.message, u.msgBad = humanError(err), true
		u.setPage(u.newProfilePage())
		return
	}
	u.approve("Save the profile", p.Label, "Save",
		func(ctx context.Context, pass []byte) error {
			res, err := u.sess.Import(ctx, pass, p)
			if err == nil {
				fyne.Do(func() { u.closeNewProfile(); u.showHandoff(res) })
			}
			return err
		},
		func(err error) {
			if err == nil || u.page != pageNew {
				return
			}
			if !isCancelled(err) {
				u.message, u.msgBad = humanError(err), true
			}
			u.setPage(u.newProfilePage())
		})
}

// showHandoff is the last step: the one line the server has to change, and a
// button that copies it - retyping a public key is the one mistake in the
// whole flow that nothing reports.
func (u *ui) showHandoff(res provision.Result) {
	key := res.Server.PublicKey
	text := widget.NewLabel(key)
	text.TextStyle = fyne.TextStyle{Monospace: true}
	text.Wrapping = fyne.TextWrapBreak
	text.Alignment = fyne.TextAlignCenter
	text.Selectable = true
	var pop *widget.PopUp
	copyBtn := widget.NewButton("Copy", nil)
	copyBtn.OnTapped = func() {
		u.win.Clipboard().SetContent(key)
		copyBtn.SetText("Copied")
	}
	pop = u.modal(lockIcon, "Tell the server", []fyne.CanvasObject{
		centred(muted("On the server, this peer's PublicKey becomes:")),
		text,
		centred(muted("Nothing else in its entry changes. The tunnel connects once the server has it.")),
	}, copyBtn, primary("Done", func() { pop.Hide() }))
	pop.Show()
}
