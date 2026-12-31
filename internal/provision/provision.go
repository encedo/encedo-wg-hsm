// Package provision writes a complete WireGuard configuration into the module:
// a VPN profile, the whole configuration in a new identity key's own descr -
// locked (read-only for the life of the key, locked.go) or editable (under a
// MAC the device computes, editable.go). Nothing reaches disk.
//
// It was inside the command until the window needed it. `cmdProvision`
// interleaved flag parsing, validation and device work in one function and
// returned its result through fmt.Println, so nothing but os.Args could drive
// it - which meant the window could offer to import a configuration only by
// re-implementing what the command already did correctly, against a device
// nobody can unit-test. The split is Params in, Result out, progress through a
// callback, and refusals as errors carrying a kind rather than an exit code.
//
// What it deliberately does not do is decide anything. Which addresses, which
// peers, which kind of profile, where the pre-shared key comes from - all settled by
// the caller, because a command line and a window ask those questions in
// entirely different ways and neither should be the one this package assumes.
package provision

import (
	"context"
	"encoding/base64"
	"net/netip"

	hem "github.com/encedo/hem-sdk-go"

	"github.com/encedo/encedo-wg-hsm/internal/handoff"
	"github.com/encedo/encedo-wg-hsm/internal/session"
)

// Params is a configuration to write, already validated as far as it can be
// without a device. Validate reports what is wrong; Run assumes it passed.
type Params struct {
	Addrs      []netip.Prefix
	DNS        []netip.Addr
	MTU        int
	ListenPort int
	Label      string
	Peers      []PeerSpec

	// KID reuses an existing Curve25519 key of mode ECDH_RAW for an editable
	// profile instead of creating one. Empty means create, which is the
	// ordinary case; a locked profile always creates.
	KID string

	// PSK is the raw pre-shared key, or nil for none. The caller owns it and
	// is the one that zeroes it; this package only wraps it, once per peer.
	PSK []byte

	// PSKGenerated says the caller made this key up rather than being given
	// it, which is the only case where the far end has to be told what it is.
	// It changes nothing about how the key is stored - only what Result says.
	PSKGenerated bool

	// The kind of profile. The default is a locked profile in the identity
	// key's own read-only description (locked.go, firmware 1.4.0). Editable
	// writes the same record on a key without DESCR_RO, with a MAC and
	// optionally a pre-shared key, which `wg-hem peer` can change
	// (editable.go).
	Editable bool
}

// Expect is what a run with these parameters will ask the device for, so that
// one approval can cover it (session.Device.Expect). keymgmt:del is left out on
// purpose: it is asked for only to remove an identity key this run created and
// could not finish, and a token that can delete keys should not exist on the
// chance of that.
//
// A new identity key's own keymgmt:use:<kid> cannot be in it, since the KID is
// the device's answer to keymgmt:gen; for an editable profile that is the
// second approval.
func Expect(p Params) []string {
	switch {
	case p.Editable && p.KID != "":
		return []string{"keymgmt:use:" + p.KID, "keymgmt:get", "keymgmt:upd", "keymgmt:search"}
	case p.Editable:
		return []string{"keymgmt:gen", "keymgmt:upd", "keymgmt:search"}
	}
	// A locked profile is one create; the read-back is a search.
	return []string{"keymgmt:gen", "keymgmt:search"}
}

// Result is what a caller has to do something with afterwards: hand the public
// key to whoever runs the server, and show the pre-shared key once if there is
// one to show.
type Result struct {
	IfKID     string
	PublicKey string // base64
	PeerCount int

	// PSK is base64 and set only when Params.PSKGenerated was. The stored copy
	// is wrapped inside the device and cannot be read back, so this is the only
	// time it can be shown.
	PSK string

	// Server is the entry an administrator has to add at the far end.
	Server handoff.Peer

	// Locked says the configuration went in as a locked profile.
	Locked bool
}

// Validate reports what is wrong with a set of parameters before any of it
// reaches a device.
//
// Separate from Run and exported, because a window wants to say "this is what
// would be written" while somebody is still looking at a file, and asking for a
// passphrase first to find out the MTU is out of range is the wrong order.
func (p Params) Validate() error {
	if len(p.Addrs) == 0 {
		return session.Fail(session.KindUsage, "at least one address is required")
	}
	if len(p.Peers) == 0 {
		return session.Fail(session.KindUsage, "at least one peer is required")
	}
	if p.MTU < 0 || p.MTU > 65535 || p.ListenPort < 0 || p.ListenPort > 65535 {
		return session.Fail(session.KindUsage, "MTU or listen port out of range")
	}
	seen := map[string]bool{}
	for i, peer := range p.Peers {
		fp := string(peer.PubKey)
		if seen[fp] {
			return session.Fail(session.KindUsage, "peer #%d: duplicate public key", i+1)
		}
		seen[fp] = true
	}
	if p.Editable {
		return p.validateEditable()
	}
	return p.validateLocked()
}

// Cleanup is what a failed run left behind, so a caller can say so in its own
// words rather than being handed a sentence written for a terminal.
//
// A key this run created, which no profile yet names, is litter only this run
// can identify: `wipe` searches by the profile prefix and a bare key carries
// none. So Run takes it back out, and reports here whether it managed to.
type Cleanup struct {
	// IdentityKID is the key the run created, when there is one worth naming -
	// either because it could not be removed, or because a re-run could reuse it.
	IdentityKID string

	// IdentityRemoved says the created key went back out cleanly.
	IdentityRemoved bool

	// RemovalErr is why it did not, when it did not.
	RemovalErr error
}

// Run writes the configuration. notify receives progress in whole sentences and
// may be nil.
//
// On failure it reports through cleanup what state the device was left in,
// alongside the error. The rollback is narrow on purpose: a key named with
// --kid belongs to the caller, and once a profile is written it may already be
// a working configuration, so a failure after that point is not licence to
// delete anything.
func Run(ctx context.Context, client *hem.Client, auth *session.Auth, p Params, notify func(string)) (res Result, cleanup Cleanup, err error) {
	if notify == nil {
		notify = func(string) {}
	}
	if err := p.Validate(); err != nil {
		return Result{}, Cleanup{}, err
	}
	if p.Editable {
		return runEditable(ctx, client, auth, p, notify)
	}
	return runLocked(ctx, client, auth, p, notify)
}

// result is what both kinds report once written.
func (p Params) result(kid string, pub []byte) Result {
	res := Result{
		IfKID:     kid,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		PeerCount: len(p.Peers),
	}
	res.Server = handoff.Peer{PublicKey: res.PublicKey, Addresses: p.Addrs, Label: p.Label}
	if p.PSKGenerated {
		res.PSK = base64.StdEncoding.EncodeToString(p.PSK)
		res.Server.PresharedKey = res.PSK
	}
	return res
}

// deleteKey takes back a key this run created and no record names.
func deleteKey(ctx context.Context, client *hem.Client, auth *session.Auth, kid string) error {
	tok, err := auth.Token(ctx, "keymgmt:del")
	if err != nil {
		return err
	}
	return client.DeleteKey(ctx, tok, kid)
}
