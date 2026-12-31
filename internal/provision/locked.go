package provision

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"

	hem "github.com/encedo/hem-sdk-go"

	"github.com/encedo/encedo-wg-hsm/internal/config"
	"github.com/encedo/encedo-wg-hsm/internal/handoff"
	"github.com/encedo/encedo-wg-hsm/internal/policy"
	"github.com/encedo/encedo-wg-hsm/internal/profile"
	"github.com/encedo/encedo-wg-hsm/internal/session"
)

// LockedMode is what a locked profile's identity key is created with: raw
// ECDH for WireGuard, and the descr read-only for the life of the key
// (firmware 1.4, DEV-548).
const LockedMode = policy.RawMode + ",DESCR_RO"

// ErrNoLockedMode is a device that did not make the key a locked profile needs:
// firmware before 1.4 refuses the profile or ignores the mode.
var ErrNoLockedMode = errors.New("the HEM did not create a locked profile: Encedo WG needs firmware 1.4.0 or later\n" +
	"(key mode ECDH_RAW,DESCR_RO and a 255-byte description). Update the firmware, then provision")

// Profile is the profile these parameters describe.
func (p Params) Profile() profile.Profile {
	out := profile.Profile{
		Addrs:      p.Addrs,
		MTU:        uint16(p.MTU),
		DNS:        p.DNS,
		ListenPort: uint16(p.ListenPort),
	}
	for _, peer := range p.Peers {
		var pp profile.Peer
		copy(pp.PubKey[:], peer.PubKey)
		pp.Endpoint = peer.Endpoint
		pp.AllowedIPs = peer.AllowedIPs
		pp.Keepalive = uint16(peer.Keepalive)
		out.Peers = append(out.Peers, pp)
	}
	return out
}

// validateLocked is Validate for a locked profile: what the record format and
// a read-only description rule out.
func (p Params) validateLocked() error {
	switch {
	case p.KID != "":
		return session.Fail(session.KindUsage, "a locked profile is written when its key is created, "+
			"so it cannot reuse a key (--kid); provision it with a new one, or use --editable")
	case p.PSK != nil:
		return session.Fail(session.KindUsage, "a locked profile carries no pre-shared key in this release: "+
			"it would have to be wrapped by a key that does not exist yet. Use --editable for a peer with a PSK")
	case p.Adopt:
		return session.Fail(session.KindUsage, "a locked profile imports no peer keys, so there is nothing to adopt")
	}
	for i, peer := range p.Peers {
		if len(peer.PubKey) != 32 {
			return session.Fail(session.KindUsage, "peer #%d: public key is %d bytes", i+1, len(peer.PubKey))
		}
	}
	if _, err := p.Profile().Encode(); err != nil {
		return session.Fail(session.KindUsage, "%w", err)
	}
	return nil
}

// runLocked writes a locked profile: one keymgmt/create carrying the whole
// configuration as the new key's description, made read-only by the mode.
// Nothing to import, nothing to sign - the device will refuse every change
// to that description, and the key is the identity the servers know.
//
// One approval: keymgmt:gen also reads the new key's public key, and the
// read-back is a search. A key that came out without the flags (firmware
// before 1.4 ignores a mode it cannot parse) is deleted again; only that asks
// for keymgmt:del.
func runLocked(ctx context.Context, client *hem.Client, auth *session.Auth, p Params, notify func(string)) (res Result, cleanup Cleanup, err error) {
	blob, err := p.Profile().Encode()
	if err != nil {
		return Result{}, cleanup, session.Fail(session.KindUsage, "%w", err)
	}
	tok, err := auth.Token(ctx, "keymgmt:gen")
	if err != nil {
		return Result{}, cleanup, err
	}
	kid, err := client.CreateKey(ctx, tok, p.Label, keyType, blob, LockedMode)
	if err != nil {
		var he *hem.HemError
		if errors.As(err, &he) && he.Status == 400 {
			return Result{}, cleanup, session.Fail(session.KindDevice, "%w (%v)", ErrNoLockedMode, err)
		}
		return Result{}, cleanup, session.Classify(err, session.KindDevice, "creating the profile's identity key")
	}
	notify("Profile written to the HEM, identity key " + kid)

	undo := func(cause error) (Result, Cleanup, error) {
		cleanup.IdentityKID = kid
		if rmErr := deleteKey(ctx, client, auth, kid); rmErr != nil {
			cleanup.RemovalErr = rmErr
		} else {
			cleanup.IdentityRemoved = true
		}
		return Result{}, cleanup, cause
	}

	// Read back what the device keeps: the flags it reports and the bytes of
	// the description. Either one off means the profile is not what it says.
	entry, err := findProfile(ctx, client, auth, kid)
	if err != nil {
		return undo(err)
	}
	if ok, missing := config.IsLockedKey(entry.Flags); !ok {
		return undo(session.Fail(session.KindDevice, "%w (the key came out without %s)", ErrNoLockedMode, missing))
	}
	if !bytes.Equal(entry.Descr, blob) {
		return undo(session.Fail(session.KindIntegrity, "the profile read back differs from the one written"))
	}

	key, err := client.GetPubKey(ctx, tok, kid)
	if err != nil {
		return undo(session.Classify(err, session.KindDevice, "reading the identity public key"))
	}
	if len(key.PubKey) != pubKeyLen || !policy.IsRawKey(key.Type) {
		return undo(session.Fail(session.KindDevice, "the identity key is not a raw-ECDH Curve25519 key (type %s)", key.Type))
	}

	res = Result{
		IfKID:     kid,
		PublicKey: base64.StdEncoding.EncodeToString(key.PubKey),
		PeerCount: len(p.Peers),
		Locked:    true,
	}
	res.Server = handoff.Peer{PublicKey: res.PublicKey, Addresses: p.Addrs, Label: p.Label}
	return res, cleanup, nil
}

// findProfile searches the device for the profile record of one key - without a
// token where the device allows it, with keymgmt:search otherwise.
func findProfile(ctx context.Context, client *hem.Client, auth *session.Auth, kid string) (hem.KeyEntry, error) {
	token := ""
	for {
		all, err := client.SearchKeysAll(ctx, token, []byte(profile.Magic), hem.SearchOpts{})
		if err != nil {
			var he *hem.HemError
			if token == "" && errors.As(err, &he) && (he.Status == 401 || he.Status == 403) {
				if token, err = auth.Token(ctx, "keymgmt:search"); err != nil {
					return hem.KeyEntry{}, err
				}
				continue
			}
			return hem.KeyEntry{}, session.Classify(err, session.KindDevice, "reading the profile back")
		}
		for _, e := range all {
			if strings.EqualFold(e.KID, kid) {
				return e, nil
			}
		}
		return hem.KeyEntry{}, session.Fail(session.KindDevice,
			"%w (the new key carries no profile description)", ErrNoLockedMode)
	}
}
