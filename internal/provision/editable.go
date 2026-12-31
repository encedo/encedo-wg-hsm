package provision

import (
	"bytes"
	"context"
	"encoding/base64"

	hem "github.com/encedo/hem-sdk-go"

	"github.com/encedo/encedo-wg-hsm/internal/config"
	"github.com/encedo/encedo-wg-hsm/internal/descr"
	"github.com/encedo/encedo-wg-hsm/internal/handoff"
	"github.com/encedo/encedo-wg-hsm/internal/policy"
	"github.com/encedo/encedo-wg-hsm/internal/profile"
	"github.com/encedo/encedo-wg-hsm/internal/session"
)

// An editable profile is the same record as a locked one on a key without
// DESCR_RO: its descr can be rewritten - `wg-hem peer` does - and so carries a
// MAC the device computes with the identity key itself, and may carry wrapped
// pre-shared keys, since the key exists before the descr is written. Editing
// keeps the key, so the servers keep the public key they have.

// validateEditable is Validate for an editable profile: everything must fit,
// a wrapped key and the MAC included.
func (p Params) validateEditable() error {
	if p.Adopt {
		return session.Fail(session.KindUsage, "a profile imports no peer keys, so there is nothing to adopt")
	}
	prof := p.Profile()
	for i := range prof.Peers {
		if len(p.Peers[i].PubKey) != 32 {
			return session.Fail(session.KindUsage, "peer #%d: public key is %d bytes", i+1, len(p.Peers[i].PubKey))
		}
		if p.PSK != nil {
			prof.Peers[i].PSKWrapped = make([]byte, profile.PSKWrappedLen)
		}
	}
	prof.HasMAC = true
	if _, err := prof.Encode(); err != nil {
		return session.Fail(session.KindUsage, "%w", err)
	}
	return nil
}

// runEditable writes an editable profile: a key of mode ECDH_RAW (created, or
// named with --kid), the pre-shared key wrapped per peer, the MAC, the descr.
// Two approvals when it creates the key - the new key's keymgmt:use is the
// device's answer to keymgmt:gen - as for the tree of records.
func runEditable(ctx context.Context, client *hem.Client, auth *session.Auth, p Params, notify func(string)) (res Result, cleanup Cleanup, err error) {
	kid, created := p.KID, false
	if kid == "" {
		tok, tErr := auth.Token(ctx, "keymgmt:gen")
		if tErr != nil {
			return Result{}, cleanup, tErr
		}
		if kid, err = policy.CreateIdentityKey(ctx, client, tok, p.Label, keyType); err != nil {
			return Result{}, cleanup, session.Classify(err, session.KindDevice, "creating the identity key")
		}
		created = true
		notify("Identity key created: " + kid)
	}
	undo := func(cause error) (Result, Cleanup, error) {
		cleanup.IdentityKID = kid
		if created {
			if rmErr := deleteKey(ctx, client, auth, kid); rmErr != nil {
				cleanup.RemovalErr = rmErr
			} else {
				cleanup.IdentityRemoved = true
			}
		}
		return Result{}, cleanup, cause
	}

	useTok, err := auth.Token(ctx, "keymgmt:use:"+kid)
	if err != nil {
		return undo(err)
	}
	key, err := client.GetPubKey(ctx, useTok, kid)
	if err != nil {
		return undo(session.Classify(err, session.KindDevice, "reading the identity public key"))
	}
	if len(key.PubKey) != pubKeyLen || !policy.IsRawKey(key.Type) {
		return undo(session.Fail(session.KindUsage, "key %s is not a Curve25519 key of mode %s (type %s)",
			kid, policy.RawMode, key.Type))
	}
	if ok, _ := config.IsLockedKey(splitFlags(key.Type)); ok {
		return undo(session.Fail(session.KindUsage, "key %s keeps its description read-only, so it cannot hold an editable profile", kid))
	}
	var pub [32]byte
	copy(pub[:], key.PubKey)

	prof := p.Profile()
	for i := range prof.Peers {
		w, wErr := WrapPSK(ctx, client, useTok, kid, descr.KID(prof.Peers[i].PubKey[:]), p.PSK)
		if wErr != nil {
			return undo(wErr)
		}
		prof.Peers[i].PSKWrapped = w
	}
	if err := WriteProfile(ctx, client, auth, kid, p.Label, pub, prof); err != nil {
		return undo(err)
	}
	notify("Editable profile written to the HEM, identity key " + kid)

	res = Result{IfKID: kid, PublicKey: base64.StdEncoding.EncodeToString(pub[:]), PeerCount: len(p.Peers)}
	res.Server = handoff.Peer{PublicKey: res.PublicKey, Addresses: p.Addrs, Label: p.Label}
	if p.PSKGenerated {
		res.PSK = base64.StdEncoding.EncodeToString(p.PSK)
		res.Server.PresharedKey = res.PSK
	}
	return res, cleanup, nil
}

// WriteProfile signs an editable profile inside the device, writes it as the
// key's descr and reads it back: the bytes, the key's flags and the MAC, all
// checked. What `wg-hem peer` uses to change one.
func WriteProfile(ctx context.Context, client *hem.Client, auth *session.Auth, kid, label string, pub [32]byte, prof profile.Profile) error {
	prof.HasMAC = false
	unsigned, err := prof.Encode()
	if err != nil {
		return session.Fail(session.KindUsage, "%w", err)
	}
	useTok, err := auth.Token(ctx, "keymgmt:use:"+kid)
	if err != nil {
		return err
	}
	if prof.MAC, err = config.SignProfile(ctx, client, useTok, kid, pub, unsigned); err != nil {
		return session.Classify(err, session.KindDevice, "signing the profile")
	}
	prof.HasMAC = true
	blob, err := prof.Encode()
	if err != nil {
		return session.Fail(session.KindUsage, "%w", err)
	}
	updTok, err := auth.Token(ctx, "keymgmt:upd")
	if err != nil {
		return err
	}
	if err := client.UpdateKey(ctx, updTok, kid, label, blob); err != nil {
		return session.Classify(err, session.KindDevice, "writing the profile")
	}
	entry, err := findProfile(ctx, client, auth, kid)
	if err != nil {
		return err
	}
	if !bytes.Equal(entry.Descr, blob) {
		return session.Fail(session.KindIntegrity, "the profile read back differs from the one written")
	}
	if err := config.VerifyProfile(ctx, client, useTok, kid, pub, entry.Descr, prof); err != nil {
		return session.Fail(session.KindIntegrity, "the profile just written does not verify: %w", err)
	}
	return nil
}

// splitFlags turns a key type string ("ATT,PKEY,ECDH,ECDH_RAW,CURVE25519")
// into its flags.
func splitFlags(t string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(t); i++ {
		if i == len(t) || t[i] == ',' {
			if i > start {
				out = append(out, t[start:i])
			}
			start = i + 1
		}
	}
	return out
}
