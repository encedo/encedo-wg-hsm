// Package config loads a config-free client's whole configuration out of a HEM
// and authenticates it. See docs/ENCEDO-WG-CONFIGFREE-SPEC.md section 6.2.
//
// Nothing here trusts the device's key repository on its own. The repository
// says which records exist; the MAC says which ones were provisioned together.
// Those are different claims, and only the second one is worth acting on: an
// attacker who can import a key can add a plausible peer record, but cannot
// make the interface record's MAC cover it.
package config

import (
	"context"
	"fmt"

	hem "github.com/encedo/hem-sdk-go"

	"github.com/encedo/encedo-wg-hsm/internal/descr"
	"github.com/encedo/encedo-wg-hsm/internal/mac"
	"github.com/encedo/encedo-wg-hsm/internal/profile"
)

// PSKContextPrefix domain-separates the key that wraps a pre-shared key from any
// other wrap use of the same interface key (section 5).
const PSKContextPrefix = "ENC-WG-PSK-v2|"

// PSKContext returns the HKDF context for one peer's wrapped pre-shared key.
//
// Binding it to the peer's identifier makes the wrap positional. AES key wrap
// authenticates what it holds, but not where it sits: with one context per
// identity, a ciphertext lifted from one peer's record unwraps perfectly well in
// another's, and only the configuration MAC would notice. With the peer in the
// context the two derive different keys, so a moved wrap simply fails.
//
// Wrap and unwrap must agree on this byte for byte, or the derived key differs.
func PSKContext(peerKID string) []byte {
	return []byte(PSKContextPrefix + peerKID)
}

// WrapAlg selects the size of the derived key-encryption key.
const WrapAlg = "AES256"

// PSKLen is the length of a WireGuard pre-shared key.
const PSKLen = 32

// TokenFunc returns a token for a scope. The SDK caches tokens per scope, so
// asking twice for the same scope costs nothing.
type TokenFunc func(ctx context.Context, scope string) (string, error)

// Peer is one authenticated peer: its key material, its stored record, and the
// decoded form of that record.
type Peer struct {
	KID    string
	Label  string
	PubKey [mac.PubKeyLen]byte
	Raw    [descr.Size]byte
	descr.Peer
}

// Tree is a complete, authenticated configuration.
type Tree struct {
	IfKID    string
	IfLabel  string
	IfPubKey [mac.PubKeyLen]byte
	IfRaw    [descr.Size]byte
	Iface    descr.Interface

	// Peers are in PEER_REF order, which is the failover priority.
	Peers []Peer

	// Profile holds a profile record (locked.go) as the device returned it,
	// nil for a tree of records. A profile imports no peer keys, and IfRaw
	// and each Peer.Raw are zero. Locked is a profile whose descr the device
	// keeps read-only (DESCR_RO): nothing about it can be changed, a new
	// profile is a new identity. Without it the profile is editable and
	// carries a MAC.
	Locked  bool
	Profile []byte
}

// Load finds the configuration in the device, resolves it, and verifies its MAC.
// It returns an error rather than a partial result if anything does not add up:
// there is no degraded mode to fall back to (section 8.3).
//
// choose is consulted only when the device holds more than one identity, and may
// be nil where there is nobody to ask - see ChooseFunc.
func Load(ctx context.Context, c *hem.Client, tok TokenFunc, choose ChooseFunc) (*Tree, error) {
	ifEntries, err := searchAll(ctx, c, tok)
	if err != nil {
		return nil, err
	}
	entry, err := pick(ifEntries, choose)
	if err != nil {
		return nil, err
	}
	return loadFrom(ctx, c, tok, entry, fromDevice(c, tok))
}

// loadFrom resolves and authenticates one interface record, whichever way it was
// arrived at. Everything from here on knows exactly which identity it is working
// on, which is why the choosing lives entirely above it.
func loadFrom(ctx context.Context, c *hem.Client, tok TokenFunc, entry hem.KeyEntry, ring keyring) (*Tree, error) {
	if profile.IsProfile(entry.Descr) {
		return loadProfile(ctx, c, tok, entry, ring)
	}
	t := &Tree{IfKID: entry.KID, IfLabel: entry.Label}

	// The identity's own scope is asked for first, before the public keys are
	// read, although it is used last. This is the first point at which its KID
	// is known, and the first token request is the one that carries whatever
	// else the command expects (session.Device.Expect): asking here makes one
	// approval cover the key, the reads and the command's own writes, and puts
	// keymgmt:use:<kid> at the head of it, where the phone shows the key's label.
	useTok, err := tok(ctx, "keymgmt:use:"+t.IfKID)
	if err != nil {
		return nil, err
	}

	// What the device actually returns, kept because it is the evidence for the
	// one failure nobody diagnoses correctly on their own - see explainSizes.
	seen := newSizes(len(entry.Descr))

	t.IfRaw, err = descr.Normalize(entry.Descr)
	if err != nil {
		return nil, fmt.Errorf("interface record: %w%s", err, seen.explain())
	}
	t.Iface, err = descr.DecodeInterface(t.IfRaw[:])
	if err != nil {
		return nil, fmt.Errorf("interface record: %w", err)
	}
	if len(t.Iface.PeerRefs) == 0 {
		return nil, fmt.Errorf("the interface record names no peers")
	}

	// Search returns identifiers and records, never key material, so the public
	// keys come from somewhere else - see keys.go for the two somewheres and why
	// one of them costs nothing.
	if t.IfPubKey, err = resolve(ctx, ring, t.IfKID); err != nil {
		return nil, fmt.Errorf("the interface public key: %w", err)
	}

	peerEntries, err := search(ctx, c, tok, descr.MagicPeer)
	if err != nil {
		return nil, err
	}

	// A reference is the start of the peer's KID, and search returns the KID of
	// every record, so the candidates are matched without reading a single key.
	// Only the peers this interface actually references are then read - a
	// repository holding records for several identities costs nothing here.
	byRef := make(map[descr.PeerRef]hem.KeyEntry, len(peerEntries))
	for _, e := range peerEntries {
		ref, err := descr.PeerRefFromKID(e.KID)
		if err != nil {
			continue // not a KID this client can make sense of
		}
		if prev, dup := byRef[ref]; dup {
			return nil, fmt.Errorf("peer records %s and %s share the reference %x; the interface record cannot say which it means",
				prev.KID, e.KID, ref)
		}
		byRef[ref] = e
	}

	var records []mac.PeerRecord
	for _, ref := range t.Iface.PeerRefs {
		e, ok := byRef[ref]
		if !ok {
			return nil, fmt.Errorf("the interface record references peer %x, which is not in the device", ref)
		}
		pub, err := resolve(ctx, ring, e.KID)
		if err != nil {
			return nil, fmt.Errorf("peer %s: %w", e.KID, err)
		}

		p := Peer{KID: e.KID, Label: e.Label, PubKey: pub}
		seen.add(len(e.Descr))
		if p.Raw, err = descr.Normalize(e.Descr); err != nil {
			return nil, fmt.Errorf("peer record %s: %w%s", e.KID, err, seen.explain())
		}
		if p.Peer, err = descr.DecodePeer(p.Raw[:]); err != nil {
			return nil, fmt.Errorf("peer record %s: %w", e.KID, err)
		}
		t.Peers = append(t.Peers, p)
		records = append(records, mac.PeerRecord{PubKey: p.PubKey, Descr: p.Raw})
	}

	if err := mac.Verify(ctx, c, useTok, t.IfKID, t.IfPubKey, t.IfRaw, records); err != nil {
		// The one place where the cause can be named rather than guessed at.
		// mac.Verify can only offer "if the appliance stores the other size";
		// here the length the device actually returned is known, so the
		// hypothetical becomes a fact.
		if why := seen.explain(); why != "" {
			return nil, fmt.Errorf("%w%s", err, why)
		}
		return nil, err
	}
	return t, nil
}

// sizes collects the lengths of the records a device returned in one load.
//
// A set rather than a single number, because a mixture means something
// different from a consistent difference: every record the same length says
// this is a tree written for another record length, which is
// worth explaining. Records of assorted lengths say something else entirely and
// this has no business guessing what.
type sizes struct {
	first int
	mixed bool
}

func newSizes(n int) *sizes { return &sizes{first: n} }

func (s *sizes) add(n int) {
	if n != s.first {
		s.mixed = true
	}
}

func (s *sizes) explain() string {
	if s.mixed {
		return ""
	}
	if why := descr.ExplainSize(s.first); why != "" {
		return "\n" + why
	}
	return ""
}

// search pages through the device's key repository for one record type. It
// tries without a token first: a device configured with allow_keysearch answers
// an anonymous prefix search, which is what lets startup need no credentials
// until there is something to authenticate.
func search(ctx context.Context, c *hem.Client, tok TokenFunc, magic string) ([]hem.KeyEntry, error) {
	pattern := []byte(magic)

	token := ""
	for {
		all, err := c.SearchKeysAll(ctx, token, pattern, hem.SearchOpts{})
		if err != nil {
			if token == "" && isAuthError(err) {
				// The device wants a token for searching; ask once and restart.
				token, err = tok(ctx, "keymgmt:search")
				if err != nil {
					return nil, err
				}
				continue
			}
			return nil, fmt.Errorf("searching for %s records: %w", magic, err)
		}
		return all, nil
	}
}

func isAuthError(err error) bool {
	he, ok := err.(*hem.HemError)
	return ok && (he.Status == 401 || he.Status == 403)
}

// UnwrapPSK recovers a peer's pre-shared key. The wrapping key is the interface
// key's self-ECDH, so the plaintext exists only in this process, only from here
// until the interface is configured.
func (t *Tree) UnwrapPSK(ctx context.Context, c *hem.Client, useTok string, p Peer) ([]byte, error) {
	if len(p.PSKWrapped) == 0 {
		return nil, nil
	}
	psk, err := c.CipherUnwrap(ctx, useTok, t.IfKID, p.PSKWrapped, hem.CryptoOpts{
		Alg:    WrapAlg,
		ExtKID: t.IfKID,
		Ctx:    PSKContext(p.KID),
	})
	if err != nil {
		// Builds before 0.9.3 sent the context as `ctx`, which firmware 1.3
		// ignores, so their wraps were made without it and do not unwrap here.
		// Deliberately no fallback: that would keep the unbound wrap valid.
		return nil, fmt.Errorf("unwrapping the pre-shared key of %s: %w\n"+
			"A pre-shared key set by wg-hem 0.9.2 or earlier is wrapped in a form this "+
			"build no longer accepts. Set the same key again, and the server needs no change:\n"+
			"  wg-hem peer update --peer <this peer's spec> --psk -", p.Label, err)
	}
	if len(psk) != PSKLen {
		return nil, fmt.Errorf("unwrapped pre-shared key is %d bytes, expected %d", len(psk), PSKLen)
	}
	return psk, nil
}

// MTU reports the configured MTU, or the default when the record omits it.
func (t *Tree) MTU() uint16 {
	if t.Iface.MTU == 0 {
		return descr.DefaultMTU
	}
	return t.Iface.MTU
}
