// Package config loads a VPN profile out of a HEM and authenticates it: the
// whole configuration in the identity key's own descr (internal/profile has
// the format, locked.go how each kind is trusted).
//
// Nothing here trusts the device's key repository on its own. A locked
// profile is trusted because the device refuses every change to it for the
// life of the key; an editable one because its MAC verifies inside the device
// with that same key. Anything else is not used.
package config

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	hem "github.com/encedo/hem-sdk-go"

	"github.com/encedo/encedo-wg-hsm/internal/profile"
)

// MACAlg is the HMAC an editable profile's MAC is computed with, inside the
// device, under the identity key.
const MACAlg = "SHA2-256"

// ErrNotAuthentic reports an editable profile whose MAC is missing or does not
// verify. Nothing in it is used.
var ErrNotAuthentic = errors.New("the profile failed authentication")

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

// Interface is the profile's own part: the tunnel's addresses and settings.
type Interface struct {
	Addrs      []netip.Prefix
	MTU        uint16 // 0 = absent, see profile.DefaultMTU
	DNS        []netip.Addr
	ListenPort uint16 // 0 = absent, what a client behind NAT wants
}

// Peer is one server of a profile. It is not a key in the device: its public
// key is in the profile, and its KID is computed the way the device would
// compute it (profile.KID), which is how failover, the state file and the
// pre-shared key's context name it.
type Peer struct {
	KID        string
	Label      string
	PubKey     [profile.PubKeyLen]byte
	Endpoint   profile.Endpoint
	AllowedIPs []netip.Prefix
	Keepalive  uint8  // seconds; 0 = disabled
	PSKWrapped []byte // profile.PSKWrappedLen bytes, or nil
}

// Tree is a complete, authenticated configuration: one profile.
type Tree struct {
	IfKID    string
	IfLabel  string
	IfPubKey [profile.PubKeyLen]byte
	Iface    Interface

	// Peers are in the profile's order, which is the failover priority.
	Peers []Peer

	// Profile holds the record as the device returned it. Locked is a
	// profile whose descr the device keeps read-only (DESCR_RO): nothing
	// about it can be changed, a new profile is a new identity. Without it
	// the profile is editable and carries a MAC.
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

// loadFrom resolves and authenticates one profile, whichever way it was
// arrived at. Everything from here on knows exactly which identity it is
// working on, which is why the choosing lives entirely above it.
func loadFrom(ctx context.Context, c *hem.Client, tok TokenFunc, entry hem.KeyEntry, ring keyring) (*Tree, error) {
	return loadProfile(ctx, c, tok, entry, ring)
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
		return nil, fmt.Errorf("unwrapping the pre-shared key of %s: %w", p.Label, err)
	}
	if len(psk) != PSKLen {
		return nil, fmt.Errorf("unwrapped pre-shared key is %d bytes, expected %d", len(psk), PSKLen)
	}
	return psk, nil
}

// MTU reports the configured MTU, or the default when the record omits it.
func (t *Tree) MTU() uint16 {
	if t.Iface.MTU == 0 {
		return profile.DefaultMTU
	}
	return t.Iface.MTU
}
