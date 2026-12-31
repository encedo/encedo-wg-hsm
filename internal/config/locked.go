package config

import (
	"context"
	"fmt"
	"slices"

	hem "github.com/encedo/hem-sdk-go"

	"github.com/encedo/encedo-wg-hsm/internal/descr"
	"github.com/encedo/encedo-wg-hsm/internal/profile"
)

// A locked profile is the whole configuration in the identity key's own descr,
// written when the key was created and read-only since (firmware 1.4, mode
// DESCR_RO; internal/profile has the format). Nothing has to be authenticated
// the way a WG:if: tree is: the device refuses every change to that descr for
// the life of the key, and the key is the identity the servers know. What
// does have to be checked is that the key really is such a key - a profile
// record on a key whose descr could be rewritten is just bytes anyone with
// keymgmt:upd chose.

// Flags a profile's key must carry, as the device reports them in the key's
// type: made in the device (not derived or imported, so its KID cannot come
// back with another descr), raw ECDH for WireGuard, and the descr read-only.
var lockedFlags = []string{"ATT", "ECDH_RAW", "DESCR_RO"}

// IsLockedKey reports whether a key's flags make it a valid holder of a
// profile; it names the first one missing.
func IsLockedKey(flags []string) (ok bool, missing string) {
	for _, f := range lockedFlags {
		if !slices.Contains(flags, f) {
			return false, f
		}
	}
	return true, ""
}

// searchAll returns every configuration the device holds: the trees'
// interface records and the locked profiles, in that order. Two searches,
// both answerable without a token where the device allows it.
func searchAll(ctx context.Context, c *hem.Client, tok TokenFunc) ([]hem.KeyEntry, error) {
	trees, err := search(ctx, c, tok, descr.MagicInterface)
	if err != nil {
		return nil, err
	}
	locked, err := search(ctx, c, tok, profile.Magic)
	if err != nil {
		return nil, err
	}
	return append(trees, locked...), nil
}

// loadProfile turns one profile record into a Tree, the shape the tunnel
// takes. Peers are not keys in the device here: their public keys are in the
// record, so each peer's KID is computed the way the device would compute it,
// which keeps failover, the state file and peer selection working unchanged.
func loadProfile(ctx context.Context, tok TokenFunc, entry hem.KeyEntry, ring keyring) (*Tree, error) {
	t := &Tree{IfKID: entry.KID, IfLabel: entry.Label, Locked: true}
	if ok, missing := IsLockedKey(entry.Flags); !ok {
		return nil, fmt.Errorf("profile %q is on key %s, which is not %s: its description could be "+
			"changed, so it is not used. Provision the profile again (firmware 1.4.0 or later)",
			entry.Label, entry.KID, missing)
	}
	// As in loadFrom: the identity's scope first, so one approval covers it.
	if _, err := tok(ctx, "keymgmt:use:"+t.IfKID); err != nil {
		return nil, err
	}
	p, err := profile.Decode(entry.Descr)
	if err != nil {
		return nil, fmt.Errorf("profile %q: %w", entry.Label, err)
	}
	if t.IfPubKey, err = resolve(ctx, ring, t.IfKID); err != nil {
		return nil, fmt.Errorf("the interface public key: %w", err)
	}
	t.Profile = append([]byte(nil), entry.Descr...)
	t.Iface = descr.Interface{Addrs: p.Addrs, MTU: p.MTU, DNS: p.DNS, ListenPort: p.ListenPort}
	for _, pp := range p.Peers {
		if pp.Keepalive > 255 {
			return nil, fmt.Errorf("profile %q: peer %s keepalive %d s, this client takes at most 255",
				entry.Label, pp.Label(), pp.Keepalive)
		}
		t.Peers = append(t.Peers, Peer{
			KID:    descr.KID(pp.PubKey[:]),
			Label:  pp.Label(),
			PubKey: pp.PubKey,
			Peer: descr.Peer{
				Endpoint:   pp.Endpoint,
				AllowedIPs: pp.AllowedIPs,
				Keepalive:  uint8(pp.Keepalive),
			},
		})
	}
	return t, nil
}
