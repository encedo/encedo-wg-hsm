package config

import (
	"context"
	"fmt"
	"slices"

	hem "github.com/encedo/hem-sdk-go"

	"github.com/encedo/encedo-wg-hsm/internal/descr"
	"github.com/encedo/encedo-wg-hsm/internal/mac"
	"github.com/encedo/encedo-wg-hsm/internal/profile"
)

// A profile is the whole configuration in the identity key's own descr
// (internal/profile has the format), in one of two kinds. Locked: written when
// the key was created and read-only since (firmware 1.4.0, mode DESCR_RO), so
// nothing has to be authenticated - the device refuses every change for the
// life of the key, and the key is the identity the servers know; an
// attestation shows the flag and the descr. Editable: a key without DESCR_RO,
// whose descr carries a MAC the device computed with the key itself, checked
// here before anything is used - a change then needs keymgmt:use of that key,
// not only keymgmt:upd.

// Flags every profile's key must carry, as the device reports them in the
// key's type: made in the device (not derived or imported, so its KID cannot
// come back with another descr) and raw ECDH for WireGuard. A locked profile's
// key carries DESCR_RO as well.
var (
	profileFlags = []string{"ATT", "ECDH_RAW"}
	lockedFlags  = append(slices.Clone(profileFlags), "DESCR_RO")
)

func missingFlag(flags, want []string) (ok bool, missing string) {
	for _, f := range want {
		if !slices.Contains(flags, f) {
			return false, f
		}
	}
	return true, ""
}

// IsProfileKey reports whether a key's flags make it a holder of a profile;
// it names the first one missing.
func IsProfileKey(flags []string) (bool, string) { return missingFlag(flags, profileFlags) }

// IsLockedKey reports whether a key's flags make its profile a locked one.
func IsLockedKey(flags []string) (bool, string) { return missingFlag(flags, lockedFlags) }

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
func loadProfile(ctx context.Context, c *hem.Client, tok TokenFunc, entry hem.KeyEntry, ring keyring) (*Tree, error) {
	if ok, missing := IsProfileKey(entry.Flags); !ok {
		return nil, fmt.Errorf("profile %q is on key %s, which is not %s, so it is not used. "+
			"Provision the profile again (firmware 1.4.0 or later)", entry.Label, entry.KID, missing)
	}
	locked, _ := IsLockedKey(entry.Flags)
	t := &Tree{IfKID: entry.KID, IfLabel: entry.Label, Locked: locked}
	// As in loadFrom: the identity's scope first, so one approval covers it.
	useTok, err := tok(ctx, "keymgmt:use:"+t.IfKID)
	if err != nil {
		return nil, err
	}
	p, err := profile.Decode(entry.Descr)
	if err != nil {
		return nil, fmt.Errorf("profile %q: %w", entry.Label, err)
	}
	if t.IfPubKey, err = resolve(ctx, ring, t.IfKID); err != nil {
		return nil, fmt.Errorf("the interface public key: %w", err)
	}
	if !locked {
		if err := VerifyProfile(ctx, c, useTok, t.IfKID, t.IfPubKey, entry.Descr, p); err != nil {
			return nil, fmt.Errorf("profile %q: %w", entry.Label, err)
		}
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
				PSKWrapped: pp.PSKWrapped,
			},
		})
	}
	return t, nil
}

// SignProfile computes an editable profile's MAC inside the device, with the
// identity key itself (keymgmt:use:<kid>), over profile.MACMessage.
func SignProfile(ctx context.Context, c *hem.Client, useTok, kid string, pub [mac.PubKeyLen]byte, unsigned []byte) ([profile.MACLen]byte, error) {
	var out [profile.MACLen]byte
	sum, err := c.HmacHash(ctx, useTok, kid, profile.MACMessage(pub, unsigned), hem.CryptoOpts{Alg: mac.Alg, ExtKID: kid})
	if err != nil {
		return out, fmt.Errorf("signing the profile: %w", err)
	}
	if len(sum) != profile.MACLen {
		return out, fmt.Errorf("the device returned a %d-byte MAC", len(sum))
	}
	copy(out[:], sum)
	return out, nil
}

// VerifyProfile checks an editable profile's MAC inside the device. A profile
// without one, or with one that does not verify, is not used: somebody with
// keymgmt:upd alone could have written it.
func VerifyProfile(ctx context.Context, c *hem.Client, useTok, kid string, pub [mac.PubKeyLen]byte, raw []byte, p profile.Profile) error {
	if !p.HasMAC {
		return fmt.Errorf("%w: an editable profile without a MAC", mac.ErrNotAuthentic)
	}
	msg := profile.MACMessage(pub, profile.Unsigned(raw))
	if err := c.HmacVerify(ctx, useTok, kid, msg, p.MAC[:], hem.CryptoOpts{Alg: mac.Alg, ExtKID: kid}); err != nil {
		return fmt.Errorf("%w: %w", mac.ErrNotAuthentic, err)
	}
	return nil
}
