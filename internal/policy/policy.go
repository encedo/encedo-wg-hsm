// Package policy holds what the client knows about raw ECDH on the device:
// the raw_ecdh_enabled policy firmware 1.3 sets at initialisation, and the key
// mode ECDH_RAW firmware 1.3.1 added so a key needs no such policy. It depends
// on the SDK alone, so the window can import it without pulling in the tunnel.
package policy

import (
	"context"
	"errors"
	"fmt"

	hem "github.com/encedo/hem-sdk-go"
)

// ErrRawECDHRefused is what the HEM answers to every handshake when the
// identity key is not of mode ECDH_RAW and the device has no raw_ecdh_enabled
// policy.
//
// WireGuard cannot do without the raw shared secret: Noise feeds it into its
// own HKDF over BLAKE2s, so none of the hashed or HKDF variants the device
// offers in its place produce a usable value. Firmware 1.3.1 returns it for a
// key created with mode ECDH_RAW (DEV-520), which is what provisioning creates.
// Firmware 1.3.0 has no such mode and returns it only when the policy was set
// at personalisation; the policy can not be changed afterwards.
var ErrRawECDHRefused = errors.New("the HEM refuses raw ECDH with this identity key: the key is not of mode\n" +
	"ECDH_RAW and the device policy does not include raw_ecdh_enabled. WireGuard needs\n" +
	"the raw X25519 shared secret. On firmware 1.3.1 or later provision again without\n" +
	"--kid: the new identity key is created with mode ECDH_RAW. On firmware 1.3.0\n" +
	"re-initialise the module in Encedo Manager with raw ECDH enabled (this erases\n" +
	"its keys), or update the firmware, then provision again")

// RawMode is the key mode that lets the device return the raw ECDH secret
// for that one key, whatever its policy (firmware 1.3.1, DEV-520).
const RawMode = "ECDH_RAW"

// CreateIdentityKey creates the WireGuard identity key, with mode ECDH_RAW
// where the firmware has it. raw reports whether it did.
//
// Firmware 1.3.0 does not know the mode and answers 400 to it; a plain key is
// created instead, which gives the raw secret only on a device with the
// raw_ecdh_enabled policy - CheckRawECDH finds out before anything is written.
// Any other 400 fails the second create the same way, so nothing is hidden.
func CreateIdentityKey(ctx context.Context, c *hem.Client, token, label, keyType string) (kid string, raw bool, err error) {
	kid, err = c.CreateKey(ctx, token, label, keyType, nil, RawMode)
	if err == nil {
		return kid, true, nil
	}
	var he *hem.HemError
	if !errors.As(err, &he) || he.Status != 400 {
		return "", false, err
	}
	kid, err = c.CreateKey(ctx, token, label, keyType, nil, "")
	return kid, false, err
}

// RawECDHRefused reports whether err is the device's 403 on a raw ECDH.
//
// A 403 there has one other cause, a token whose scope is not
// keymgmt:use:<kid> for this key. Every caller here asks for exactly that scope
// for exactly that key, so what is left is the policy.
func RawECDHRefused(err error) bool {
	var he *hem.HemError
	return errors.As(err, &he) && he.Status == 403
}

// CheckRawECDH asks the device for one raw ECDH with the key against its own
// public key and reports whether the policy allows it. Costs no approval
// beyond the keymgmt:use token the caller already holds.
func CheckRawECDH(ctx context.Context, c *hem.Client, token, kid string, pub []byte) error {
	_, err := c.ECDH(ctx, token, kid, hem.CryptoOpts{PubKey: pub})
	if err == nil {
		return nil
	}
	if RawECDHRefused(err) {
		return ErrRawECDHRefused
	}
	return fmt.Errorf("trying an ECDH with the identity key: %w", err)
}
