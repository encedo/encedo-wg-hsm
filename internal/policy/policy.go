// Package policy holds what the client knows about raw ECDH on the device.
// WireGuard needs the raw X25519 secret, and firmware 1.3.1 (DEV-520) returns
// it for a key created with mode ECDH_RAW; that is the only identity key this
// client makes or accepts. It depends on the SDK alone, so the window can
// import it without pulling in the tunnel.
package policy

import (
	"context"
	"errors"
	"fmt"
	"strings"

	hem "github.com/encedo/hem-sdk-go"
)

// RawMode is the key mode that lets the device return the raw ECDH secret
// for that one key (firmware 1.3.1, DEV-520). It is set only at creation.
const RawMode = "ECDH_RAW"

// ErrRawECDHRefused is what the HEM answers to every handshake when the
// identity key was not created with mode ECDH_RAW.
//
// WireGuard cannot do without the raw shared secret: Noise feeds it into its
// own HKDF over BLAKE2s, so none of the hashed or HKDF variants the device
// offers in its place produce a usable value.
var ErrRawECDHRefused = errors.New("the HEM refuses raw ECDH with this identity key: it was not created with mode\n" +
	"ECDH_RAW. WireGuard needs the raw X25519 shared secret, which the device returns\n" +
	"only for such a key (firmware 1.3.1 or later). Provision again without --kid:\n" +
	"the new identity key has that mode. Its public key is new - give it to the servers")

// ErrNoRawMode is the device refusing to create a key of mode ECDH_RAW:
// firmware before 1.3.1 does not know the mode.
var ErrNoRawMode = errors.New("the HEM refused to create a key of mode ECDH_RAW: Encedo WG needs firmware\n" +
	"1.3.1 or later. Update the firmware (the key storage of 1.3.0 is wiped by the\n" +
	"update), then provision")

// IsRawKey reports whether a key type as the device reports it
// ("PKEY,ECDH,ECDH_RAW,CURVE25519") carries the ECDH_RAW flag.
func IsRawKey(keyType string) bool {
	for _, f := range strings.Split(keyType, ",") {
		if f == RawMode {
			return true
		}
	}
	return false
}

// CreateIdentityKey creates the WireGuard identity key with mode ECDH_RAW.
// A 400 is the firmware not knowing the mode, ErrNoRawMode.
func CreateIdentityKey(ctx context.Context, c *hem.Client, token, label, keyType string) (string, error) {
	kid, err := c.CreateKey(ctx, token, label, keyType, nil, RawMode)
	if err == nil {
		return kid, nil
	}
	var he *hem.HemError
	if errors.As(err, &he) && he.Status == 400 {
		return "", fmt.Errorf("%w (%v)", ErrNoRawMode, err)
	}
	return "", err
}

// RawECDHRefused reports whether err is the device's 403 on a raw ECDH.
//
// A 403 there has one other cause, a token whose scope is not
// keymgmt:use:<kid> for this key. Every caller here asks for exactly that scope
// for exactly that key, so what is left is a key without the ECDH_RAW mode.
func RawECDHRefused(err error) bool {
	var he *hem.HemError
	return errors.As(err, &he) && he.Status == 403
}

// CheckRawECDH asks the device for one raw ECDH with the key against its own
// public key and reports whether the device allows it. Costs no approval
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
