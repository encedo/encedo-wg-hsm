package profile

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/netip"
)

// PubKeyLen is the length of a Curve25519 public key.
const PubKeyLen = 32

// KIDLen is the length of a key identifier in bytes, before hex.
const KIDLen = 16

// DefaultMTU applies when a profile carries no MTU. The codec never
// substitutes it: a decoded profile reports MTU 0 for "absent".
const DefaultMTU = 1420

// KID computes the key identifier the device assigns to a public key: the
// leading 16 bytes of its SHA-1, rendered as lowercase hex.
//
// A profile's peers are not keys in the device, so their KIDs are computed
// here, the way the device would: failover, the state file and the PSK
// context all name a peer by it. SHA-1's collision weakness does not carry
// over - the identifier is a lookup key and authenticates nothing.
func KID(pubKey []byte) string {
	sum := sha1.Sum(pubKey)
	return hex.EncodeToString(sum[:KIDLen])
}

// Endpoint is a peer's address: either a literal IP with a port, or a host
// name to resolve with a port. Exactly one form is set.
type Endpoint struct {
	IP   netip.Addr // invalid when Host is used
	Host string     // empty when IP is used
	Port uint16
}

// IsZero reports whether the endpoint is unset.
func (e Endpoint) IsZero() bool { return !e.IP.IsValid() && e.Host == "" }

// String renders the endpoint in host:port form.
func (e Endpoint) String() string {
	if e.Host != "" {
		return fmt.Sprintf("%s:%d", e.Host, e.Port)
	}
	if !e.IP.IsValid() {
		return ""
	}
	return netip.AddrPortFrom(e.IP, e.Port).String()
}
