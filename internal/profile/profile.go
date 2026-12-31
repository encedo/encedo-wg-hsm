// Package profile encodes and decodes a locked VPN profile: a complete
// WireGuard client configuration in the descr field of the identity key
// itself, written once when the key is created and never changeable after
// (firmware 1.4, key mode DESCR_RO).
//
// The TLV stream is the one of docs/WG-CONFIG-TLV.md - the tags and value
// layouts of the config-free records, the interface section followed by one
// section per peer, each opened by the peer's public key. What differs is the
// framing and the subset:
//
//   - The record starts with the 6-byte magic "ETSWGC" and a version byte,
//     not with the 2-byte "WG" of a standalone blob. The device answers an anonymous key search only for a
//     descr prefix of at least 6 bytes, and that search is what lets a window
//     list the profiles before anybody has logged in.
//   - Only what this client applies is accepted. A private key or a
//     pre-shared key in the clear never belongs in a module's descr, and the
//     wg-quick extras (scripts, FwMark, Table, SaveConfig, search domains) are
//     nothing the tunnel here would carry out. They are refused by name rather
//     than skipped: a profile is either applied whole or not at all.
//   - Two tags of the config-free records come back for an editable profile
//     (a key without DESCR_RO, whose descr can be rewritten): PSK_WRAPPED in a
//     peer section, the pre-shared key wrapped inside the device under the
//     identity's self-ECDH, and MAC as the last TLV, an HMAC computed inside
//     the device over MACMessage. A locked profile needs neither - the device
//     itself refuses every change to its descr - and cannot carry a wrapped
//     key, which needs the identity key to exist before the descr is written.
//
// The record is at most MaxSize bytes, with no terminator and no padding: the
// device stores the exact length. The parser is strict for the reason the
// descr records' is - one configuration has one encoding, and anything else
// is an error, never something to normalise.
package profile

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/encedo/encedo-wg-hsm/internal/descr"
)

// Magic is the descr prefix of a profile record.
const Magic = "ETSWGC"

// Version is the format version, the byte after the magic. A change of the
// tag set means a new version: a decoder refuses tags it does not know.
const Version = 0x01

// MaxSize is the largest descr the device stores (firmware 1.4, DEV-548):
// 255 = 0xFF, not 256 (owner, 2026-12-31; 256 gets a 400 from 1.4.0-sim).
const MaxSize = 255

const headerLen = len(Magic) + 1

// Tags. The interface section uses 0x01-0x0F and 0x20, a peer section
// 0x10-0x17 after its 0x30; see docs/WG-CONFIG-TLV.md for the full table.
const (
	tagADDR4      = 0x01
	tagADDR6      = 0x02
	tagMTU        = 0x03
	tagDNS4       = 0x04
	tagDNS6       = 0x05
	tagListenPort = 0x07

	tagEndpoint4    = 0x10
	tagEndpoint6    = 0x11
	tagEndpointHost = 0x12
	tagAIP4         = 0x13
	tagAIP6         = 0x14
	tagKeepalive    = 0x15
	tagPSKWrapped   = 0x16

	tagPeer = 0x30
	tagMAC  = 0x7F
)

// MACLen is the HMAC-SHA2-256 an editable profile carries; PSKWrappedLen a
// 32-byte pre-shared key under AES key wrap.
const (
	MACLen        = 32
	PSKWrappedLen = 40
)

// MACDomain separates a profile's MAC from every other use of the key.
const MACDomain = "ETSWGC-MAC-v1"

// refused names the tags of the format this client will not take from a
// module, so the error says what was found instead of "unknown tag".
var refused = map[byte]string{
	0x06: "PEER_REF (a config-free record tag)",
	0x08: "PRIVATE_KEY (a private key never belongs in a module's descr)",
	0x09: "FWMARK",
	0x0A: "TABLE",
	0x0B: "DNS_SEARCH",
	0x0C: "PRE_UP",
	0x0D: "POST_UP",
	0x0E: "PRE_DOWN",
	0x0F: "POST_DOWN",
	0x17: "PSK (a pre-shared key in the clear)",
	0x20: "SAVE_CONFIG",
}

// MaxHostname is the longest endpoint host name: what DNS allows.
const MaxHostname = 253

// Profile is a decoded profile.
type Profile struct {
	Addrs      []netip.Prefix // at least one
	MTU        uint16         // 0 = absent, see descr.DefaultMTU
	DNS        []netip.Addr
	ListenPort uint16 // 0 = absent
	Peers      []Peer // at least one; the order is the failover priority

	// MAC is the trailing HMAC of an editable profile; HasMAC whether the
	// record carries one.
	MAC    [MACLen]byte
	HasMAC bool
}

// Peer is one peer section.
type Peer struct {
	PubKey     [32]byte
	Endpoint   descr.Endpoint // required: this client dials the peer
	AllowedIPs []netip.Prefix // at least one
	Keepalive  uint16         // seconds; 0 = disabled
	PSKWrapped []byte         // PSKWrappedLen bytes, or nil
}

// Label is how a peer is named where a person chooses between peers. A
// profile spends no bytes on names; the endpoint is what tells them apart.
func (p Peer) Label() string { return p.Endpoint.String() }

// IsProfile reports whether a descr is a profile record, by its magic alone.
func IsProfile(b []byte) bool { return strings.HasPrefix(string(b), Magic) }

type writer struct {
	buf []byte
	err error
}

func (w *writer) tlv(tag byte, value []byte) {
	if w.err != nil {
		return
	}
	if len(value) > 255 {
		w.err = fmt.Errorf("profile: tag 0x%02X value is %d bytes, max 255", tag, len(value))
		return
	}
	w.buf = append(w.buf, tag, byte(len(value)))
	w.buf = append(w.buf, value...)
}

func be16(v uint16) []byte {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return b[:]
}

func prefixValue(p netip.Prefix) []byte {
	if p.Addr().Is4() {
		a := p.Addr().As4()
		return append(a[:], byte(p.Bits()))
	}
	a := p.Addr().As16()
	return append(a[:], byte(p.Bits()))
}

// prefixes writes every IPv4 prefix, then every IPv6 one, keeping the tags
// ascending; the order within each family is kept.
func (w *writer) prefixes(ps []netip.Prefix, tag4, tag6 byte, what string) {
	for _, p := range ps {
		if !p.IsValid() || p.Addr().Is4In6() || p.Addr().Zone() != "" {
			w.err = fmt.Errorf("profile: invalid %s %q", what, p)
			return
		}
	}
	for _, p := range ps {
		if p.Addr().Is4() {
			w.tlv(tag4, prefixValue(p))
		}
	}
	for _, p := range ps {
		if !p.Addr().Is4() {
			w.tlv(tag6, prefixValue(p))
		}
	}
}

// Encode serialises a profile, or says what does not fit. The overflow error
// names the excess, because that is the number somebody has to act on: one
// peer fewer, an address instead of a host name.
func (p Profile) Encode() ([]byte, error) {
	if len(p.Addrs) == 0 {
		return nil, errors.New("profile: no interface address")
	}
	if len(p.Peers) == 0 {
		return nil, errors.New("profile: no peer")
	}
	w := &writer{buf: append([]byte(Magic), Version)}
	w.prefixes(p.Addrs, tagADDR4, tagADDR6, "interface address")
	if p.MTU != 0 {
		w.tlv(tagMTU, be16(p.MTU))
	}
	for _, d := range p.DNS {
		if !d.IsValid() || d.Is4In6() || d.Zone() != "" {
			return nil, fmt.Errorf("profile: invalid DNS address %q", d)
		}
	}
	for _, d := range p.DNS {
		if d.Is4() {
			a := d.As4()
			w.tlv(tagDNS4, a[:])
		}
	}
	for _, d := range p.DNS {
		if !d.Is4() {
			a := d.As16()
			w.tlv(tagDNS6, a[:])
		}
	}
	if p.ListenPort != 0 {
		w.tlv(tagListenPort, be16(p.ListenPort))
	}
	seen := map[[32]byte]bool{}
	for i, peer := range p.Peers {
		if seen[peer.PubKey] {
			return nil, fmt.Errorf("profile: peer %d repeats a public key", i+1)
		}
		seen[peer.PubKey] = true
		if err := peer.encode(w); err != nil {
			return nil, fmt.Errorf("profile: peer %d: %w", i+1, err)
		}
	}
	if p.HasMAC {
		w.tlv(tagMAC, p.MAC[:])
	}
	if w.err != nil {
		return nil, w.err
	}
	if len(w.buf) > MaxSize {
		return nil, fmt.Errorf("profile: needs %d bytes, %d over the %d-byte limit of a key's descr",
			len(w.buf), len(w.buf)-MaxSize, MaxSize)
	}
	return w.buf, nil
}

func (p Peer) encode(w *writer) error {
	w.tlv(tagPeer, p.PubKey[:])
	e := p.Endpoint
	switch {
	case e.Host != "":
		if err := checkHost(e.Host); err != nil {
			return err
		}
		w.tlv(tagEndpointHost, append(be16(e.Port), e.Host...))
	case e.IP.Is4():
		a := e.IP.As4()
		w.tlv(tagEndpoint4, append(a[:], be16(e.Port)...))
	case e.IP.IsValid() && !e.IP.Is4In6() && e.IP.Zone() == "":
		a := e.IP.As16()
		w.tlv(tagEndpoint6, append(a[:], be16(e.Port)...))
	default:
		return errors.New("no endpoint")
	}
	if e.Port == 0 {
		return errors.New("endpoint port 0")
	}
	if len(p.AllowedIPs) == 0 {
		return errors.New("no allowed IPs")
	}
	w.prefixes(p.AllowedIPs, tagAIP4, tagAIP6, "allowed-ip")
	switch {
	case p.Keepalive == 0:
	case p.Keepalive <= 255:
		w.tlv(tagKeepalive, []byte{byte(p.Keepalive)})
	default:
		w.tlv(tagKeepalive, be16(p.Keepalive))
	}
	if p.PSKWrapped != nil {
		if len(p.PSKWrapped) != PSKWrappedLen {
			return fmt.Errorf("wrapped PSK is %d bytes, want %d", len(p.PSKWrapped), PSKWrappedLen)
		}
		w.tlv(tagPSKWrapped, p.PSKWrapped)
	}
	return nil
}

// Unsigned is the record without its trailing MAC: what the MAC covers.
func Unsigned(b []byte) []byte {
	if n := len(b) - 2 - MACLen; n >= headerLen && b[n] == tagMAC && b[n+1] == MACLen {
		return b[:n]
	}
	return b
}

// MACMessage is what an editable profile's MAC is computed over: the domain,
// the identity's public key - so a record cannot be moved to another key -
// and the record up to its MAC.
func MACMessage(identityPub [32]byte, unsigned []byte) []byte {
	msg := append([]byte(MACDomain), identityPub[:]...)
	return append(msg, unsigned...)
}

// checkHost accepts a DNS name: letters, digits, '-' and '.', no empty label,
// and not an IP literal - an address has its own tags, and one endpoint must
// have one encoding.
func checkHost(h string) error {
	if len(h) == 0 || len(h) > MaxHostname {
		return fmt.Errorf("host name is %d bytes, 1..%d", len(h), MaxHostname)
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return fmt.Errorf("host %q is an IP address, not a name", h)
	}
	for _, label := range strings.Split(strings.TrimSuffix(h, "."), ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("host name %q has an empty or over-long label", h)
		}
		for _, c := range label {
			ok := c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
			if !ok {
				return fmt.Errorf("host name %q has the character %q", h, c)
			}
		}
	}
	return nil
}

// Decode parses a profile record. It refuses rather than repairs: an unknown
// or refused tag, a tag out of order or in the wrong section, a wrong length,
// a repeated singleton, a zero where zero means "absent", trailing bytes.
func Decode(b []byte) (Profile, error) {
	var p Profile
	if len(b) > MaxSize {
		return p, fmt.Errorf("profile: %d bytes, more than %d", len(b), MaxSize)
	}
	if len(b) < headerLen || !IsProfile(b) {
		return p, errors.New("profile: not a profile record")
	}
	if b[len(Magic)] != Version {
		return p, fmt.Errorf("profile: version %d, this client reads version %d", b[len(Magic)], Version)
	}
	rest := b[headerLen:]

	var last byte // previous tag in the current section
	var cur *Peer // nil while in the interface section
	once := map[byte]bool{}
	flush := func() error {
		if cur == nil {
			return nil
		}
		if cur.Endpoint.IsZero() {
			return fmt.Errorf("profile: peer %d has no endpoint", len(p.Peers)+1)
		}
		if len(cur.AllowedIPs) == 0 {
			return fmt.Errorf("profile: peer %d has no allowed IPs", len(p.Peers)+1)
		}
		p.Peers = append(p.Peers, *cur)
		return nil
	}

	for len(rest) > 0 {
		if len(rest) < 2 {
			return Profile{}, errors.New("profile: truncated TLV header")
		}
		tag, n := rest[0], int(rest[1])
		if len(rest) < 2+n {
			return Profile{}, fmt.Errorf("profile: tag 0x%02X runs past the end", tag)
		}
		v := rest[2 : 2+n]
		rest = rest[2+n:]

		if tag == tagMAC {
			// The trailer: the last TLV, closing the last peer.
			if len(rest) != 0 {
				return Profile{}, errors.New("profile: MAC is not the last TLV")
			}
			if n != MACLen {
				return Profile{}, fmt.Errorf("profile: MAC is %d bytes, want %d", n, MACLen)
			}
			copy(p.MAC[:], v)
			p.HasMAC = true
			break
		}
		if name, bad := refused[tag]; bad {
			return Profile{}, fmt.Errorf("profile: tag 0x%02X %s is not accepted from a module", tag, name)
		}
		if tag == tagPeer {
			if err := flush(); err != nil {
				return Profile{}, err
			}
			if n != 32 {
				return Profile{}, fmt.Errorf("profile: PEER is %d bytes, want 32", n)
			}
			cur = &Peer{}
			copy(cur.PubKey[:], v)
			for _, q := range p.Peers {
				if q.PubKey == cur.PubKey {
					return Profile{}, errors.New("profile: two peers with one public key")
				}
			}
			last, once = 0, map[byte]bool{}
			continue
		}
		inIface := tag >= 0x01 && tag <= 0x0F
		inPeer := tag >= 0x10 && tag <= 0x17
		switch {
		case !inIface && !inPeer:
			return Profile{}, fmt.Errorf("profile: unknown tag 0x%02X", tag)
		case cur == nil && inPeer:
			return Profile{}, fmt.Errorf("profile: peer tag 0x%02X before any PEER", tag)
		case cur != nil && inIface:
			return Profile{}, fmt.Errorf("profile: interface tag 0x%02X inside a peer section", tag)
		}
		if tag < last {
			return Profile{}, fmt.Errorf("profile: tag 0x%02X after 0x%02X, tags must ascend", tag, last)
		}
		last = tag

		var err error
		if cur == nil {
			err = p.iface(tag, v, once)
		} else {
			err = cur.field(tag, v, once)
		}
		if err != nil {
			return Profile{}, fmt.Errorf("profile: %w", err)
		}
	}
	if err := flush(); err != nil {
		return Profile{}, err
	}
	if len(p.Addrs) == 0 {
		return Profile{}, errors.New("profile: no interface address")
	}
	if len(p.Peers) == 0 {
		return Profile{}, errors.New("profile: no peer")
	}
	return p, nil
}

func single(once map[byte]bool, tag byte, name string) error {
	if once[tag] {
		return fmt.Errorf("%s given twice", name)
	}
	once[tag] = true
	return nil
}

func length(v []byte, n int, name string) error {
	if len(v) != n {
		return fmt.Errorf("%s is %d bytes, want %d", name, len(v), n)
	}
	return nil
}

func prefix(v []byte, size int, name string) (netip.Prefix, error) {
	if err := length(v, size+1, name); err != nil {
		return netip.Prefix{}, err
	}
	var a netip.Addr
	if size == 4 {
		a = netip.AddrFrom4([4]byte(v[:4]))
	} else {
		a = netip.AddrFrom16([16]byte(v[:16]))
	}
	if a.Is4In6() {
		return netip.Prefix{}, fmt.Errorf("%s %s is IPv4 in the IPv6 tag", name, a.Unmap())
	}
	bits := int(v[size])
	if bits > size*8 {
		return netip.Prefix{}, fmt.Errorf("%s prefix length %d", name, bits)
	}
	return netip.PrefixFrom(a, bits), nil
}

func (p *Profile) iface(tag byte, v []byte, once map[byte]bool) error {
	switch tag {
	case tagADDR4, tagADDR6:
		size := 4
		if tag == tagADDR6 {
			size = 16
		}
		pr, err := prefix(v, size, "address")
		if err != nil {
			return err
		}
		p.Addrs = append(p.Addrs, pr)
	case tagMTU:
		if err := single(once, tag, "MTU"); err != nil {
			return err
		}
		if err := length(v, 2, "MTU"); err != nil {
			return err
		}
		if p.MTU = binary.BigEndian.Uint16(v); p.MTU == 0 {
			return errors.New("MTU 0 (absent is the encoding of the default)")
		}
	case tagDNS4:
		if err := length(v, 4, "DNS"); err != nil {
			return err
		}
		p.DNS = append(p.DNS, netip.AddrFrom4([4]byte(v)))
	case tagDNS6:
		if err := length(v, 16, "DNS"); err != nil {
			return err
		}
		if a := netip.AddrFrom16([16]byte(v)); a.Is4In6() {
			return errors.New("DNS6 holds an IPv4 address")
		}
		p.DNS = append(p.DNS, netip.AddrFrom16([16]byte(v)))
	case tagListenPort:
		if err := single(once, tag, "ListenPort"); err != nil {
			return err
		}
		if err := length(v, 2, "ListenPort"); err != nil {
			return err
		}
		if p.ListenPort = binary.BigEndian.Uint16(v); p.ListenPort == 0 {
			return errors.New("ListenPort 0")
		}
	default:
		return fmt.Errorf("unknown interface tag 0x%02X", tag)
	}
	return nil
}

func (p *Peer) field(tag byte, v []byte, once map[byte]bool) error {
	switch tag {
	case tagEndpoint4, tagEndpoint6, tagEndpointHost:
		if !p.Endpoint.IsZero() {
			return errors.New("more than one endpoint")
		}
		switch tag {
		case tagEndpoint4:
			if err := length(v, 6, "ENDPOINT4"); err != nil {
				return err
			}
			p.Endpoint = descr.Endpoint{IP: netip.AddrFrom4([4]byte(v[:4])), Port: binary.BigEndian.Uint16(v[4:])}
		case tagEndpoint6:
			if err := length(v, 18, "ENDPOINT6"); err != nil {
				return err
			}
			p.Endpoint = descr.Endpoint{IP: netip.AddrFrom16([16]byte(v[:16])), Port: binary.BigEndian.Uint16(v[16:])}
			if p.Endpoint.IP.Is4In6() {
				return errors.New("ENDPOINT6 holds an IPv4 address")
			}
		default:
			if len(v) < 3 {
				return errors.New("ENDPOINT_HOST shorter than a port and one character")
			}
			host := string(v[2:])
			if err := checkHost(host); err != nil {
				return err
			}
			p.Endpoint = descr.Endpoint{Host: host, Port: binary.BigEndian.Uint16(v[:2])}
		}
		if p.Endpoint.Port == 0 {
			return errors.New("endpoint port 0")
		}
	case tagAIP4, tagAIP6:
		size := 4
		if tag == tagAIP6 {
			size = 16
		}
		pr, err := prefix(v, size, "allowed-ip")
		if err != nil {
			return err
		}
		p.AllowedIPs = append(p.AllowedIPs, pr)
	case tagPSKWrapped:
		if err := single(once, tag, "PSK_WRAPPED"); err != nil {
			return err
		}
		if err := length(v, PSKWrappedLen, "PSK_WRAPPED"); err != nil {
			return err
		}
		p.PSKWrapped = append([]byte(nil), v...)
	case tagKeepalive:
		if err := single(once, tag, "keepalive"); err != nil {
			return err
		}
		switch len(v) {
		case 1:
			p.Keepalive = uint16(v[0])
		case 2:
			// The 2-byte form exists only for what 1 byte cannot hold, so one
			// value keeps one encoding.
			if p.Keepalive = binary.BigEndian.Uint16(v); p.Keepalive <= 255 {
				return fmt.Errorf("keepalive %d in the 2-byte form", p.Keepalive)
			}
		default:
			return fmt.Errorf("keepalive is %d bytes", len(v))
		}
		if p.Keepalive == 0 {
			return errors.New("keepalive 0 (absent means off)")
		}
	default:
		return fmt.Errorf("unknown peer tag 0x%02X", tag)
	}
	return nil
}
