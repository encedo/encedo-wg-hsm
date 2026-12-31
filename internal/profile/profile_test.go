package profile

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/encedo/encedo-wg-hsm/internal/descr"
)

func key(start byte) (k [32]byte) {
	for i := range k {
		k[i] = start + byte(i)
	}
	return k
}

// The typical client of docs/WG-CONFIG-TLV.md, with the key held in the HEM.
func typical() Profile {
	return Profile{
		Addrs: []netip.Prefix{netip.MustParsePrefix("10.2.1.97/28")},
		Peers: []Peer{{
			PubKey:     key(0x41),
			Endpoint:   descr.Endpoint{Host: "wg.ence.do", Port: 51820},
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.2.0.1/32")},
			Keepalive:  25,
		}},
	}
}

// The bytes the format document gives for this configuration, minus its
// PRIVATE_KEY, under this record's own framing.
func TestTypicalMatchesTheDocument(t *testing.T) {
	got, err := typical().Encode()
	if err != nil {
		t.Fatal(err)
	}
	want := "45545357474301" + // "ETSWGC" version 1
		"01050a0201611c" + // ADDR4 10.2.1.97/28
		"3020" + hex.EncodeToString(func() []byte { k := key(0x41); return k[:] }()) +
		"120cca6c77672e656e63652e646f" + // ENDPOINT_HOST 51820 wg.ence.do
		"13050a02000120" + // AIP4 10.2.0.1/32
		"150119" // KEEPALIVE 25
	if hex.EncodeToString(got) != want {
		t.Fatalf("encoding\n got %x\nwant %s", got, want)
	}
	// 68 B in the document without the key, plus the longer magic here.
	if len(got) != 68+len(Magic)-2 {
		t.Errorf("size %d, want %d", len(got), 68+len(Magic)-2)
	}
}

func TestRoundTrip(t *testing.T) {
	cases := map[string]Profile{
		"typical": typical(),
		"everything": {
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.7/24"),
				netip.MustParsePrefix("fd00::7/64"),
			},
			MTU:        1380,
			DNS:        []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("fd00::1")},
			ListenPort: 51820,
			Peers: []Peer{
				{
					PubKey:     key(1),
					Endpoint:   descr.Endpoint{IP: netip.MustParseAddr("203.0.113.1"), Port: 51820},
					AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
					Keepalive:  300, // the 2-byte form
				},
				{
					PubKey:     key(2),
					Endpoint:   descr.Endpoint{IP: netip.MustParseAddr("2001:db8::1"), Port: 443},
					AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
				},
			},
		},
	}
	for name, p := range cases {
		b, err := p.Encode()
		if err != nil {
			t.Fatalf("%s: encode: %v", name, err)
		}
		got, err := Decode(b)
		if err != nil {
			t.Fatalf("%s: decode: %v", name, err)
		}
		if !reflect.DeepEqual(got, p) {
			t.Errorf("%s: round trip\n got %+v\nwant %+v", name, got, p)
		}
		again, _ := got.Encode()
		if !bytes.Equal(again, b) {
			t.Errorf("%s: re-encoding differs", name)
		}
	}
}

// What fits in 255 bytes decides how many peers a profile can name; the
// error says by how much it is over.
func TestSizeLimit(t *testing.T) {
	p := typical()
	for i := 0; len(p.Peers) < 3; i++ {
		q := p.Peers[0]
		q.PubKey = key(byte(0x80 + 32*i))
		q.Endpoint.Host = "vpn" + string(rune('a'+i)) + ".example.com"
		p.Peers = append(p.Peers, q)
	}
	if b, err := p.Encode(); err != nil {
		t.Fatalf("three peers with host names should fit: %v", err)
	} else if len(b) > MaxSize {
		t.Fatalf("%d bytes", len(b))
	}
	for len(p.Peers) < 4 {
		q := p.Peers[0]
		q.PubKey = key(0xF0)
		q.Endpoint.Host = "vpnd.example.com"
		p.Peers = append(p.Peers, q)
	}
	if _, err := p.Encode(); err == nil || !strings.Contains(err.Error(), "over the 255-byte limit") {
		t.Fatalf("four peers with host names: err = %v, want the overflow named", err)
	}
}

func TestEncodeRefuses(t *testing.T) {
	bad := map[string]func(*Profile){
		"no address":     func(p *Profile) { p.Addrs = nil },
		"no peer":        func(p *Profile) { p.Peers = nil },
		"no endpoint":    func(p *Profile) { p.Peers[0].Endpoint = descr.Endpoint{} },
		"port 0":         func(p *Profile) { p.Peers[0].Endpoint.Port = 0 },
		"no allowed ips": func(p *Profile) { p.Peers[0].AllowedIPs = nil },
		"ip as host":     func(p *Profile) { p.Peers[0].Endpoint.Host = "192.0.2.1" },
		"bad host":       func(p *Profile) { p.Peers[0].Endpoint.Host = "wg_ence.do" },
		"repeated key":   func(p *Profile) { p.Peers = append(p.Peers, p.Peers[0]) },
	}
	for name, mutate := range bad {
		p := typical()
		mutate(&p)
		if _, err := p.Encode(); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
}

func TestDecodeRefuses(t *testing.T) {
	good, err := typical().Encode()
	if err != nil {
		t.Fatal(err)
	}
	hdr := good[:headerLen]
	peer := good[headerLen+7:] // after ADDR4
	addr := good[headerLen : headerLen+7]
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

	bad := map[string][]byte{
		"wrong magic":       cat([]byte("WG:if:\x01"), good[headerLen:]),
		"wrong version":     cat([]byte(Magic+"\x02"), good[headerLen:]),
		"too long":          cat(good, bytes.Repeat([]byte{0x04, 0x04, 1, 1, 1, 1}, 40)),
		"truncated":         good[:len(good)-1],
		"trailing byte":     cat(good, []byte{0x15}),
		"private key":       cat(hdr, addr, []byte{0x08, 32}, make([]byte, 32), peer),
		"psk":               cat(good, []byte{0x17, 32}, make([]byte, 32)),
		"script":            cat(hdr, addr, []byte{0x0C, 2, 'l', 's'}, peer),
		"unknown tag":       cat(hdr, addr, []byte{0x40, 0}, peer),
		"descending":        cat(hdr, []byte{0x03, 2, 0x05, 0x00}, addr, peer),
		"peer tag in iface": cat(hdr, addr, []byte{0x15, 1, 25}, peer),
		"iface tag in peer": cat(good, []byte{0x04, 4, 1, 1, 1, 1}),
		"no address":        cat(hdr, peer),
		"no peer":           cat(hdr, addr),
		"mtu 0":             cat(hdr, addr, []byte{0x03, 2, 0, 0}, peer),
		"two mtus":          cat(hdr, addr, []byte{0x03, 2, 5, 0, 0x03, 2, 5, 0}, peer),
		"keepalive 0":       cat(good[:len(good)-1], []byte{0}),
		"short keepalive2":  cat(good[:len(good)-3], []byte{0x15, 2, 0, 25}),
		"two endpoints": cat(hdr, addr, []byte{0x30, 32}, make([]byte, 32),
			[]byte{0x10, 6, 1, 2, 3, 4, 0, 1, 0x11, 18}, make([]byte, 16), []byte{0, 1},
			[]byte{0x13, 5, 10, 0, 0, 0, 8}),
		"prefix /33": cat(hdr, []byte{0x01, 5, 10, 0, 0, 1, 33}, peer),
		"v4 in v6":   cat(hdr, []byte{0x02, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 1, 24}, peer),
	}
	for name, b := range bad {
		if _, err := Decode(b); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
}

func TestIsProfile(t *testing.T) {
	if !IsProfile([]byte(Magic + "\x01")) {
		t.Error("magic not recognised")
	}
	if IsProfile([]byte("WG:if:\x02")) {
		t.Error("an interface record taken for a profile")
	}
}

// An editable profile: a wrapped PSK in a peer section and the MAC last; the
// MAC covers everything before it, and the identity's key.
func TestEditableProfile(t *testing.T) {
	p := typical()
	p.Peers[0].PSKWrapped = bytes.Repeat([]byte{0xAB}, PSKWrappedLen)
	unsigned, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	p.HasMAC = true
	p.MAC = [MACLen]byte{1, 2, 3}
	signed, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(Unsigned(signed), unsigned) {
		t.Error("Unsigned does not give back the record before its MAC")
	}
	if !bytes.Equal(Unsigned(unsigned), unsigned) {
		t.Error("Unsigned changed a record without a MAC")
	}
	got, err := Decode(signed)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, p) {
		t.Errorf("round trip\n got %+v\nwant %+v", got, p)
	}
	pub := key(9)
	msg := MACMessage(pub, unsigned)
	if !bytes.HasPrefix(msg, []byte(MACDomain)) || !bytes.HasSuffix(msg, unsigned) ||
		!bytes.Equal(msg[len(MACDomain):len(MACDomain)+32], pub[:]) {
		t.Error("MACMessage is not domain || public key || record")
	}

	notLast := append(append([]byte(nil), signed...), 0x13, 5, 10, 0, 0, 0, 8)
	if _, err := Decode(notLast); err == nil {
		t.Error("a MAC followed by more TLVs decoded")
	}
	shortPSK := append(append([]byte(nil), unsigned...), 0x16, 2, 1, 2)
	if _, err := Decode(shortPSK); err == nil {
		t.Error("a 2-byte PSK_WRAPPED decoded")
	}
}
