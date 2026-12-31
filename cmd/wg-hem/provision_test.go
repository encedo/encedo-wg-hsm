package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/curve25519"

	"github.com/encedo/encedo-wg-hsm/internal/config"
	"github.com/encedo/encedo-wg-hsm/internal/descr"
	"github.com/encedo/encedo-wg-hsm/internal/mac"
	"github.com/encedo/encedo-wg-hsm/internal/policy"
	"github.com/encedo/encedo-wg-hsm/internal/profile"
	"github.com/encedo/encedo-wg-hsm/internal/provision"
)

// fakeHEM is enough of the device to run provisioning end to end: it records
// what it was asked to store so a test can check the bytes that would land in a
// real HEM, and it computes real HMACs so the read-back verification is not a
// rubber stamp.
type fakeHEM struct {
	mu sync.Mutex

	ifKID    string
	ifLabel  string
	ifPub    [32]byte
	macKey   []byte            // stands in for the self-ECDH key
	stored   map[string][]byte // kid -> descr
	peerKeys map[string][]byte // kid -> public key
	imported []importCall
	wraps    []map[string]any
	hashes   []map[string]any
	verifies []map[string]any
	updates  []map[string]any
	scopes   []string
	deleted  []string

	// requireSearchToken makes the device refuse an anonymous key search, as it
	// does when allow_keysearch is off.
	requireSearchToken bool

	// refuseImport fails every peer import, which is how a test reaches the
	// window between the identity key being created and the interface record
	// being written - the only window in which provisioning owns what it made.
	refuseImport bool

	ecdhs int

	// oldFW is firmware before 1.3, which has no mode ECDH_RAW and answers 400 to
	// it. ifRaw is the identity key's RAW flag: set by a create with that mode,
	// or by a test standing in for a key that has it. A raw ECDH with a key
	// without it is 403. modes records the mode of every create.
	oldFW bool
	ifRaw bool
	modes []string

	// fw13 is firmware 1.3: it knows ECDH_RAW but not DESCR_RO, ignores a mode
	// longer than 16 characters (so "ECDH_RAW,DESCR_RO" makes a plain key) and
	// stores at most 128 bytes of descr. Without it the fake is 1.4. ifRO is
	// the identity key's DESCR_RO flag.
	fw13 bool
	ifRO bool
}

type importCall struct {
	kid    string
	label  string
	pubKey []byte
	descr  []byte
}

// ifType is the identity key's type string as the device reports it: a key
// made by create carries ATT, DESCR_RO right after it.
func (f *fakeHEM) ifType() string {
	flags := []string{"ATT"}
	if f.ifRO {
		flags = append(flags, "DESCR_RO")
	}
	flags = append(flags, "PKEY", "ECDH")
	if f.ifRaw {
		flags = append(flags, "ECDH_RAW")
	}
	return strings.Join(append(flags, "CURVE25519"), ",")
}

// peerKID mirrors the device: the identifier is the leading 16 bytes of the
// public key's SHA-1.
func peerKID(pubKey []byte) string {
	return descr.KID(pubKey)
}

// search answers a prefix search over the descr field, the way the device does:
// the pattern arrives as "^" followed by base64 of the bytes to match.
func (f *fakeHEM) search(w http.ResponseWriter, r *http.Request) {
	if f.requireSearchToken && r.Header.Get("Authorization") == "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	body := f.body(r)
	pattern, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(body["descr"].(string), "^"))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	type entry struct {
		KID   string `json:"kid"`
		Label string `json:"label"`
		Type  string `json:"type"`
		Descr string `json:"descr"`
	}
	var list []entry
	switch string(pattern) {
	case descr.MagicInterface, profile.Magic:
		if d, ok := f.stored[f.ifKID]; ok && bytes.HasPrefix(d, pattern) {
			list = append(list, entry{KID: f.ifKID, Label: f.ifLabel, Type: f.ifType(),
				Descr: base64.StdEncoding.EncodeToString(d)})
		}
	case descr.MagicPeer:
		for _, imp := range f.imported {
			if bytes.HasPrefix(imp.descr, pattern) {
				list = append(list, entry{KID: imp.kid, Label: imp.label, Type: "ECDH,CURVE25519",
					Descr: base64.StdEncoding.EncodeToString(imp.descr)})
			}
		}
	}

	total := len(list)
	offset := 0
	if v, ok := body["offset"].(float64); ok {
		offset = int(v)
	}
	if offset > len(list) {
		offset = len(list)
	}
	list = list[offset:]

	resp := map[string]any{"offset": offset, "total": total, "listed": len(list), "list": list}
	out, _ := json.Marshal(resp)
	w.Write(out)
}

func newFakeHEM(t *testing.T) (*fakeHEM, *httptest.Server) {
	t.Helper()
	f := &fakeHEM{
		macKey:   []byte("self-ecdh-key-that-never-leaves!"),
		stored:   map[string][]byte{},
		peerKeys: map[string][]byte{},
	}
	// A deterministic Curve25519 public key for the identity.
	seed := bytes.Repeat([]byte{7}, 32)
	pub, err := curve25519.X25519(seed, curve25519.Basepoint)
	if err != nil {
		t.Fatalf("deriving a test public key: %v", err)
	}
	copy(f.ifPub[:], pub)

	// The identifier is derived from the key, because that is what a device
	// does: KID = SHA-1(pubkey)[0:16], section 3. A made-up one made this fake disagree
	// with every real appliance about the one relationship the client checks.
	f.ifKID = descr.KID(f.ifPub[:])

	srv := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeHEM) body(r *http.Request) map[string]any {
	raw, _ := io.ReadAll(r.Body)
	m := map[string]any{}
	_ = json.Unmarshal(raw, &m)
	return m
}

func (f *fakeHEM) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	b64 := base64.StdEncoding.EncodeToString

	switch {
	case r.URL.Path == "/api/system/checkin" && r.Method == "GET":
		io.WriteString(w, `{"check":"challenge"}`)
	case r.URL.Path == "/checkin": // the broker leg
		io.WriteString(w, `{"checked":"ok"}`)
	case r.URL.Path == "/api/system/checkin" && r.Method == "POST":
		io.WriteString(w, `{"status":"OK"}`)

	case r.URL.Path == "/api/auth/token" && r.Method == "GET":
		// spk must be a usable X25519 point or the SDK cannot finish the eJWT.
		io.WriteString(w, `{"eid":"device-1","jti":"j","spk":"`+
			b64(curve25519.Basepoint)+`","exp":0,"lbl":"test"}`)
	case r.URL.Path == "/api/auth/token" && r.Method == "POST":
		body := f.body(r)
		// Record the scope so the test can check which authorities were asked for.
		if ejwt, ok := body["auth"].(string); ok {
			if parts := strings.Split(ejwt, "."); len(parts) == 3 {
				if payload, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
					// One entry per request: a multi-scope request
					// (DEV-436) is recorded as its values joined by '+'.
					var claims struct {
						Scope json.RawMessage `json:"scope"`
					}
					_ = json.Unmarshal(payload, &claims)
					var one string
					var many []string
					if json.Unmarshal(claims.Scope, &one) == nil {
						f.scopes = append(f.scopes, one)
					} else if json.Unmarshal(claims.Scope, &many) == nil {
						f.scopes = append(f.scopes, strings.Join(many, "+"))
					}
				}
			}
		}
		io.WriteString(w, `{"token":"jwt"}`)

	case r.URL.Path == "/api/keymgmt/create":
		body := f.body(r)
		mode, _ := body["mode"].(string)
		f.modes = append(f.modes, mode)
		if mode != "" && f.oldFW {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		d := []byte(nil)
		if s, ok := body["descr"].(string); ok && s != "" {
			d, _ = base64.StdEncoding.DecodeString(s)
		}
		limit := 255
		if f.fw13 {
			limit = 128
			if len(mode) > 16 {
				mode = "" // ignored, as 1.3 does
			}
		}
		if len(d) > limit {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		names := strings.Split(mode, ",")
		f.ifRaw = slices.Contains(names, "ECDH_RAW")
		f.ifRO = slices.Contains(names, "DESCR_RO")
		if d != nil {
			f.stored[f.ifKID] = d
		}
		f.ifLabel, _ = body["label"].(string)
		io.WriteString(w, `{"kid":"`+f.ifKID+`"}`)
	case strings.HasPrefix(r.URL.Path, "/api/keymgmt/get/"):
		kid := strings.TrimPrefix(r.URL.Path, "/api/keymgmt/get/")
		key := f.ifPub[:]
		if kid != f.ifKID {
			pk, ok := f.peerKeys[kid]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				io.WriteString(w, `{"error":"no such key"}`)
				return
			}
			key = pk
		}
		typ := "ECDH,CURVE25519"
		if kid == f.ifKID {
			typ = f.ifType()
		}
		io.WriteString(w, `{"pubkey":"`+b64(key)+`","type":"`+typ+`","updated":1}`)
	case r.URL.Path == "/api/keymgmt/import":
		if f.refuseImport {
			w.WriteHeader(http.StatusInsufficientStorage)
			io.WriteString(w, `{"error":"repository full"}`)
			return
		}
		body := f.body(r)
		pk, _ := base64.StdEncoding.DecodeString(body["pubkey"].(string))
		d, _ := base64.StdEncoding.DecodeString(body["descr"].(string))
		label, _ := body["label"].(string)
		kid := peerKID(pk)
		// The device computes the identifier from the key and refuses a second
		// import of one it already holds.
		if _, exists := f.peerKeys[kid]; exists {
			w.WriteHeader(http.StatusNotAcceptable)
			io.WriteString(w, `{"error":"key already in repository"}`)
			return
		}
		f.peerKeys[kid] = pk
		f.imported = append(f.imported, importCall{kid: kid, label: label, pubKey: pk, descr: d})
		io.WriteString(w, `{"kid":"`+kid+`"}`)
	case r.URL.Path == "/api/keymgmt/search":
		f.search(w, r)
	case strings.HasPrefix(r.URL.Path, "/api/keymgmt/delete/") && r.Method == "DELETE":
		kid := strings.TrimPrefix(r.URL.Path, "/api/keymgmt/delete/")
		f.deleted = append(f.deleted, kid)
		delete(f.stored, kid)
		delete(f.peerKeys, kid)
		for i, imp := range f.imported {
			if imp.kid == kid {
				f.imported = append(f.imported[:i:i], f.imported[i+1:]...)
				break
			}
		}
		io.WriteString(w, `{}`)
	case r.URL.Path == "/api/keymgmt/update":
		body := f.body(r)
		kid, _ := body["kid"].(string)
		if _, hasDescr := body["descr"]; hasDescr && kid == f.ifKID && f.ifRO {
			w.WriteHeader(http.StatusConflict)
			return
		}
		f.updates = append(f.updates, body)
		d, _ := base64.StdEncoding.DecodeString(body["descr"].(string))
		// A peer's record lives with its import, so an update has to land there
		// or a later search would hand back the version before the change.
		updated := false
		for i, imp := range f.imported {
			if imp.kid == kid {
				f.imported[i].descr = d
				if label, ok := body["label"].(string); ok && label != "" {
					f.imported[i].label = label
				}
				updated = true
				break
			}
		}
		if !updated {
			f.stored[kid] = d
		}
		io.WriteString(w, `{}`)

	case r.URL.Path == "/api/crypto/cipher/wrap":
		body := f.body(r)
		f.wraps = append(f.wraps, body)
		io.WriteString(w, `{"wrapped":"`+b64(bytes.Repeat([]byte{0x5A}, descr.PSKWrappedLen))+`"}`)

	case r.URL.Path == "/api/crypto/ecdh":
		body := f.body(r)
		f.ecdhs++
		if _, hashed := body["alg"]; !hashed && !f.ifRaw {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		io.WriteString(w, `{"ecdh":"`+b64(bytes.Repeat([]byte{0x33}, 32))+`"}`)

	case r.URL.Path == "/api/crypto/hmac/hash":
		body := f.body(r)
		f.hashes = append(f.hashes, body)
		msg, _ := base64.StdEncoding.DecodeString(body["msg"].(string))
		io.WriteString(w, `{"mac":"`+b64(f.hmac(msg))+`"}`)
	case r.URL.Path == "/api/crypto/hmac/verify":
		body := f.body(r)
		f.verifies = append(f.verifies, body)
		msg, _ := base64.StdEncoding.DecodeString(body["msg"].(string))
		got, _ := base64.StdEncoding.DecodeString(body["mac"].(string))
		// Firmware 1.3: the verdict is in a 200 body, never an HTTP error.
		if !hmac.Equal(got, f.hmac(msg)) {
			io.WriteString(w, `{"verified":false}`)
			return
		}
		io.WriteString(w, `{"verified":true}`)

	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeHEM) hmac(msg []byte) []byte {
	m := hmac.New(sha256.New, f.macKey)
	m.Write(msg)
	return m.Sum(nil)
}

// runProvision drives cmdProvision with the passphrase prompt stubbed out and
// stdout captured.
func runProvision(t *testing.T, args ...string) (stdout string, err error) {
	t.Helper()
	old := readPassphrase
	readPassphrase = func() ([]byte, error) { return []byte("passphrase"), nil }
	defer func() { readPassphrase = old }()

	r, w, perr := os.Pipe()
	if perr != nil {
		t.Fatalf("pipe: %v", perr)
	}
	oldStdout := os.Stdout
	os.Stdout = w

	err = cmdProvision(args)

	os.Stdout = oldStdout
	w.Close()
	out, _ := io.ReadAll(r)
	r.Close()
	return string(out), err
}

const peerKeyA = "i14L0qgxykUZL7GVV2x/hBXwuvbcXbcv+TIEp60Pk0M="
const peerKeyB = "9Sq9OSCbaKMqvV6MDwo1sVoYUqyBRcqCPEHEHZ2Zvhc="

func TestProvisionWritesAnAuthenticatedTree(t *testing.T) {
	f, srv := newFakeHEM(t)

	out, err := runProvision(t,
		"-hem", srv.URL, "-broker", srv.URL, "-insecure", "-tree",
		"-address", "10.0.0.7/32",
		"-dns", "10.0.0.1",
		"-mtu", "1380",
		"-peer", "pubkey="+peerKeyA+",endpoint=203.0.113.1:51820,allowed-ips=10.0.0.0/24,keepalive=25,label=hq",
		"-peer", "pubkey="+peerKeyB+",endpoint=vpn.example.com:51820,allowed-ips=0.0.0.0/0,label=backup",
	)
	if err != nil {
		t.Fatalf("provision: %v", err)
	}

	// stdout carries the public key and nothing else, so it can be piped.
	want := base64.StdEncoding.EncodeToString(f.ifPub[:])
	if strings.TrimSpace(out) != want {
		t.Errorf("stdout = %q, want just the public key %q", out, want)
	}

	if len(f.imported) != 2 {
		t.Fatalf("imported %d peers, want 2", len(f.imported))
	}
	if f.imported[0].label != "hq" || f.imported[1].label != "backup" {
		t.Errorf("labels = %q, %q", f.imported[0].label, f.imported[1].label)
	}

	// The peer records must decode to what was asked for on the command line.
	p0, err := descr.DecodePeer(f.imported[0].descr)
	if err != nil {
		t.Fatalf("peer 0 descr: %v", err)
	}
	if p0.Endpoint.String() != "203.0.113.1:51820" || p0.Keepalive != 25 {
		t.Errorf("peer 0 = %+v", p0)
	}
	if len(p0.AllowedIPs) != 1 || p0.AllowedIPs[0].String() != "10.0.0.0/24" {
		t.Errorf("peer 0 allowed-ips = %v", p0.AllowedIPs)
	}
	if p0.PSKWrapped != nil {
		t.Error("no PSK was requested, so none should be stored")
	}
	p1, err := descr.DecodePeer(f.imported[1].descr)
	if err != nil {
		t.Fatalf("peer 1 descr: %v", err)
	}
	if p1.Endpoint.String() != "vpn.example.com:51820" {
		t.Errorf("peer 1 endpoint = %s", p1.Endpoint.String())
	}

	// The interface record must be stored with a MAC and with the references in
	// the order the flags were given - that order is the failover priority.
	stored := f.stored[f.ifKID]
	if stored == nil {
		t.Fatal("no interface record was written")
	}
	ifRec, err := descr.DecodeInterface(stored)
	if err != nil {
		t.Fatalf("interface descr: %v", err)
	}
	if !ifRec.HasMAC {
		t.Fatal("the interface record was stored without a MAC")
	}
	if ifRec.MTU != 1380 || len(ifRec.Addrs) != 1 || ifRec.Addrs[0].String() != "10.0.0.7/32" {
		t.Errorf("interface record = %+v", ifRec)
	}
	keyA, _ := base64.StdEncoding.DecodeString(peerKeyA)
	keyB, _ := base64.StdEncoding.DecodeString(peerKeyB)
	if len(ifRec.PeerRefs) != 2 ||
		ifRec.PeerRefs[0] != descr.MakePeerRef(keyA) ||
		ifRec.PeerRefs[1] != descr.MakePeerRef(keyB) {
		t.Errorf("peer references are not in flag order: %x", ifRec.PeerRefs)
	}

	// The MAC key is the identity key against itself, never a peer's key.
	if len(f.hashes) != 1 {
		t.Fatalf("%d hmac/hash calls, want 1", len(f.hashes))
	}
	if f.hashes[0]["kid"] != f.ifKID || f.hashes[0]["ext_kid"] != f.ifKID {
		t.Errorf("hmac kid/ext_kid = %v/%v, want both %s",
			f.hashes[0]["kid"], f.hashes[0]["ext_kid"], f.ifKID)
	}

	// What was signed must be the canonical message over what was stored.
	var records []mac.PeerRecord
	for _, imp := range f.imported {
		var pr mac.PeerRecord
		copy(pr.PubKey[:], imp.pubKey)
		pr.Descr, err = descr.Normalize(imp.descr)
		if err != nil {
			t.Fatalf("normalize: %v", err)
		}
		records = append(records, pr)
	}
	storedNorm, err := descr.Normalize(stored)
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	expected, err := mac.Canonical(f.ifPub, storedNorm, records)
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	signed, _ := base64.StdEncoding.DecodeString(f.hashes[0]["msg"].(string))
	if !bytes.Equal(signed, expected) {
		t.Error("the signed message is not the canonical message over the stored records")
	}
	if !hmac.Equal(ifRec.MAC[:], f.hmac(expected)) {
		t.Error("the stored MAC does not match the canonical message")
	}

	// Every update carries a label beside the description: that is the shape the
	// reference suite uses, and a device rejected the description-only form.
	if len(f.updates) == 0 {
		t.Fatal("the interface record was never written")
	}
	for i, u := range f.updates {
		if label, _ := u["label"].(string); label == "" {
			t.Errorf("update %d sent no label: %v", i, u)
		}
	}

	// Provisioning verifies its own work before reporting success.
	if len(f.verifies) != 1 {
		t.Errorf("%d hmac/verify calls, want 1 - the written tree must be read back", len(f.verifies))
	}

	// Only the authorities the job needs, in two requests (DEV-436): the first
	// carries everything known up front, the second the new key's own scope,
	// whose KID is the device's answer to the first. keymgmt:get pays for the
	// check that a peer is not already in the device, which has to happen
	// before an import that would be refused anyway. No keymgmt:del: that is
	// asked for only to clean up a run that failed.
	wantScopes := []string{"keymgmt:gen+keymgmt:get+keymgmt:imp+keymgmt:upd", "keymgmt:use:" + f.ifKID}
	if strings.Join(f.scopes, ",") != strings.Join(wantScopes, ",") {
		t.Errorf("scopes = %v, want %v", f.scopes, wantScopes)
	}
}

func TestProvisionWrapsThePSKUnderSelfECDH(t *testing.T) {
	f, srv := newFakeHEM(t)

	out, err := runProvision(t,
		"-hem", srv.URL, "-broker", srv.URL, "-insecure", "-tree",
		"-address", "10.0.0.7/32",
		"-psk", "generate",
		"-peer", "pubkey="+peerKeyA+",endpoint=203.0.113.1:51820,allowed-ips=0.0.0.0/0",
	)
	if err != nil {
		t.Fatalf("provision: %v", err)
	}

	if len(f.wraps) != 1 {
		t.Fatalf("%d wrap calls, want 1", len(f.wraps))
	}
	w := f.wraps[0]
	if w["kid"] != f.ifKID || w["ext_kid"] != f.ifKID {
		t.Errorf("wrap kid/ext_kid = %v/%v, want both %s - a peer's key would expose the KEK",
			w["kid"], w["ext_kid"], f.ifKID)
	}
	// The context names the peer the wrap belongs to, so a ciphertext lifted
	// into another peer's record derives a different key and fails to unwrap.
	wantCtx := config.PSKContext(descr.KID(mustKey(t, peerKeyA)))
	if w["hkdf_ctx"] != base64.StdEncoding.EncodeToString(wantCtx) {
		t.Errorf("wrap hkdf_ctx = %v, want %s", w["hkdf_ctx"], wantCtx)
	}
	if len(wantCtx) > 64 {
		t.Errorf("the context is %d bytes, over the device's 64", len(wantCtx))
	}
	if w["alg"] != config.WrapAlg {
		t.Errorf("wrap alg = %v, want %s", w["alg"], config.WrapAlg)
	}
	// The PSK itself must never appear in a descr in the clear.
	sent, _ := base64.StdEncoding.DecodeString(w["msg"].(string))
	if len(sent) != pskLen {
		t.Errorf("wrapped %d bytes, want %d", len(sent), pskLen)
	}
	p, err := descr.DecodePeer(f.imported[0].descr)
	if err != nil {
		t.Fatalf("peer descr: %v", err)
	}
	if len(p.PSKWrapped) != descr.PSKWrappedLen {
		t.Fatalf("peer record has no wrapped PSK")
	}
	if bytes.Contains(f.imported[0].descr, sent) {
		t.Error("the plaintext PSK appears in the stored peer record")
	}

	// A generated key has to be shown, once, or the other end cannot use it.
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[1], "psk=") {
		t.Fatalf("stdout = %q, want the public key then psk=<base64>", out)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(lines[1], "psk="))
	if err != nil || len(raw) != pskLen {
		t.Errorf("psk line does not carry a %d-byte key: %v", pskLen, err)
	}
	if bytes.Equal(raw, make([]byte, pskLen)) {
		t.Error("the generated PSK is all zeros")
	}
}

func TestProvisionValidatesBeforeTouchingTheDevice(t *testing.T) {
	f, srv := newFakeHEM(t)

	cases := []struct {
		name string
		args []string
		want string
	}{
		{"no address", []string{"-peer", "pubkey=" + peerKeyA + ",endpoint=1.2.3.4:1,allowed-ips=0.0.0.0/0"},
			"-address is required"},
		{"no peer", []string{"-address", "10.0.0.7/32"}, "-peer is required"},
		{"bad peer key", []string{"-address", "10.0.0.7/32", "-peer", "pubkey=zz,endpoint=1.2.3.4:1,allowed-ips=0.0.0.0/0"},
			"base64"},
		{"duplicate peer", []string{"-address", "10.0.0.7/32",
			"-peer", "pubkey=" + peerKeyA + ",endpoint=1.2.3.4:1,allowed-ips=0.0.0.0/0",
			"-peer", "pubkey=" + peerKeyA + ",endpoint=5.6.7.8:1,allowed-ips=10.0.0.0/8"},
			"duplicate public key"},
		{"psk on the command line", []string{"-address", "10.0.0.7/32", "-psk", "c2VjcmV0",
			"-peer", "pubkey=" + peerKeyA + ",endpoint=1.2.3.4:1,allowed-ips=0.0.0.0/0"},
			"visible in the process list"},
		// Enough routes to overflow any supported record size. The overflow has
		// to be caught before anything is stored, or a peer would be imported
		// with no interface record referencing it.
		{"peer over budget", []string{"-address", "10.0.0.7/32",
			"-peer", "pubkey=" + peerKeyA + ",endpoint=203.0.113.1:51820" +
				strings.Repeat(",allowed-ips=10.0.0.0/24", 18)},
			fmt.Sprintf("over the %d-byte limit", descr.Size)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"-hem", srv.URL, "-broker", srv.URL, "-insecure", "-tree"}, tc.args...)
			_, err := runProvision(t, args...)
			if err == nil {
				t.Fatal("expected rejection")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error should mention %q, got: %v", tc.want, err)
			}
			var ee *exitError
			if !asExit(err, &ee) || ee.code != exitUsage {
				t.Errorf("want exit code %d for a usage error, got %v", exitUsage, err)
			}
			f.mu.Lock()
			touched := len(f.imported) > 0 || len(f.stored) > 0
			f.mu.Unlock()
			if touched {
				t.Error("a rejected command must not have written anything to the device")
			}
		})
	}
}

func asExit(err error, target **exitError) bool {
	ee, ok := err.(*exitError)
	if ok {
		*target = ee
	}
	return ok
}

// A run that creates an identity key and then fails before the interface record
// is written owns that key: no record names it, and `wipe` finds keys by the
// WG: prefix, so nothing afterwards can identify it as litter.
func TestProvisionRemovesTheIdentityKeyItCouldNotFinish(t *testing.T) {
	f, srv := newFakeHEM(t)
	f.refuseImport = true

	_, err := runProvision(t,
		"-hem", srv.URL, "-broker", srv.URL, "-insecure", "-tree",
		"-address", "10.0.0.7/32",
		"-peer", "pubkey="+peerKeyA+",endpoint=203.0.113.1:51820,allowed-ips=10.0.0.0/24")
	if err == nil {
		t.Fatal("a refused import should have failed provisioning")
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.deleted) != 1 || f.deleted[0] != f.ifKID {
		t.Fatalf("identity key %s should have been removed; deleted = %v", f.ifKID, f.deleted)
	}
}

// Firmware 1.3 returns the raw ECDH secret for a key of mode ECDH_RAW, so
// that is the key provisioning creates - and the only one.
func TestProvisionCreatesAnECDHRawKey(t *testing.T) {
	f, srv := newFakeHEM(t)

	if _, err := runProvision(t,
		"-hem", srv.URL, "-broker", srv.URL, "-insecure", "-tree",
		"-address", "10.0.0.7/32",
		"-peer", "pubkey="+peerKeyA+",endpoint=203.0.113.1:51820,allowed-ips=10.0.0.0/24"); err != nil {
		t.Fatalf("provision: %v", err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.modes) != 1 || f.modes[0] != "ECDH_RAW" {
		t.Errorf("create modes = %q, want one ECDH_RAW", f.modes)
	}
}

// Firmware before 1.3 has no ECDH_RAW and answers 400 to it. Provisioning stops
// there, says which firmware it needs, and has nothing to take back.
func TestProvisionRefusesFirmwareWithoutECDHRaw(t *testing.T) {
	f, srv := newFakeHEM(t)
	f.oldFW = true

	_, err := runProvision(t,
		"-hem", srv.URL, "-broker", srv.URL, "-insecure", "-tree",
		"-address", "10.0.0.7/32",
		"-peer", "pubkey="+peerKeyA+",endpoint=203.0.113.1:51820,allowed-ips=10.0.0.0/24")
	if !errors.Is(err, policy.ErrNoRawMode) {
		t.Fatalf("err = %v, want the firmware named", err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.modes) != 1 {
		t.Errorf("create modes = %q, want one attempt and no fallback", f.modes)
	}
	if len(f.imported) != 0 || len(f.updates) != 0 || len(f.deleted) != 0 {
		t.Errorf("nothing should be written or removed: %d imports, %d updates, deleted %v",
			len(f.imported), len(f.updates), f.deleted)
	}
}

// A key named with --kid that is not of mode ECDH_RAW can never become one:
// refused before anything is written, and left alone.
func TestProvisionRefusesAReusedKeyWithoutECDHRaw(t *testing.T) {
	f, srv := newFakeHEM(t)

	_, err := runProvision(t,
		"-hem", srv.URL, "-broker", srv.URL, "-insecure", "-tree",
		"-kid", f.ifKID,
		"-address", "10.0.0.7/32",
		"-peer", "pubkey="+peerKeyA+",endpoint=203.0.113.1:51820,allowed-ips=10.0.0.0/24")
	if err == nil || !strings.Contains(err.Error(), "ECDH_RAW") {
		t.Fatalf("err = %v, want the missing mode named", err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.imported) != 0 || len(f.updates) != 0 || len(f.deleted) != 0 || f.ecdhs != 0 {
		t.Errorf("nothing should be done: %d imports, %d updates, %d ECDH, deleted %v",
			len(f.imported), len(f.updates), f.ecdhs, f.deleted)
	}
}

// The converse: a key the caller named with --kid was not created here and is
// not this run's to remove, however the run ends.
func TestProvisionLeavesAReusedIdentityKeyAlone(t *testing.T) {
	f, srv := newFakeHEM(t)
	f.refuseImport = true
	f.ifRaw = true

	_, err := runProvision(t,
		"-hem", srv.URL, "-broker", srv.URL, "-insecure", "-tree",
		"-kid", f.ifKID,
		"-address", "10.0.0.7/32",
		"-peer", "pubkey="+peerKeyA+",endpoint=203.0.113.1:51820,allowed-ips=10.0.0.0/24")
	if err == nil {
		t.Fatal("a refused import should have failed provisioning")
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.deleted) != 0 {
		t.Fatalf("a key passed with --kid must survive; deleted = %v", f.deleted)
	}
}

// A locked profile has its own refusals, all before the device is touched:
// what a description written once at creation cannot hold.
func TestProvisionLockedValidatesBeforeTouchingTheDevice(t *testing.T) {
	f, srv := newFakeHEM(t)
	peer := "pubkey=" + peerKeyA + ",endpoint=203.0.113.1:51820,allowed-ips=10.0.0.0/24"
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"reused key", []string{"-kid", f.ifKID, "-peer", peer}, "cannot reuse a key"},
		{"psk", []string{"-psk", "generate", "-peer", peer}, "no pre-shared key"},
		{"adopt", []string{"-adopt", "-peer", peer}, "nothing to adopt"},
		{"duplicate peer", []string{"-peer", peer, "-peer", peer}, "repeats a public key"},
		{"over 255 bytes", []string{"-peer", peer + strings.Repeat(",allowed-ips=10.0.0.0/24", 32)},
			"over the 255-byte limit"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"-hem", srv.URL, "-broker", srv.URL, "-insecure",
				"-address", "10.0.0.7/32"}, tc.args...)
			_, err := runProvision(t, args...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.modes) != 0 || len(f.stored) != 0 {
				t.Error("a rejected command must not have reached the device")
			}
		})
	}
}

// The default: one create with the whole profile as the key's description and
// mode ECDH_RAW,DESCR_RO, nothing imported, nothing updated, and the profile
// read back by verify as a locked one.
func TestProvisionWritesALockedProfile(t *testing.T) {
	f, srv := newFakeHEM(t)
	out, err := runProvision(t,
		"-hem", srv.URL, "-broker", srv.URL, "-insecure",
		"-address", "10.0.0.7/32", "-dns", "10.0.0.1",
		"-peer", "pubkey="+peerKeyA+",endpoint=203.0.113.1:51820,allowed-ips=10.0.0.0/24,keepalive=25",
		"-peer", "pubkey="+peerKeyB+",endpoint=vpn.example.com:51820,allowed-ips=0.0.0.0/0")
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	f.mu.Lock()
	modes, imports, updates := f.modes, len(f.imported), len(f.updates)
	stored := f.stored[f.ifKID]
	f.mu.Unlock()
	if len(modes) != 1 || modes[0] != "ECDH_RAW,DESCR_RO" {
		t.Errorf("create modes = %q, want one ECDH_RAW,DESCR_RO", modes)
	}
	if imports != 0 || updates != 0 {
		t.Errorf("%d imports, %d updates - a locked profile is one create", imports, updates)
	}
	p, err := profile.Decode(stored)
	if err != nil {
		t.Fatalf("stored profile: %v", err)
	}
	if len(p.Peers) != 2 || p.Peers[1].Endpoint.Host != "vpn.example.com" || p.Peers[0].Keepalive != 25 {
		t.Errorf("stored profile %+v", p)
	}
	if want := base64.StdEncoding.EncodeToString(f.ifPub[:]); strings.TrimSpace(out) != want {
		t.Errorf("stdout %q, want the public key %s", out, want)
	}

	vout, err := runVerify(t, "-hem", srv.URL, "-broker", srv.URL, "-insecure")
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	for _, want := range []string{"interface.locked true", "peer.1.endpoint vpn.example.com:51820",
		"interface.dns 10.0.0.1"} {
		if !strings.Contains(vout, want) {
			t.Errorf("verify output lacks %q:\n%s", want, vout)
		}
	}
}

// Firmware 1.3 ignores the 17-character mode and makes a plain key: the
// profile is read back without DESCR_RO, so the key is deleted again and the
// firmware named.
func TestProvisionLockedRefusesFirmware13(t *testing.T) {
	f, srv := newFakeHEM(t)
	f.fw13 = true
	_, err := runProvision(t,
		"-hem", srv.URL, "-broker", srv.URL, "-insecure",
		"-address", "10.0.0.7/32",
		"-peer", "pubkey="+peerKeyA+",endpoint=203.0.113.1:51820,allowed-ips=10.0.0.0/24")
	if !errors.Is(err, provision.ErrNoLockedMode) {
		t.Fatalf("err = %v, want firmware 1.4 named", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.deleted) != 1 || f.deleted[0] != f.ifKID {
		t.Errorf("the plain key should have been deleted; deleted = %v", f.deleted)
	}
}

// Peers of a locked profile cannot change: the command says so before asking
// the device to write anything.
func TestPeerRefusesALockedProfile(t *testing.T) {
	f, srv := newFakeHEM(t)
	if _, err := runProvision(t, "-hem", srv.URL, "-broker", srv.URL, "-insecure",
		"-address", "10.0.0.7/32",
		"-peer", "pubkey="+peerKeyA+",endpoint=203.0.113.1:51820,allowed-ips=10.0.0.0/24"); err != nil {
		t.Fatal(err)
	}
	_, err := runCmd(t, cmdPeer, "", "remove", "-hem", srv.URL, "-broker", srv.URL, "-insecure", "-pubkey", peerKeyA)
	if err == nil || !strings.Contains(err.Error(), "is locked") {
		t.Fatalf("err = %v, want the profile called locked", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.updates) != 0 {
		t.Errorf("%d updates", len(f.updates))
	}
}

// An editable profile: a key of mode ECDH_RAW without DESCR_RO, the profile
// written by update with a MAC the device computed and a wrapped PSK; verify
// reads it as editable, and peer add, update and remove rewrite it in place -
// the same key, so the servers keep their public key.
func TestEditableProfileLifecycle(t *testing.T) {
	f, srv := newFakeHEM(t)
	dev := []string{"-hem", srv.URL, "-broker", srv.URL, "-insecure"}
	out, err := runProvision(t, append(dev, "-editable", "-psk", "generate",
		"-address", "10.0.0.7/32",
		"-peer", "pubkey="+peerKeyA+",endpoint=203.0.113.1:51820,allowed-ips=10.0.0.0/24")...)
	if err != nil {
		t.Fatalf("provision --editable: %v", err)
	}
	if !strings.Contains(out, "psk=") {
		t.Error("a generated PSK is not shown")
	}
	f.mu.Lock()
	if len(f.modes) != 1 || f.modes[0] != "ECDH_RAW" || f.ifRO {
		t.Errorf("create modes %q, read-only %v - want one ECDH_RAW key, not read-only", f.modes, f.ifRO)
	}
	stored := f.stored[f.ifKID]
	f.mu.Unlock()
	p, err := profile.Decode(stored)
	if err != nil || !p.HasMAC || len(p.Peers[0].PSKWrapped) != profile.PSKWrappedLen {
		t.Fatalf("stored profile %+v, %v - want a MAC and a wrapped PSK", p, err)
	}

	vout, err := runVerify(t, dev...)
	if err != nil || !strings.Contains(vout, "interface.locked false") || !strings.Contains(vout, "peer.0.psk true") {
		t.Fatalf("verify: %v\n%s", err, vout)
	}

	if _, err := runCmd(t, cmdPeer, "", append([]string{"add"}, append(dev, "-peer",
		"pubkey="+peerKeyB+",endpoint=198.51.100.7:51820,allowed-ips=10.1.0.0/24")...)...); err != nil {
		t.Fatalf("peer add: %v", err)
	}
	if _, err := runCmd(t, cmdPeer, "", append([]string{"update"}, append(dev, "-peer",
		"pubkey="+peerKeyB+",endpoint=198.51.100.9:51820,allowed-ips=10.1.0.0/24")...)...); err != nil {
		t.Fatalf("peer update: %v", err)
	}
	vout, err = runVerify(t, dev...)
	if err != nil || !strings.Contains(vout, "peer.1.endpoint 198.51.100.9:51820") || !strings.Contains(vout, "peer.0.psk true") {
		t.Fatalf("verify after add and update: %v\n%s", err, vout)
	}
	if _, err := runCmd(t, cmdPeer, "", append([]string{"remove"}, append(dev, "-pubkey", peerKeyA)...)...); err != nil {
		t.Fatalf("peer remove: %v", err)
	}
	vout, _ = runVerify(t, dev...)
	if strings.Contains(vout, "peer.1.") || !strings.Contains(vout, "peer.0.endpoint 198.51.100.9:51820") {
		t.Errorf("after remove:\n%s", vout)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.modes) != 1 || len(f.imported) != 0 || len(f.deleted) != 0 {
		t.Errorf("%d creates, %d imports, deleted %v - editing must keep the key and import nothing",
			len(f.modes), len(f.imported), f.deleted)
	}
}

// A profile rewritten without the device's MAC - by somebody with
// keymgmt:upd alone - is refused.
func TestEditableProfileRefusesATamperedRecord(t *testing.T) {
	f, srv := newFakeHEM(t)
	dev := []string{"-hem", srv.URL, "-broker", srv.URL, "-insecure"}
	if _, err := runProvision(t, append(dev, "-editable", "-address", "10.0.0.7/32",
		"-peer", "pubkey="+peerKeyA+",endpoint=203.0.113.1:51820,allowed-ips=10.0.0.0/24")...); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	p, _ := profile.Decode(f.stored[f.ifKID])
	p.Peers[0].Endpoint.Port = 4444 // elsewhere, under the old MAC
	f.stored[f.ifKID], _ = p.Encode()
	f.mu.Unlock()
	if _, err := runVerify(t, dev...); err == nil || !strings.Contains(err.Error(), "authentication") {
		t.Fatalf("a tampered profile verified: %v", err)
	}
}
