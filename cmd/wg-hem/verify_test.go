package main

import (
	"encoding/base64"
	"io"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/encedo/encedo-wg-hsm/internal/profile"
)

func mustPrefixes(t *testing.T, cidrs ...string) []netip.Prefix {
	t.Helper()
	var out []netip.Prefix
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			t.Fatalf("ParsePrefix(%q): %v", c, err)
		}
		out = append(out, p)
	}
	return out
}

func runVerify(t *testing.T, args ...string) (stdout string, err error) {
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
	err = cmdVerify(args)
	os.Stdout = oldStdout
	w.Close()
	out, _ := io.ReadAll(r)
	r.Close()
	return string(out), err
}

// provisionInto runs a provisioning pass so the fake device holds a real,
// self-consistent editable profile for verify to read back.
func provisionInto(t *testing.T, srv string, extra ...string) {
	t.Helper()
	args := append([]string{
		"-hem", srv, "-broker", srv, "-insecure", "-editable",
		"-address", "10.0.0.7/32",
		"-peer", "pubkey=" + peerKeyA + ",endpoint=203.0.113.1:51820,allowed-ips=10.0.0.0/24,keepalive=25,label=hq",
		"-peer", "pubkey=" + peerKeyB + ",endpoint=vpn.example.com:51820,allowed-ips=0.0.0.0/0,label=backup",
	}, extra...)
	if _, err := runProvision(t, args...); err != nil {
		t.Fatalf("seed provisioning: %v", err)
	}
}

// provisionWithPSK seeds a profile whose single peer carries a wrapped key.
func provisionWithPSK(t *testing.T, srv string) {
	t.Helper()
	if _, err := runProvision(t,
		"-hem", srv, "-broker", srv, "-insecure", "-editable",
		"-address", "10.0.0.7/32",
		"-psk", "generate",
		"-peer", "pubkey="+peerKeyA+",endpoint=203.0.113.1:51820,allowed-ips=0.0.0.0/0,label=hq",
	); err != nil {
		t.Fatalf("seed provisioning: %v", err)
	}
}

func TestVerifyReadsBackWhatProvisionWrote(t *testing.T) {
	f, srv := newFakeHEM(t)
	provisionInto(t, srv.URL)

	out, err := runVerify(t, "-hem", srv.URL, "-broker", srv.URL, "-insecure")
	if err != nil {
		t.Fatalf("verify: %v", err)
	}

	want := []string{
		"interface.kid " + f.ifKID,
		"interface.pubkey " + base64.StdEncoding.EncodeToString(f.ifPub[:]),
		"interface.address 10.0.0.7/32",
		"interface.mtu 1420", // absent from the profile, so the default applies
		"interface.locked false",
		"peer.0.kid " + profile.KID(mustKey(t, peerKeyA)),
		"peer.0.endpoint 203.0.113.1:51820",
		"peer.0.allowed-ips 10.0.0.0/24",
		"peer.0.keepalive 25",
		"peer.0.psk false",
		"peer.1.endpoint vpn.example.com:51820",
	}
	for _, line := range want {
		if !strings.Contains(out, line) {
			t.Errorf("dump is missing %q\n--- got ---\n%s", line, out)
		}
	}

	// Peer order in the dump is the failover priority: the profile's order.
	if strings.Index(out, "peer.0.endpoint 203.0.113.1") > strings.Index(out, "peer.1.endpoint vpn.example.com") {
		t.Error("peers are not in the profile's order")
	}
}

func TestVerifyReportsATamperedRecord(t *testing.T) {
	f, srv := newFakeHEM(t)
	provisionInto(t, srv.URL)

	// Widen a peer's AllowedIPs after the fact - the change an attacker with
	// write access to the repository would actually want to make, since it
	// redirects traffic without touching any key.
	tamperPeerAllowedIPs(t, f, 0, "0.0.0.0/0")

	_, err := runVerify(t, "-hem", srv.URL, "-broker", srv.URL, "-insecure")
	if err == nil {
		t.Fatal("a widened AllowedIPs must not verify")
	}
	var ee *exitError
	if !asExit(err, &ee) || ee.code != exitIntegrit {
		t.Errorf("want exit code %d for a failed integrity check, got %v", exitIntegrit, err)
	}
	if !strings.Contains(err.Error(), "failed authentication") {
		t.Errorf("error should say the configuration failed authentication, got: %v", err)
	}
}

func TestVerifyWithPSK(t *testing.T) {
	_, srv := newFakeHEM(t)
	provisionWithPSK(t, srv.URL)

	out, err := runVerify(t, "-hem", srv.URL, "-broker", srv.URL, "-insecure")
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	// The dump reports that a key is present without unwrapping it: the check
	// is a diagnostic, and there is no reason for it to hold a PSK in memory.
	if !strings.Contains(out, "peer.0.psk true") {
		t.Errorf("expected the peer to report a stored PSK\n%s", out)
	}
	if strings.Contains(out, "psk=") {
		t.Error("verify must not print key material")
	}
}

// tamperPeerAllowedIPs rewrites a peer of the stored profile in place, under
// the old MAC, as somebody with keymgmt:upd alone could.
func tamperPeerAllowedIPs(t *testing.T, f *fakeHEM, idx int, cidr string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	p, err := profile.Decode(f.stored[f.ifKID])
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	p.Peers[idx].AllowedIPs = mustPrefixes(t, cidr)
	enc, err := p.Encode()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	f.stored[f.ifKID] = enc
}

func TestVerifyNeedsNoTokenWhenSearchIsOpen(t *testing.T) {
	f, srv := newFakeHEM(t)
	provisionInto(t, srv.URL)

	f.mu.Lock()
	f.scopes = nil
	f.mu.Unlock()

	if _, err := runVerify(t, "-hem", srv.URL, "-broker", srv.URL, "-insecure"); err != nil {
		t.Fatalf("verify: %v", err)
	}

	f.mu.Lock()
	scopes := strings.Join(f.scopes, ",")
	f.mu.Unlock()
	// An anonymous search means no keymgmt:search token is ever minted.
	if strings.Contains(scopes, "keymgmt:search") {
		t.Errorf("a device that answers an open search should not be asked for a search token: %s", scopes)
	}
	// One request for both, the identity's scope first so the phone shows
	// which key it is being asked about.
	if want := "keymgmt:use:" + f.ifKID + "+keymgmt:get"; scopes != want {
		t.Errorf("scopes = %s, want the single request %s", scopes, want)
	}
}

func TestVerifyAsksForASearchTokenWhenTheDeviceRefuses(t *testing.T) {
	f, srv := newFakeHEM(t)
	provisionInto(t, srv.URL)

	f.mu.Lock()
	f.scopes = nil
	f.requireSearchToken = true
	f.mu.Unlock()

	if _, err := runVerify(t, "-hem", srv.URL, "-broker", srv.URL, "-insecure"); err != nil {
		t.Fatalf("verify: %v", err)
	}
	f.mu.Lock()
	scopes := strings.Join(f.scopes, ",")
	f.mu.Unlock()
	if !strings.Contains(scopes, "keymgmt:search") {
		t.Errorf("a device that refuses an open search must be asked for a token: %s", scopes)
	}
}

func TestVerifyReportsAnUnreachableDevice(t *testing.T) {
	_, err := runVerify(t, "-hem", "http://127.0.0.1:1", "-broker", "http://127.0.0.1:1")
	if err == nil {
		t.Fatal("expected a failure")
	}
	var ee *exitError
	if !asExit(err, &ee) || ee.code != exitNetwork {
		t.Errorf("want exit code %d for an unreachable device, got %v", exitNetwork, err)
	}
}
