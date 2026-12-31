//go:build hemci

// The commands against a real HEM, end to end: a locked and an editable
// profile provisioned and verified, peer add/update/remove, a profile changed
// behind its MAC, a pre-shared key unwrapped, wipe. Firmware 1.4.0 or later.
//
// The unit tests answer the way this code believes the device answers; this
// one asks the device. It exists because the two worst bugs of firmware 1.3
// (hmac/verify answering 200 for a wrong MAC, ctx renamed to hkdf_ctx) passed
// every unit test.
//
// It wipes every VPN profile on the device it is pointed at. Run it only
// against a HEM kept for it:
//
//	WG_HEM_URL=https://wg-tester2.playground.ence.do HEM_CI_PASSPHRASE=... \
//	  go test -tags hemci -run TestHEM -v ./cmd/wg-hem
//
// .github/workflows/hem.yml runs it with the passphrase from the hem-ci
// environment.
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	hem "github.com/encedo/hem-sdk-go"

	"github.com/encedo/encedo-wg-hsm/internal/config"
	"github.com/encedo/encedo-wg-hsm/internal/profile"
)

// Peer keys made for this test: nothing holds their private halves, and no
// tunnel is brought up here.
const (
	ciPeerA = "i14L0qgxykUZL7GVV2x/hBXwuvbcXbcv+TIEp60Pk0M="
	ciPeerB = "9Sq9OSCbaKMqvV6MDwo1sVoYUqyBRcqCPEHEHZ2Zvhc="
)

// capture runs a command with stdout collected; stderr goes to the test log
// as it is.
func capture(fn func([]string) error, args []string) (string, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return "", err
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan []byte)
	go func() { b, _ := io.ReadAll(r); done <- b }()
	err = fn(args)
	os.Stdout = old
	w.Close()
	out := <-done
	r.Close()
	return string(out), err
}

// firmwareAtLeast reads the device's firmware version, which answers without a
// token, and compares its major.minor.
func firmwareAtLeast(t *testing.T, ctx context.Context, c *hem.Client, major, minor int) (bool, string) {
	t.Helper()
	v, err := c.GetVersion(ctx)
	if err != nil {
		t.Fatalf("reading the firmware version: %v", err)
	}
	m := regexp.MustCompile(`v(\d+)\.(\d+)`).FindStringSubmatch(v.FWV)
	if m == nil {
		t.Fatalf("firmware version %q has no vX.Y", v.FWV)
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	return a > major || a == major && b >= minor, v.FWV
}

// A locked profile against the device: written by one create, read back as
// locked, refused by `peer`, its description refused by the device itself
// (409), removed by `wipe --kid`. Skipped before firmware 1.4, which has no
// DESCR_RO.
func TestHEMLocked(t *testing.T) {
	url, pass := os.Getenv("WG_HEM_URL"), os.Getenv("HEM_CI_PASSPHRASE")
	if url == "" || pass == "" {
		t.Skip("WG_HEM_URL and HEM_CI_PASSPHRASE are not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	c := hem.NewClient(url, hem.Config{})
	defer c.ClearKeys()
	if ok, fwv := firmwareAtLeast(t, ctx, c, 1, 4); !ok {
		t.Skipf("firmware %s: locked profiles need 1.4", fwv)
	}
	old := readPassphrase
	readPassphrase = func() ([]byte, error) { return []byte(pass), nil }
	t.Cleanup(func() { readPassphrase = old })
	step := func(name string, fn func([]string) error, args ...string) string {
		t.Helper()
		out, err := capture(fn, args)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
		return out
	}

	step("wipe before", cmdWipe, "--yes")
	pub := strings.TrimSpace(step("provision", cmdProvision, "--label", "ci locked",
		"--address", "192.168.78.2/32", "--dns", "192.168.78.1",
		"--peer", "pubkey="+ciPeerA+",endpoint=192.0.2.1:51820,allowed-ips=192.168.78.0/24,keepalive=25",
		"--peer", "pubkey="+ciPeerB+",endpoint=vpn.example.com:51820,allowed-ips=0.0.0.0/0"))
	if raw, err := base64.StdEncoding.DecodeString(pub); err != nil || len(raw) != 32 {
		t.Fatalf("provision printed %q, not a public key", pub)
	}
	out := step("verify", cmdVerify)
	for _, l := range []string{"interface.locked true", "interface.dns 192.168.78.1",
		"peer.0.keepalive 25", "peer.1.endpoint vpn.example.com:51820"} {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("verify does not show %q:\n%s", l, out)
		}
	}

	if _, err := capture(cmdPeer, []string{"remove", "--pubkey", ciPeerB}); err == nil {
		t.Error("peer remove changed a locked profile")
	}

	tok := func(ctx context.Context, scope string) (string, error) {
		return c.AuthPassword(ctx, []byte(pass), scope, 300)
	}
	tree, err := config.Load(ctx, c, tok, nil)
	if err != nil {
		t.Fatalf("loading the profile: %v", err)
	}
	if !tree.Locked || len(tree.Peers) != 2 {
		t.Fatalf("loaded locked=%v with %d peers", tree.Locked, len(tree.Peers))
	}
	// The device itself, not this client, keeps the description: an update
	// with a token that may update keys is refused with 409.
	updTok, err := tok(ctx, "keymgmt:upd")
	if err != nil {
		t.Fatal(err)
	}
	err = c.UpdateKey(ctx, updTok, tree.IfKID, "ci locked", []byte(profile.Magic+"\x01"))
	var he *hem.HemError
	if !errors.As(err, &he) || he.Status != 409 {
		t.Errorf("updating a locked profile's description: %v, want 409", err)
	}

	step("wipe one", cmdWipe, "--yes", "--kid", tree.IfKID)
	if left, err := c.SearchKeysAll(ctx, "", []byte(profile.Magic), hem.SearchOpts{}); err != nil || len(left) != 0 {
		t.Errorf("after wipe --kid: %d profiles left, %v", len(left), err)
	}
}

// An editable profile against the device: the MAC and the wrapped PSK are
// computed by the device, peer add, update and remove rewrite the profile in
// place, the PSK comes back out under the context that binds it to its peer,
// and a profile changed behind the MAC is refused.
func TestHEMEditable(t *testing.T) {
	url, pass := os.Getenv("WG_HEM_URL"), os.Getenv("HEM_CI_PASSPHRASE")
	if url == "" || pass == "" {
		t.Skip("WG_HEM_URL and HEM_CI_PASSPHRASE are not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	old := readPassphrase
	readPassphrase = func() ([]byte, error) { return []byte(pass), nil }
	t.Cleanup(func() { readPassphrase = old })
	step := func(name string, fn func([]string) error, args ...string) string {
		t.Helper()
		out, err := capture(fn, args)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
		return out
	}

	c := hem.NewClient(url, hem.Config{})
	defer c.ClearKeys()
	if ok, fwv := firmwareAtLeast(t, ctx, c, 1, 4); !ok {
		t.Skipf("firmware %s: profiles need 1.4", fwv)
	}

	step("wipe before", cmdWipe, "--yes")
	step("provision", cmdProvision, "--editable", "--label", "ci editable", "--address", "192.168.79.2/32",
		"--psk", "generate",
		"--peer", "pubkey="+ciPeerA+",endpoint=192.0.2.1:51820,allowed-ips=192.168.79.0/24")
	out := step("verify", cmdVerify)
	for _, l := range []string{"interface.locked false", "peer.0.psk true"} {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("verify does not show %q:\n%s", l, out)
		}
	}
	step("peer add", cmdPeer, "add",
		"--peer", "pubkey="+ciPeerB+",endpoint=198.51.100.7:51820,allowed-ips=192.168.79.0/24,keepalive=25")
	out = step("verify after add", cmdVerify)
	if !strings.Contains(out, "peer.1.keepalive 25\n") {
		t.Errorf("the added peer is not there:\n%s", out)
	}
	step("peer update", cmdPeer, "update",
		"--peer", "pubkey="+ciPeerB+",endpoint=198.51.100.9:51820,allowed-ips=192.168.79.0/24,keepalive=25")
	out = step("verify after update", cmdVerify)
	if !strings.Contains(out, "peer.1.endpoint 198.51.100.9:51820\n") || !strings.Contains(out, "peer.0.psk true\n") {
		t.Errorf("the update is not there, or it lost the first peer's PSK:\n%s", out)
	}

	tok := func(ctx context.Context, scope string) (string, error) {
		return c.AuthPassword(ctx, []byte(pass), scope, 300)
	}
	tree, err := config.Load(ctx, c, tok, nil)
	if err != nil {
		t.Fatalf("loading the profile: %v", err)
	}
	if tree.Locked || tree.Profile == nil {
		t.Fatalf("loaded locked=%v profile=%v", tree.Locked, tree.Profile != nil)
	}
	useTok, err := tok(ctx, "keymgmt:use:"+tree.IfKID)
	if err != nil {
		t.Fatal(err)
	}
	if psk, err := tree.UnwrapPSK(ctx, c, useTok, tree.Peers[0]); err != nil || len(psk) != config.PSKLen {
		t.Fatalf("unwrapping the pre-shared key: %d bytes, %v", len(psk), err)
	}

	// Changed behind the MAC: the device keeps the bytes, this client refuses them.
	p, err := profile.Decode(tree.Profile)
	if err != nil {
		t.Fatal(err)
	}
	p.Peers[0].Endpoint.Port = 4444
	moved, _ := p.Encode()
	updTok, err := tok(ctx, "keymgmt:upd")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.UpdateKey(ctx, updTok, tree.IfKID, tree.IfLabel, moved); err != nil {
		t.Fatalf("writing the tampered profile: %v", err)
	}
	out, err = capture(cmdVerify, nil)
	var ee *exitError
	if !errors.As(err, &ee) || ee.code != exitIntegrit {
		t.Errorf("verify of a profile changed behind its MAC: %v (want exit %d)\n%s", err, exitIntegrit, out)
	}
	if err := c.UpdateKey(ctx, updTok, tree.IfKID, tree.IfLabel, tree.Profile); err != nil {
		t.Fatalf("restoring the profile: %v", err)
	}
	step("verify after restore", cmdVerify)

	step("peer remove", cmdPeer, "remove", "--pubkey", ciPeerB)
	out = step("verify after remove", cmdVerify)
	if strings.Contains(out, "peer.1.") {
		t.Errorf("a removed peer is still listed:\n%s", out)
	}

	step("wipe", cmdWipe, "--yes")
	if left, err := c.SearchKeysAll(ctx, "", []byte(profile.Magic), hem.SearchOpts{}); err != nil || len(left) != 0 {
		t.Errorf("after wipe: %d profiles left, %v", len(left), err)
	}
}
