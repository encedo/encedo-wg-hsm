package main

import (
	"encoding/base64"
	"io"
	"os"
	"strings"
	"testing"
)

func runCmd(t *testing.T, fn func([]string) error, stdin string, args ...string) (stdout string, err error) {
	t.Helper()
	old := readPassphrase
	readPassphrase = func() ([]byte, error) { return []byte("passphrase"), nil }
	defer func() { readPassphrase = old }()

	if stdin != "" {
		sr, sw, perr := os.Pipe()
		if perr != nil {
			t.Fatalf("pipe: %v", perr)
		}
		io.WriteString(sw, stdin)
		sw.Close()
		oldStdin := os.Stdin
		os.Stdin = sr
		defer func() { os.Stdin = oldStdin; sr.Close() }()
	}

	r, w, perr := os.Pipe()
	if perr != nil {
		t.Fatalf("pipe: %v", perr)
	}
	oldStdout := os.Stdout
	os.Stdout = w
	err = fn(args)
	os.Stdout = oldStdout
	w.Close()
	out, _ := io.ReadAll(r)
	r.Close()
	return string(out), err
}

func TestWipeShowsAndDeletesTheProfile(t *testing.T) {
	f, srv := newFakeHEM(t)
	provisionInto(t, srv.URL)

	if _, err := runCmd(t, cmdWipe, "", "-hem", srv.URL, "-broker", srv.URL, "-insecure", "-yes"); err != nil {
		t.Fatalf("wipe: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.deleted) != 1 || f.deleted[0] != f.ifKID {
		t.Fatalf("deleted %v, want the profile's identity key", f.deleted)
	}
}

// A device provisioned by wg-hem 0.9.4 or earlier holds WG:if: and WG:pr:
// keys that nothing reads any more; wipe still clears them, peers first.
func TestWipeClearsWhatOldBuildsLeft(t *testing.T) {
	f, srv := newFakeHEM(t)
	f.leftovers = []leftover{
		{kid: "00000000000000000000000000000001", label: "old identity", descr: []byte("WG:if:\x02...")},
		{kid: "00000000000000000000000000000002", label: "old peer", descr: []byte("WG:pr:\x02...")},
	}

	if _, err := runCmd(t, cmdWipe, "", "-hem", srv.URL, "-broker", srv.URL, "-insecure", "-yes"); err != nil {
		t.Fatalf("wipe: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.Join(f.deleted, ",") != "00000000000000000000000000000002,00000000000000000000000000000001" {
		t.Errorf("deleted %v, want the old peer and then the old identity", f.deleted)
	}
}

func TestWipeKIDDeletesOneProfile(t *testing.T) {
	f, srv := newFakeHEM(t)
	provisionInto(t, srv.URL)
	f.leftovers = []leftover{{kid: "00000000000000000000000000000002", label: "old peer", descr: []byte("WG:pr:\x02")}}

	if _, err := runCmd(t, cmdWipe, "", "-hem", srv.URL, "-broker", srv.URL, "-insecure", "-yes", "-kid", f.ifKID); err != nil {
		t.Fatalf("wipe --kid: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.deleted) != 1 || f.deleted[0] != f.ifKID {
		t.Errorf("deleted %v, want only %s", f.deleted, f.ifKID)
	}
}

func TestWipeNeedsTheTypedConfirmation(t *testing.T) {
	f, srv := newFakeHEM(t)
	provisionInto(t, srv.URL)

	// Anything other than the exact phrase leaves the device untouched.
	_, err := runCmd(t, cmdWipe, "yes\n", "-hem", srv.URL, "-broker", srv.URL, "-insecure")
	if err == nil {
		t.Fatal("a wrong confirmation must cancel the wipe")
	}
	f.mu.Lock()
	deleted := len(f.deleted)
	f.mu.Unlock()
	if deleted != 0 {
		t.Errorf("%d keys were deleted despite the cancelled confirmation", deleted)
	}

	if _, err := runCmd(t, cmdWipe, "delete my identity key\n",
		"-hem", srv.URL, "-broker", srv.URL, "-insecure"); err != nil {
		t.Fatalf("the exact phrase should proceed: %v", err)
	}
	f.mu.Lock()
	deleted = len(f.deleted)
	f.mu.Unlock()
	if deleted != 1 {
		t.Errorf("deleted %d keys, want 1", deleted)
	}
}

// Wiping has to work on a profile that does not verify - that is one of the
// states an operator most needs to clear.
func TestWipeWorksOnATamperedProfile(t *testing.T) {
	f, srv := newFakeHEM(t)
	provisionInto(t, srv.URL)
	tamperPeerAllowedIPs(t, f, 0, "0.0.0.0/0")

	if _, err := runCmd(t, cmdWipe, "", "-hem", srv.URL, "-broker", srv.URL, "-insecure", "-yes"); err != nil {
		t.Fatalf("wipe must not depend on the MAC verifying: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.deleted) != 1 {
		t.Errorf("deleted %v, want the profile", f.deleted)
	}
}

func mustKey(t *testing.T, b64 string) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("decode %q: %v", b64, err)
	}
	return raw
}
