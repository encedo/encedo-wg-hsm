package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	hem "github.com/encedo/hem-sdk-go"

	"github.com/encedo/encedo-wg-hsm/internal/profile"
	"github.com/encedo/encedo-wg-hsm/internal/session"
)

// Prefixes of the keys wg-hem 0.9.4 and earlier wrote: an identity key with
// the interface record, one imported public key per peer. Nothing reads them
// any more; wipe still finds them, so a device provisioned by those builds can
// be cleared.
const (
	oldIfMagic   = "WG:if:"
	oldPeerMagic = "WG:pr:"
)

// cmdWipe removes the VPN profiles from the device, or one of them.
//
// A profile's key is a private key that exists nowhere else, so deleting it
// destroys the identity: the other end of the tunnel will have to be given a new
// public key. That is worth spelling out and worth a typed confirmation, not a
// y/n.
func cmdWipe(args []string) error {
	fs := flag.NewFlagSet("wipe", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dev := addDeviceFlags(fs)
	yes := fs.Bool("yes", false, "skip the confirmation prompt")
	onlyKID := fs.String("kid", "", "delete only this profile (its identity key)")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `Usage: wg-hem wipe [flags]

Deletes the VPN profiles in the HEM, and any keys left by wg-hem 0.9.4 and
earlier (WG:if: and WG:pr:). A profile's identity key has its private half
only inside the device: once it is gone the interface has a different public
key and every server must be told. --kid deletes one profile alone.

Flags:
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, err: err}
	}

	ctx := context.Background()
	client, auth, err := dev.connect(ctx)
	if err != nil {
		return err
	}
	defer auth.Wipe()

	// Deliberately not config.Load: a profile that fails its MAC is exactly one
	// someone might need to clear, so wiping must not depend on it verifying.
	// Keys are found by prefix instead.
	ifs, err := listRecords(ctx, client, auth, profile.Magic)
	if err != nil {
		return err
	}
	oldIfs, err := listRecords(ctx, client, auth, oldIfMagic)
	if err != nil {
		return err
	}
	peers, err := listRecords(ctx, client, auth, oldPeerMagic)
	if err != nil {
		return err
	}
	if *onlyKID != "" {
		var one []hem.KeyEntry
		for _, e := range ifs {
			if e.KID == strings.ToLower(*onlyKID) {
				one = append(one, e)
			}
		}
		if len(one) == 0 {
			return failf(exitUsage, "--kid %s: no profile with that key id", *onlyKID)
		}
		ifs, oldIfs, peers = one, nil, nil
	}
	ifs = append(ifs, oldIfs...)
	if len(ifs)+len(peers) == 0 {
		fmt.Fprintln(os.Stderr, "Nothing to wipe: the device holds no VPN profile.")
		return nil
	}

	// Show the target before destroying it.
	fmt.Fprintln(os.Stderr, "The following keys will be deleted:")
	for _, e := range ifs {
		fmt.Fprintf(os.Stderr, "  %s  %-28s  identity key - private, not recoverable\n", e.KID, e.Label)
	}
	for _, e := range peers {
		fmt.Fprintf(os.Stderr, "  %s  %-28s  peer public key (wg-hem 0.9.4 or earlier)\n", e.KID, e.Label)
	}

	if !*yes {
		word := "wipe"
		if len(ifs) > 0 {
			word = "delete my identity key"
		}
		if !confirm(fmt.Sprintf("Type %q to confirm: ", word), word) {
			return failf(exitUsage, "cancelled")
		}
	}

	delTok, err := auth.Token(ctx, "keymgmt:del")
	if err != nil {
		return err
	}
	deleted := 0
	for _, e := range append(append([]hem.KeyEntry{}, peers...), ifs...) {
		if err := client.DeleteKey(ctx, delTok, e.KID); err != nil {
			return classify(err, exitDevice, "deleting %s (%d of %d done)", e.KID, deleted, len(ifs)+len(peers))
		}
		deleted++
	}
	fmt.Fprintf(os.Stderr, "Deleted %d key(s).\n", deleted)
	return nil
}

// listRecords finds every key whose descr starts with a magic, paging through
// the repository. It mirrors the loader's anonymous-first approach.
func listRecords(ctx context.Context, client *hem.Client, auth *session.Auth, magic string) ([]hem.KeyEntry, error) {
	pattern := []byte(magic)
	token := ""
	for {
		all, err := client.SearchKeysAll(ctx, token, pattern, hem.SearchOpts{})
		if err != nil {
			if he, ok := err.(*hem.HemError); ok && token == "" && (he.Status == 401 || he.Status == 403) {
				if token, err = auth.Token(ctx, "keymgmt:search"); err != nil {
					return nil, err
				}
				continue
			}
			return nil, classify(err, exitDevice, "searching for %s records", magic)
		}
		return all, nil
	}
}
