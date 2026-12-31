package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"strings"

	hem "github.com/encedo/hem-sdk-go"

	"github.com/encedo/encedo-wg-hsm/internal/config"
	"github.com/encedo/encedo-wg-hsm/internal/provision"
	"github.com/encedo/encedo-wg-hsm/internal/session"
)

func cmdPeer(args []string) error {
	if len(args) == 0 {
		peerUsage()
		return &exitError{code: exitUsage, err: fmt.Errorf("peer needs a subcommand")}
	}
	switch args[0] {
	case "add":
		return peerAdd(args[1:])
	case "remove", "rm":
		return peerRemove(args[1:])
	case "update":
		return peerUpdate(args[1:])
	case "-h", "--help":
		peerUsage()
		return nil
	default:
		peerUsage()
		return failf(exitUsage, "unknown peer subcommand %q", args[0])
	}
}

func peerUsage() {
	fmt.Fprint(os.Stderr, `Usage:
  wg-hem peer add    --peer <spec> [--psk -|generate] [--first]
  wg-hem peer remove --pubkey BASE64
  wg-hem peer update --peer <spec> [--psk -|generate|clear]

A <spec> is the same as provision's:
  pubkey=B64,endpoint=host:port,allowed-ips=CIDR[,allowed-ips=CIDR][,keepalive=N][,label=NAME]

Only an editable profile can be changed. Every change rewrites the whole
profile in the identity key's descr under a new MAC computed by the HEM; the
key stays, so the servers keep the public key they have. A locked profile is
read-only: provision a new one instead.
`)
}

// peerScopes is what every peer change asks for in its one approval: the
// identity's public key, the rewrite of its descr and the read-back.
var peerScopes = []string{"keymgmt:get", "keymgmt:upd", "keymgmt:search"}

// loadEditable loads the profile a peer command changes, and refuses a locked
// one before anything is asked of the device beyond the load.
func loadEditable(ctx context.Context, dev *deviceFlags) (*hem.Client, *session.Auth, *config.Tree, error) {
	dev.expect = peerScopes
	client, auth, tree, err := dev.load(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := refuseLocked(tree); err != nil {
		auth.Wipe()
		return nil, nil, nil, err
	}
	return client, auth, tree, nil
}

func peerAdd(args []string) error {
	fs := flag.NewFlagSet("peer add", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dev := addDeviceFlags(fs)
	spec := fs.String("peer", "", "peer spec (see `wg-hem peer -h`)")
	psk := fs.String("psk", "", "'-' reads a base64 pre-shared key from stdin; 'generate' makes one locally")
	first := fs.Bool("first", false, "put the peer at the head of the failover order instead of the tail")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, err: err}
	}
	if *spec == "" {
		return failf(exitUsage, "--peer is required")
	}
	p, err := provision.ParsePeerSpec(*spec)
	if err != nil {
		return failf(exitUsage, "--peer: %w", err)
	}
	pskBytes, err := readPSK(*psk)
	if err != nil {
		return err
	}
	defer zero(pskBytes)

	ctx := context.Background()
	client, auth, tree, err := loadEditable(ctx, dev)
	if err != nil {
		return err
	}
	defer auth.Wipe()
	return peerAddProfile(ctx, client, auth, tree, p, pskBytes, *psk == "generate", *first)
}

func peerRemove(args []string) error {
	fs := flag.NewFlagSet("peer remove", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dev := addDeviceFlags(fs)
	pubkey := fs.String("pubkey", "", "base64 public key of the peer to drop")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, err: err}
	}
	want, err := decodePubKey(*pubkey)
	if err != nil {
		return err
	}

	ctx := context.Background()
	client, auth, tree, err := loadEditable(ctx, dev)
	if err != nil {
		return err
	}
	defer auth.Wipe()
	return peerRemoveProfile(ctx, client, auth, tree, want)
}

func peerUpdate(args []string) error {
	fs := flag.NewFlagSet("peer update", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dev := addDeviceFlags(fs)
	spec := fs.String("peer", "", "peer spec; its pubkey selects which peer to replace")
	psk := fs.String("psk", "", "'-' reads a key from stdin, 'generate' makes one, 'clear' removes it; omit to keep the current one")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, err: err}
	}
	if *spec == "" {
		return failf(exitUsage, "--peer is required")
	}
	p, err := provision.ParsePeerSpec(*spec)
	if err != nil {
		return failf(exitUsage, "--peer: %w", err)
	}

	var pskBytes []byte
	if *psk != "" && *psk != "clear" {
		if pskBytes, err = readPSK(*psk); err != nil {
			return err
		}
		defer zero(pskBytes)
	}

	ctx := context.Background()
	client, auth, tree, err := loadEditable(ctx, dev)
	if err != nil {
		return err
	}
	defer auth.Wipe()
	return peerUpdateProfile(ctx, client, auth, tree, p, *psk, pskBytes)
}

func decodePubKey(s string) ([]byte, error) {
	if s == "" {
		return nil, failf(exitUsage, "--pubkey is required")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, failf(exitUsage, "--pubkey is not valid base64: %w", err)
	}
	if len(raw) != pubKeyLen {
		return nil, failf(exitUsage, "--pubkey is %d bytes, a Curve25519 key is %d", len(raw), pubKeyLen)
	}
	return raw, nil
}

// confirm asks for an exact word before something irreversible happens.
func confirm(prompt, want string) bool {
	fmt.Fprint(os.Stderr, prompt)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return false
	}
	return strings.TrimSpace(line) == want
}

// refuseLocked stops every peer change on a locked profile. Its description is
// read-only for the life of the key, which is the point of it: a different
// set of peers is a different profile, made by provisioning a new identity. An
// editable profile is changed in peer_profile.go.
func refuseLocked(tree *config.Tree) error {
	if !tree.Locked {
		return nil
	}
	return failf(exitUsage, "profile %q is locked: the HEM keeps it read-only, so its peers cannot be changed.\n"+
		"Provision a new profile with the peers it should have (a new identity key, so the servers\n"+
		"need its new public key), then remove this one with `wg-hem wipe`.", tree.IfLabel)
}
