package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"

	hem "github.com/encedo/hem-sdk-go"

	"github.com/encedo/encedo-wg-hsm/internal/config"
	"github.com/encedo/encedo-wg-hsm/internal/descr"
	"github.com/encedo/encedo-wg-hsm/internal/profile"
	"github.com/encedo/encedo-wg-hsm/internal/provision"
	"github.com/encedo/encedo-wg-hsm/internal/session"
)

// The peer commands on an editable profile: the record is rebuilt with the
// change, signed inside the device and written back as the key's descr. The
// identity key stays, so the servers keep the public key they have. Nothing is
// imported or deleted - a profile's peers are not keys in the device.

// profilePeers is what a loaded profile's peers are as profile peers.
func profilePeers(tree *config.Tree) []profile.Peer {
	out := make([]profile.Peer, 0, len(tree.Peers))
	for _, p := range tree.Peers {
		out = append(out, profile.Peer{
			PubKey: p.PubKey, Endpoint: p.Endpoint, AllowedIPs: p.AllowedIPs,
			Keepalive: uint16(p.Keepalive), PSKWrapped: p.PSKWrapped,
		})
	}
	return out
}

func asProfilePeer(p provision.PeerSpec, wrapped []byte) profile.Peer {
	var pp profile.Peer
	copy(pp.PubKey[:], p.PubKey)
	pp.Endpoint, pp.AllowedIPs, pp.Keepalive, pp.PSKWrapped = p.Endpoint, p.AllowedIPs, uint16(p.Keepalive), wrapped
	return pp
}

// rewriteProfile checks that the new peers fit, then writes them.
func rewriteProfile(ctx context.Context, client *hem.Client, auth *session.Auth, tree *config.Tree, peers []profile.Peer) error {
	prof := profile.Profile{Addrs: tree.Iface.Addrs, MTU: tree.Iface.MTU, DNS: tree.Iface.DNS,
		ListenPort: tree.Iface.ListenPort, Peers: peers, HasMAC: true}
	if _, err := prof.Encode(); err != nil {
		return failf(exitUsage, "the change does not fit in the profile: %w", err)
	}
	if err := provision.WriteProfile(ctx, client, auth, tree.IfKID, tree.IfLabel, tree.IfPubKey, prof); err != nil {
		return exitFrom(err)
	}
	return nil
}

// fitsWithPSK says before anything is wrapped whether a peer with a wrapped key
// still fits, so a key is not wrapped for a change that is then refused.
func fitsWithPSK(tree *config.Tree, peers []profile.Peer, idx int) error {
	probe := append([]profile.Peer(nil), peers...)
	probe[idx].PSKWrapped = make([]byte, profile.PSKWrappedLen)
	prof := profile.Profile{Addrs: tree.Iface.Addrs, MTU: tree.Iface.MTU, DNS: tree.Iface.DNS,
		ListenPort: tree.Iface.ListenPort, Peers: probe, HasMAC: true}
	if _, err := prof.Encode(); err != nil {
		return failf(exitUsage, "a pre-shared key does not fit in the profile: %w", err)
	}
	return nil
}

func peerAddProfile(ctx context.Context, client *hem.Client, auth *session.Auth, tree *config.Tree,
	p provision.PeerSpec, pskBytes []byte, generated, first bool) error {
	for _, existing := range tree.Peers {
		if string(existing.PubKey[:]) == string(p.PubKey) {
			return failf(exitUsage, "peer %s is already in the profile as %q",
				base64.StdEncoding.EncodeToString(p.PubKey), existing.Label)
		}
	}
	peers := profilePeers(tree)
	idx := len(peers)
	if first {
		peers = append([]profile.Peer{asProfilePeer(p, nil)}, peers...)
		idx = 0
	} else {
		peers = append(peers, asProfilePeer(p, nil))
	}
	if pskBytes != nil {
		if err := fitsWithPSK(tree, peers, idx); err != nil {
			return err
		}
		useTok, err := auth.Token(ctx, "keymgmt:use:"+tree.IfKID)
		if err != nil {
			return err
		}
		if peers[idx].PSKWrapped, err = provision.WrapPSK(ctx, client, useTok, tree.IfKID, descr.KID(p.PubKey), pskBytes); err != nil {
			return err
		}
	}
	if err := rewriteProfile(ctx, client, auth, tree, peers); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Peer %s added, %d peer(s) in the profile.\n", p.Endpoint.String(), len(peers))
	if generated {
		fmt.Printf("psk=%s\n", base64.StdEncoding.EncodeToString(pskBytes))
		fmt.Fprintln(os.Stderr, "The pre-shared key above is shown once - the stored copy is wrapped and cannot be read back.")
	}
	return nil
}

func peerRemoveProfile(ctx context.Context, client *hem.Client, auth *session.Auth, tree *config.Tree, want []byte) error {
	peers := profilePeers(tree)
	for i, p := range peers {
		if string(p.PubKey[:]) != string(want) {
			continue
		}
		if len(peers) == 1 {
			return failf(exitUsage, "%s is the profile's only peer; a profile needs one - remove the profile with `wg-hem wipe --kid %s`",
				p.Label(), tree.IfKID)
		}
		peers = append(peers[:i:i], peers[i+1:]...)
		if err := rewriteProfile(ctx, client, auth, tree, peers); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Peer %s removed, %d peer(s) left in the profile.\n", p.Label(), len(peers))
		return nil
	}
	return failf(exitUsage, "no peer with that public key is in the profile")
}

// pskMode: "" keeps the wrapped key, "clear" drops it, otherwise pskBytes is
// the new one.
func peerUpdateProfile(ctx context.Context, client *hem.Client, auth *session.Auth, tree *config.Tree,
	p provision.PeerSpec, pskMode string, pskBytes []byte) error {
	peers := profilePeers(tree)
	idx := -1
	for i := range peers {
		if string(peers[i].PubKey[:]) == string(p.PubKey) {
			idx = i
		}
	}
	if idx < 0 {
		return failf(exitUsage, "no peer with that public key is in the profile; use `wg-hem peer add`")
	}
	wrapped := peers[idx].PSKWrapped
	switch {
	case pskMode == "clear":
		wrapped = nil
	case pskBytes != nil:
		peers[idx] = asProfilePeer(p, nil)
		if err := fitsWithPSK(tree, peers, idx); err != nil {
			return err
		}
		useTok, err := auth.Token(ctx, "keymgmt:use:"+tree.IfKID)
		if err != nil {
			return err
		}
		if wrapped, err = provision.WrapPSK(ctx, client, useTok, tree.IfKID, descr.KID(p.PubKey), pskBytes); err != nil {
			return err
		}
	}
	peers[idx] = asProfilePeer(p, wrapped)
	if err := rewriteProfile(ctx, client, auth, tree, peers); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Peer %s updated.\n", p.Endpoint.String())
	if pskMode == "generate" {
		fmt.Printf("psk=%s\n", base64.StdEncoding.EncodeToString(pskBytes))
		fmt.Fprintln(os.Stderr, "The pre-shared key above is shown once - the stored copy is wrapped and cannot be read back.")
	}
	return nil
}
