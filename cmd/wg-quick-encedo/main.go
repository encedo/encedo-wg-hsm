package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	hem "github.com/encedo/hem-sdk-go"

	// Aliased: the package is internal/runtime, and rt keeps it visibly apart
	// from the standard library's runtime wherever both might be read for one.
	"github.com/encedo/encedo-wg-hsm/internal/policy"
	rt "github.com/encedo/encedo-wg-hsm/internal/runtime"
	"github.com/encedo/encedo-wg-hsm/internal/session"
	"github.com/encedo/encedo-wg-hsm/internal/version"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "up":
		if len(os.Args) != 4 {
			usage()
			os.Exit(1)
		}
		cmdUp(os.Args[2], os.Args[3])
	case "down":
		if len(os.Args) != 3 {
			usage()
			os.Exit(1)
		}
		cmdDown(os.Args[2])
	case "pubkey":
		if len(os.Args) != 3 {
			usage()
			os.Exit(1)
		}
		cmdPubkey(os.Args[2])
	case "version", "--version":
		fmt.Printf("wg-quick-encedo %s\n", version.Version)
	default:
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, "wg-quick-encedo %s\n\nUsage:\n  %s up <interface> <config>\n  %s down <interface>\n  %s pubkey <interface>\n  %s version\n",
		version.Version, os.Args[0], os.Args[0], os.Args[0], os.Args[0])
}

func cmdDown(ifname string) {
	if err := rt.Down(ifname); err != nil {
		fmt.Fprintf(os.Stderr, "down: %v\n", err)
		os.Exit(1)
	}
}

func cmdPubkey(ifname string) {
	pubFile := filepath.Join(rt.RunDir, ifname+".pub")
	data, err := os.ReadFile(pubFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pubkey: interface %s not running or pubkey not found (%v)\n", ifname, err)
		os.Exit(1)
	}
	fmt.Print(string(data))
}

func cmdUp(ifname, cfgPath string) {
	// 1. Parse config
	cfg, err := ParseConfig(cfgPath)
	if err != nil {
		fatal("config: %v", err)
	}
	if !cfg.Interface.Address.IsValid() {
		fatal("Address is required in [Interface]")
	}

	// 2. Encedo client + checkin. An empty HEM_BROKER_URL leaves the SDK default.
	client := hem.NewClient(cfg.Interface.HEMURL, hem.Config{Broker: cfg.Interface.HEMBrokerURL})

	fmt.Fprintln(os.Stderr, "Connecting to HEM...")
	if err := client.Checkin(context.Background()); err != nil {
		fatal("checkin: %v", err)
	}
	fmt.Fprintln(os.Stderr, "HEM connected")

	// 3. Auth - two tokens: lookup (keymgmt:get, short-lived) + ecdh (keymgmt:use:KID, long-lived)
	needsLookup := false
	for _, p := range cfg.Peers {
		if p.HEMKID != "" {
			needsLookup = true
			break
		}
	}
	ecdhScope := "keymgmt:use:" + cfg.Interface.HEMKID
	tokens, err := authInteractive(client, ecdhScope, needsLookup)
	if err != nil {
		fatal("auth: %v", err)
	}
	if needsLookup {
		fmt.Fprintln(os.Stderr, "Tokens OK")
	} else {
		fmt.Fprintln(os.Stderr, "Token OK")
	}

	// 4. GetPubKey (my key) - use ecdhToken (keymgmt:use:<KID> covers own key read)
	myKey, err := client.GetPubKey(context.Background(), tokens.ecdh, cfg.Interface.HEMKID)
	if err != nil {
		fatal("GetPubKey: %v", err)
	}
	// Only a key of mode ECDH_RAW gives the raw secret every handshake needs.
	if !policy.IsRawKey(myKey.Type) {
		fatal("HEM_KID %s is not a key of mode %s (type %s).\n"+
			"WireGuard needs the raw ECDH secret, which the HEM (firmware 1.3.1 or later)\n"+
			"returns only for such a key, and a mode is set only when a key is created.\n"+
			"Create a CURVE25519 key with mode %s and put its KID in HEM_KID",
			cfg.Interface.HEMKID, policy.RawMode, myKey.Type, policy.RawMode)
	}
	var myPubKey device.NoisePublicKey
	copy(myPubKey[:], myKey.PubKey)
	pubKeyB64 := base64.StdEncoding.EncodeToString(myKey.PubKey)
	fmt.Fprintf(os.Stderr, "HEM public key: %s\n", pubKeyB64)
	_ = os.MkdirAll(rt.RunDir, 0755)
	_ = os.WriteFile(filepath.Join(rt.RunDir, ifname+".pub"), []byte(pubKeyB64+"\n"), 0644)

	// 4b. Resolve peer public keys and build extKIDMap (peer pubkey -> ext_kid)
	// Peers with HEM_KID: GetPubKey via lookupToken, ECDH fully internal.
	// Peers with PublicKey only: standard ECDH with pubkey value.
	extKIDMap := make(map[device.NoisePublicKey]string)
	for i, peer := range cfg.Peers {
		if peer.HEMKID == "" {
			continue
		}
		peerKey, err := client.GetPubKey(context.Background(), tokens.lookup, peer.HEMKID)
		if err != nil {
			fatal("GetPubKey peer HEM_KID %s...: %v", peer.HEMKID[:8], err)
		}
		cfg.Peers[i].PublicKey = base64.StdEncoding.EncodeToString(peerKey.PubKey)
		var pk device.NoisePublicKey
		copy(pk[:], peerKey.PubKey)
		extKIDMap[pk] = peer.HEMKID
	}

	// 4c. Plan the routing while the host's resolver is still the host's own.
	// Once AllowedIPs owns the default route, a name lookup may be travelling
	// through the tunnel that the answer is needed to build.
	plan, err := rt.PlanRouting(runtimePeers(cfg.Peers), cfg.Interface.HEMURL)
	if err != nil {
		fatal("routing: %v", err)
	}

	// 5. Inject HSM session - HSM must remain online for live ECDH during handshakes
	hsm := rt.NewHSM(client, tokens.ecdh, cfg.Interface.HEMKID, myPubKey)
	for pub, kid := range extKIDMap {
		hsm.AddPeerKID(pub, kid)
	}
	hsm.Inject()
	fmt.Fprintln(os.Stderr, "HEM online - live ECDH on every handshake.")

	// 7. Create TUN interface
	tdev, err := tun.CreateTUN(ifname, device.DefaultMTU)
	if err != nil {
		fatal("create TUN: %v", err)
	}
	if name, err := tdev.Name(); err == nil && name != "" {
		ifname = name
	}

	// 8. Create WireGuard device
	logger := device.NewLogger(device.LogLevelError, fmt.Sprintf("(%s) ", ifname))
	wgdev := device.NewDevice(tdev, conn.NewDefaultBind(), logger)

	// Explicitly: on Linux the device is brought up by the event the interface
	// emits when netlink raises it, and on Windows nothing emits anything. See
	// the note in internal/tunnel - the same omission, found there first.
	if err := wgdev.Up(); err != nil {
		fatal("bringing the tunnel device up: %v", err)
	}

	// 9. Configure via IpcSet
	if err := wgdev.IpcSet(buildUAPIConfig(cfg, plan)); err != nil {
		fatal("IpcSet: %v", err)
	}

	// 10. Bring interface up with address
	if err := rt.Up(ifname, []netip.Prefix{cfg.Interface.Address}); err != nil {
		fatal("bringing %s up: %v", ifname, err)
	}

	// 10a. MTU
	if cfg.Interface.MTU > 0 {
		if err := rt.SetMTU(ifname, cfg.Interface.MTU); err != nil {
			fatal("setting the MTU: %v", err)
		}
	}

	// From here on the routing table has been touched, so a failure has to put
	// it back rather than exit and leave the host without a default route. The
	// same teardown serves both ways out, so the abort path cannot drift from
	// the one that runs on Ctrl+C.
	exceptions := &rt.Pins{}

	// dnsSet records that the resolver was given something, so teardown takes
	// back only what was given. See the note on wg-hem's field of the same name:
	// reverting what was never set is a privileged call this process is not
	// entitled to make, and polkit answers that with a dialogue box on Ctrl+C.
	dnsSet := false
	teardown := func() {
		// See the note in wg-hem's teardown: reverting DNS after the device is
		// closed makes resolvectl complain about an interface that is already
		// gone, on every clean shutdown.
		if dnsSet {
			rt.RevertDNS(ifname)
		}
		wgdev.Close()
		_ = rt.Down(ifname)
		exceptions.Restore()
		_ = os.Remove(filepath.Join(rt.RunDir, ifname+".pub"))
	}
	fail := func(format string, args ...interface{}) {
		teardown()
		fatal(format, args...)
	}

	// 10b. Pin the endpoints the tunnel would otherwise swallow, before the
	// tunnel's own routes go in - no window in which the endpoint has no path.
	if err := exceptions.Add(plan.Endpoints); err != nil {
		fail("route exception: %v", err)
	}

	// 10c. Routes for AllowedIPs
	var allRoutes []netip.Prefix
	for _, p := range cfg.Peers {
		allRoutes = append(allRoutes, p.AllowedIPs...)
	}
	if err := rt.AddRoutes(ifname, allRoutes); err != nil {
		fail("installing routes: %v", err)
	}

	// 10d. DNS
	if len(cfg.Interface.DNS) > 0 {
		if err := rt.SetDNS(ifname, cfg.Interface.DNS); err != nil {
			fail("setting DNS: %v", err)
		}
		dnsSet = true
	}

	// 10e. With the routes in place, confirm the HEM is still there. It is
	// consulted at every handshake, so losing it is not a degraded tunnel - it
	// is one that stops at the first rekey, roughly two minutes in.
	if plan.HEMInside {
		if err := rt.ProbeHEM(client, plan.HEMHost); err != nil {
			fail("%v", err)
		}
	}

	// 11. UAPI listener (enables: wg show wg1)
	uapiListener, err := rt.UAPIListen(ifname)
	if err != nil {
		fail("UAPI listen: %v", err)
	}
	errs := make(chan error, 1)
	go func() {
		for {
			c, err := uapiListener.Accept()
			if err != nil {
				errs <- err
				return
			}
			go wgdev.IpcHandle(c)
		}
	}()

	fmt.Fprintf(os.Stderr, "Interface %s is up.\n", ifname)

	// 12. Wait for signal or device close
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	renewCtx, stopRenew := context.WithCancel(context.Background())
	restoreTerm := startRenewal(renewCtx, client, ecdhScope, tokens, hsm)
	select {
	case <-stop:
	case <-errs:
	case <-wgdev.Wait():
	case <-hsm.Dead():
		if cause := hsm.Cause(); errors.Is(cause, policy.ErrRawECDHRefused) {
			fmt.Fprintln(os.Stderr, cause.Error())
		} else {
			fmt.Fprintln(os.Stderr, "HEM token expired or HEM unreachable - bringing interface down.")
		}
	}

	// 13. Cleanup
	stopRenew()
	uapiListener.Close()
	teardown()
	restoreTerm()
	fmt.Fprintf(os.Stderr, "Interface %s down.\n", ifname)
}

// runtimePeers reduces the parsed configuration to what the routing decision
// needs. The runtime package deliberately knows nothing about keys, HEM_KIDs or
// where the configuration came from - wg-hem feeds it the same shape from the
// records it reads out of the device.
func runtimePeers(peers []Peer) []rt.Peer {
	out := make([]rt.Peer, 0, len(peers))
	for _, p := range peers {
		out = append(out, rt.Peer{Endpoint: p.Endpoint, AllowedIPs: p.AllowedIPs})
	}
	return out
}

// buildUAPIConfig builds the WireGuard UAPI set-operation string.
// private_key is all-zeros - intercepted by HSM patch in SetPrivateKey.
func buildUAPIConfig(cfg *Config, plan *rt.Plan) string {
	var sb strings.Builder

	sb.WriteString("private_key=" + strings.Repeat("0", 64) + "\n")
	if cfg.Interface.ListenPort != 0 {
		fmt.Fprintf(&sb, "listen_port=%d\n", cfg.Interface.ListenPort)
	}

	for _, peer := range cfg.Peers {
		peerRaw, _ := base64.StdEncoding.DecodeString(peer.PublicKey)
		fmt.Fprintf(&sb, "public_key=%s\n", hex.EncodeToString(peerRaw))
		if peer.Endpoint != "" {
			fmt.Fprintf(&sb, "endpoint=%s\n", plan.UAPIEndpoint(peer.Endpoint))
		}
		for _, cidr := range peer.AllowedIPs {
			fmt.Fprintf(&sb, "allowed_ip=%s\n", cidr)
		}
		if peer.PersistentKeepalive > 0 {
			fmt.Fprintf(&sb, "persistent_keepalive_interval=%d\n", peer.PersistentKeepalive)
		}
	}

	sb.WriteString("\n")
	return sb.String()
}

type tokenPair struct {
	lookup string // keymgmt:get - startup only, resolves peer pubkeys
	ecdh   string // keymgmt:use:<KID> - runtime ECDH

	// How the ECDH token was got, so a renewal asks the same way.
	mobile  bool
	expSecs int // with the password
}

// phoneSession is the period a phone request asks for: a working day, as the
// passphrase's default. The Authenticator preselects it and the person may
// pick another.
const phoneSession = 8 * 3600

// phoneOpts polls the phone for a minute and counts the time left down.
func phoneOpts() hem.RemoteOpts {
	start := time.Now()
	waiting := func() {
		left := (60*time.Second - time.Since(start) + time.Second/2) / time.Second
		if left < 0 {
			left = 0
		}
		fmt.Fprintf(os.Stderr, "Waiting for the phone - %d s left\n", left)
	}
	return hem.RemoteOpts{PollInterval: 2 * time.Second, PollTimeout: 60 * time.Second, OnPending: waiting,
		TTL: session.PhoneTTL(phoneSession)}
}

// startRenewal asks again a few minutes before the session ends, the same way
// it was asked the first time, and swaps the new token into the handshake
// path. Nothing from the first time is kept: the SDK's cache was cleared when
// authInteractive returned, and the password is typed again. See
// session.Renewal. It returns what restores the terminal: a password prompt
// still waiting when the tunnel goes down has echo turned off.
func startRenewal(ctx context.Context, client *hem.Client, scope string, pair tokenPair, hsm *rt.HSM) func() {
	say := func(s string) { fmt.Fprintln(os.Stderr, s) }
	r := session.Renewal{
		Apply: func(tok string) error { hsm.SetToken(tok); return nil },
		Say:   say,
	}
	restore := func() {}
	if pair.mobile {
		r.Ask = func(ctx context.Context) (string, error) {
			client.ClearKeys()
			if err := client.Checkin(ctx); err != nil {
				return "", err
			}
			say("Approve on your phone (Ctrl+C ends the tunnel)...")
			return client.AuthRemote(ctx, scope, phoneOpts())
		}
	} else {
		fd := int(os.Stdin.Fd())
		if !term.IsTerminal(fd) {
			if exp := hem.TokenExpiry(pair.ecdh); !exp.IsZero() {
				say(fmt.Sprintf("No terminal to ask for the password again, so the session ends at %s.",
					exp.Local().Format("15:04:05")))
			}
			return restore
		}
		if st, err := term.GetState(fd); err == nil {
			restore = func() { _ = term.Restore(fd, st) }
		}
		r.Before = "\aType the HEM password to renew it (Ctrl+C ends the tunnel)."
		r.Ask = func(ctx context.Context) (string, error) {
			client.ClearKeys()
			if err := client.Checkin(ctx); err != nil {
				return "", err
			}
			fmt.Fprint(os.Stderr, "HEM password: ")
			p, err := term.ReadPassword(fd)
			fmt.Fprintln(os.Stderr)
			if err != nil {
				return "", err
			}
			defer session.Zero(p)
			defer client.ClearKeys()
			return client.AuthPassword(ctx, p, scope, pair.expSecs)
		}
	}
	go r.Run(ctx, pair.ecdh)
	return restore
}

// authInteractive asks for the auth method, and for a session length only where
// this client sets one, then returns the two tokens. If needsLookup is false,
// the lookup token is not requested (no peer HEM_KID in config).
//
// The method comes first because the length is the passphrase's question only:
// a phone answers with the lifetime it grants (an hour, measured 2026-11-14),
// so asking for hours and then ignoring them told somebody a session would last
// eight hours that ended after one.
func authInteractive(client *hem.Client, ecdhScope string, needsLookup bool) (tokenPair, error) {
	in := bufio.NewReader(os.Stdin)
	fmt.Fprint(os.Stderr, "Auth method: [p]assword / [m]obile push [p]: ")
	choice, _ := in.ReadString('\n')
	choice = strings.TrimSpace(strings.ToLower(choice))

	// Both tokens are held for the life of the process, so nothing is gained by
	// leaving key material in the SDK cache once they have been issued.
	defer client.ClearKeys()

	switch choice {
	case "m":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		opts := phoneOpts()

		// One approval for both scopes since firmware 1.3: the ECDH scope
		// first, so the phone shows the key's label, and keymgmt:get beside it
		// when peers are looked up. The same token then serves both.
		fmt.Fprintln(os.Stderr, "Approve on your phone (Ctrl+C = cancel)...")
		var tok string
		var err error
		if needsLookup {
			tok, err = client.AuthRemoteScopes(ctx, []string{ecdhScope, "keymgmt:get"}, opts)
		} else {
			tok, err = client.AuthRemote(ctx, ecdhScope, opts)
		}
		if err != nil {
			return tokenPair{}, err
		}
		if exp := hem.TokenExpiry(tok); !exp.IsZero() {
			fmt.Fprintf(os.Stderr, "Approved until %s - the period chosen on the phone.\n",
				exp.Local().Format("15:04:05"))
		}
		pair := tokenPair{ecdh: tok, mobile: true}
		if needsLookup {
			pair.lookup = tok
		}
		return pair, nil
	default:
		fmt.Fprint(os.Stderr, "Session duration in hours [8]: ")
		line, _ := in.ReadString('\n')
		line = strings.TrimSpace(line)
		expSeconds := 8 * 3600
		if line != "" {
			if h, err := strconv.Atoi(line); err == nil && h > 0 {
				expSeconds = h * 3600
			}
		}

		fmt.Fprint(os.Stderr, "HEM password: ")
		passBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return tokenPair{}, err
		}
		defer func() {
			for i := range passBytes {
				passBytes[i] = 0
			}
		}()
		ctx := context.Background()
		ecdhPass := passBytes
		var lookupToken string
		if needsLookup {
			fmt.Fprintln(os.Stderr, "Auth #1 - peer key lookup...")
			lookupToken, err = client.AuthPassword(ctx, passBytes, "keymgmt:get", 120)
			if err != nil {
				return tokenPair{}, err
			}
			// nil password: the SDK reuses the key derived above rather than
			// running a second 600k-round PBKDF2 over the same passphrase.
			ecdhPass = nil
		}
		if needsLookup {
			fmt.Fprintf(os.Stderr, "Auth #2 - ECDH, session %dh...\n", expSeconds/3600)
		} else {
			fmt.Fprintf(os.Stderr, "Auth - ECDH, session %dh...\n", expSeconds/3600)
		}
		ecdhToken, err := client.AuthPassword(ctx, ecdhPass, ecdhScope, expSeconds)
		if err != nil {
			return tokenPair{}, err
		}
		return tokenPair{lookup: lookupToken, ecdh: ecdhToken, expSecs: expSeconds}, nil
	}
}

func fatal(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "ERROR: "+format+"\n", args...)
	os.Exit(1)
}
