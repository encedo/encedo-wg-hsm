package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	hem "github.com/encedo/hem-sdk-go"

	"github.com/encedo/encedo-wg-hsm/internal/config"
	"github.com/encedo/encedo-wg-hsm/internal/ipc"
	"github.com/encedo/encedo-wg-hsm/internal/provision"
	"github.com/encedo/encedo-wg-hsm/internal/session"
)

// liveSession is the real thing behind the same interface fakeSession
// implements: it authenticates a person, reads what the device holds, and hands
// a privileged component one scoped token to run a tunnel with.
//
// What it never does is run one. Everything privileged is on the other side of
// the socket, which is why this file imports neither netlink nor wireguard-go
// and a test proves it - see deps_test.go. See docs/ARCHITECTURE-GUI.md.
type liveSession struct {
	hemURL string
	socket string

	// Choose settles which identity, and which peer, when the device holds more
	// than one. Supplied rather than decided here: a window puts up a control, a
	// scripted run takes the first, and neither belongs in the part that talks to
	// the device.
	ChooseIdentity func([]config.Identity) (string, error)
	ChoosePeer     func([]config.Peer) (string, error)

	events chan Event

	mu     sync.Mutex
	conn   net.Conn
	closed bool
	last   Event

	// ifKID is the identity the running tunnel acts as. Kept because renewing
	// the session means minting another token for that same key, and the scope
	// names it: keymgmt:use:<kid> is one key's worth of permission and means
	// nothing without knowing which.
	ifKID string

	// profiles is the module's list as its anonymous search gave it, hidden
	// when the device lists keys only to a token; active is the profile a
	// Connect is working on, before ifKID is known to the component.
	profiles []Profile
	hidden   bool
	active   string

	// phone is whether the module has an Authenticator app paired with it, asked
	// each time the module appears. Carried on every Ready event, since that is
	// the screen that offers it.
	phone bool
}

func newLiveSession(hemURL, socket string) *liveSession {
	return &liveSession{
		hemURL: hemURL,
		socket: socket,
		events: make(chan Event, 16),
		last:   Event{State: NoModule},
	}
}

func (s *liveSession) Events() <-chan Event { return s.events }

// Connect does everything that needs a person, then gets out of the way.
//
// The order is forced rather than chosen: `keymgmt:use:<if_kid>` names one key,
// so the identity has to be settled before the token that depends on it can be
// asked for. See docs/ARCHITECTURE-GUI.md, "Which identity, and why the order is
// forced".
func (s *liveSession) Connect(ctx context.Context, kid string, passphrase []byte) error {
	defer session.Zero(passphrase)

	s.mu.Lock()
	s.active = kid
	s.mu.Unlock()
	s.emit(Event{State: Connecting, HEM: s.hemURL})

	dev := s.device(passphrase, sessionLength,
		func(msg string) { s.emit(Event{State: Connecting, HEM: s.hemURL, Notice: msg}) })
	// keymgmt:get rides in the first request, beside keymgmt:use:<kid>: one
	// approval on a phone rather than two. The token the component is handed is
	// then that one, holding both - decided on 2026-11-14, see
	// docs/ARCHITECTURE-GUI.md, "How many tokens: one".
	dev.Expect = []string{"keymgmt:get"}

	client, auth, err := dev.Connect(ctx)
	if err != nil {
		return s.failed(byPhone(dev, err))
	}
	defer auth.Wipe()
	// Settled by Connect: a phone asked for with no app paired is an error
	// there, so from here on the two paths are what they say they are.
	fail := func(err error) error { return s.failed(byPhone(dev, err)) }

	// The first token is where the passphrase is spent, and spending it means
	// 600,000 rounds of PBKDF2 before anything reaches the network.
	//
	// The count is not ours to lower: the device derives the same key from the
	// same passphrase and the same salt, so it is protocol rather than a
	// setting. What was in our gift is saying so, because connecting took about
	// five seconds on Windows while the window claimed to be waiting for a
	// handshake it was nowhere near.
	//
	// Whether those five seconds are this derivation is not established. It was
	// asserted here once, on the strength of a 51 ms measurement taken on arm64,
	// which says nothing about the other architecture; Go has a SHA-NI path for
	// amd64 and the processor in question has SHA-NI, so the arithmetic does not
	// work. The other candidates are the round trips to the device and a
	// real-time scanner examining a newly built and unsigned executable. Until
	// somebody times it there, this sentence is what the window can honestly say
	// about a wait it cannot explain.
	if !dev.Mobile {
		s.emit(Event{State: Connecting, HEM: s.hemURL,
			Notice: "Working out the key from your passphrase. On some machines this takes a few seconds."})
	}

	ifKID := kid
	if ifKID == "" {
		ids, err := config.Identities(ctx, client, auth.Token)
		if err != nil {
			return fail(err)
		}
		ifKID, err = pickIdentity(ids, s.ChooseIdentity)
	}
	s.mu.Lock()
	s.active = ifKID
	s.mu.Unlock()
	if err != nil {
		// Declining to choose is not a failure, and drawing it as one would
		// tell somebody their module is broken because they pressed Cancel.
		// Back to Ready with a sentence and no error attached, which is what
		// keeps the notice from being painted red.
		if errors.Is(err, errNoProfileChosen) {
			s.emit(Event{State: Ready, HEM: s.hemURL, Notice: humanError(err)})
			return err
		}
		return fail(err)
	}

	// Read and check the whole tree here as well as in the component. It is one
	// device round trip, and it buys the person a legible refusal before
	// anything privileged is asked to do anything - a configuration that does
	// not authenticate should not first become a failed tunnel.
	tree, err := config.LoadIdentity(ctx, client, auth.Token, ifKID)
	if err != nil {
		return fail(err)
	}
	peerKID, err := pickPeer(tree.Peers, s.ChoosePeer)
	if err != nil {
		return fail(err)
	}

	useTok, err := auth.Token(ctx, "keymgmt:use:"+ifKID)
	if err != nil {
		return fail(err)
	}

	conn, err := dialControl(ctx, s.socket)
	if err != nil {
		return s.failed(session.Fail(session.KindDevice,
			"the privileged component is not answering on %s: %v\n"+
				"Is the service running?", s.socket, err))
	}

	req := ipc.Request{
		Op: ipc.OpStart, Build: ipc.Current(),
		HEMURL: s.hemURL, Identity: ifKID, Peer: peerKID,
		Token:   useTok,
		PubKeys: publicKeys(tree),
	}
	if err := ipc.WriteMsg(conn, req); err != nil {
		conn.Close()
		return s.failed(session.Fail(session.KindDevice, "asking for a tunnel: %v", err))
	}

	s.mu.Lock()
	s.conn = conn
	s.ifKID = ifKID
	s.mu.Unlock()

	go s.consume(conn)
	return nil
}

// publicKeys is what spares the component a keymgmt:get token: it already has
// the identifiers from its own search, and a key is checked against the
// identifier it claims.
func publicKeys(tree *config.Tree) map[string]string {
	keys := map[string]string{
		tree.IfKID: base64.StdEncoding.EncodeToString(tree.IfPubKey[:]),
	}
	for _, p := range tree.Peers {
		keys[p.KID] = base64.StdEncoding.EncodeToString(p.PubKey[:])
	}
	return keys
}

// consume turns what the component says into what the window draws, until the
// connection ends - which is also when the tunnel does.
func (s *liveSession) consume(conn net.Conn) {
	// Whatever ends this connection ends the tunnel with it, so the session goes
	// back to being one that can be started again.
	defer func() {
		s.mu.Lock()
		if s.conn == conn {
			s.conn = nil
			s.ifKID = ""
		}
		s.mu.Unlock()
		s.emit(Event{State: Ready, HEM: s.hemURL})
	}()

	for {
		raw, err := ipc.ReadMsg(conn)
		if err != nil {
			return
		}
		m, err := ipc.DecodeMsg(raw)
		if err != nil {
			continue
		}
		switch {
		case m.Type == ipc.TypeReply && m.Reply != nil && !m.Reply.OK:
			s.emit(Event{State: Ready, HEM: s.hemURL,
				Notice: m.Reply.Err, Err: errors.New(m.Reply.Err)})
		case m.Type == ipc.TypeEvent && m.Event != nil:
			ev := fromIPC(*m.Event, s.hemURL)
			s.emit(ev)

			// The component takes the tunnel down on stop and keeps the
			// connection, so nothing else would ever end it: the session stayed
			// one that held a connection, the presence watch stood aside as it
			// does while a tunnel is up, and the passphrase never came back.
			//
			// Ending it on the component saying the tunnel ended, rather than in
			// Disconnect, is what also covers a tunnel that ended on its own -
			// an expired token, or a peer nobody could reach.
			if ev.State == Ended {
				conn.Close()
			}
		}
	}
}

func fromIPC(e ipc.Event, hemURL string) Event {
	out := Event{
		HEM: hemURL, Peer: e.Peer, Addrs: e.Addrs,
		Rx: e.Rx, Tx: e.Tx,
		LastHandshake: e.LastHandshake, ExpiresAt: e.ExpiresAt,
		Notice: e.Notice,
	}
	switch e.State {
	case "connecting":
		out.State = Connecting
	case "connected":
		out.State = Connected
	case "ended":
		out.State = Ended
	default:
		out.State = Ready
	}
	return out
}

func (s *liveSession) Disconnect() error {
	s.mu.Lock()
	conn := s.conn
	s.mu.Unlock()
	if conn == nil {
		return nil
	}
	s.emit(Event{State: Disconnecting, HEM: s.hemURL})
	return ipc.WriteMsg(conn, ipc.Request{Op: ipc.OpStop})
}

// Close ends the session for good. Closing the connection is what takes the
// tunnel down: the component gives it to whoever opened it and takes it back
// when they go.
func (s *liveSession) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.conn != nil {
		s.conn.Close()
	}
	close(s.events)
	return nil
}

func (s *liveSession) emit(e Event) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if e.State == Ready {
		e.Phone = s.phone
	}
	e.Profiles, e.ProfilesHidden = s.profiles, s.hidden
	switch e.State {
	case Connecting, Connected, Disconnecting:
		if e.Active == "" {
			e.Active = s.active
		}
	default:
		s.active = ""
	}
	s.last = e
	s.mu.Unlock()

	select {
	case s.events <- e:
	default: // a window that is not reading is not a reason to block a tunnel
	}
}

// failed reports an error as a state the window can draw, and returns it for the
// caller that asked.
func (s *liveSession) failed(err error) error {
	s.emit(Event{State: Ready, HEM: s.hemURL, Notice: humanError(err), Err: err})
	return err
}

// pickIdentity and pickPeer apply the same rule the command line does: one is
// used without asking, several are offered (section 6.2 step 5, section 2).
func pickIdentity(ids []config.Identity, choose func([]config.Identity) (string, error)) (string, error) {
	switch {
	case len(ids) == 0:
		return "", session.Fail(session.KindIntegrity, "this module holds no configuration - provision it first")
	case len(ids) == 1:
		return ids[0].KID, nil
	case choose == nil:
		// The window supplies a chooser, so reaching this is not a person
		// meeting a limitation - it is a caller with nobody to ask, which on
		// this side means a test or a session built before the window was.
		return "", session.Fail(session.KindDevice,
			"this module holds %d identities and nothing here can ask which to use", len(ids))
	}
	return choose(ids)
}

func pickPeer(peers []config.Peer, choose func([]config.Peer) (string, error)) (string, error) {
	switch {
	case len(peers) == 0:
		return "", session.Fail(session.KindIntegrity, "the configuration names no peers")
	case len(peers) == 1 || choose == nil:
		// The stored order is the failover priority, so the first is the answer
		// somebody already wrote down.
		return peers[0].KID, nil
	}
	return choose(peers)
}

// sessionLength is how long a token is asked for.
//
// An hour was the command line's default because a terminal is watched. A window
// is not: a session ending mid-afternoon is the complaint
// this interface exists partly to answer, and the countdown it draws comes from
// the token rather than from this number.
var sessionLength = 8 * time.Hour

// watch says whether the module is there, so the window can offer a button that
// will work rather than one that explains itself afterwards - and, while a
// tunnel is up, so that pulling the module out ends the tunnel rather than
// leaving one that carries nothing.
//
// `GET /api/system/version` needs no authorisation, which is what makes this
// possible at all: presence is answered without asking anybody for anything. It
// is the same call the tunnel uses to check the HEM survived its own routes.
//
// Polled rather than pushed. A personal appliance appears when somebody plugs it
// in, and nothing tells us; three seconds is far below the patience of a person
// who has just done that, and the call is a round trip to a device on a USB link.
func (s *liveSession) watch(ctx context.Context) {
	tick := time.NewTicker(presencePoll)
	defer tick.Stop()

	present := false
	why := ""
	misses := 0
	for {
		now, reason := s.probe(ctx)

		// A module pulled out from under a running tunnel is the case this
		// whole loop was not covering. The tunnel notices on its own only at
		// the next rekey - up to two minutes later - and until then it draws
		// "connected" over an interface that can no longer complete a
		// handshake.
		//
		// Not on the first miss. The device may be inside the tunnel's own
		// AllowedIPs, where a route going in or out can cost a round trip, and
		// tearing a working tunnel down over one timeout would be a worse fault
		// than the one being fixed. Two consecutive misses is about six seconds
		// - twenty times better than waiting for the rekey, and it survives a
		// blip. It is the same shape as the tunnel's own ECDH retry policy,
		// which gives the device three attempts before giving up on it.
		if s.tunnelUp() {
			if now {
				misses = 0
			} else if misses++; misses >= presenceMisses {
				misses = 0
				s.emit(Event{State: Disconnecting, HEM: s.hemURL,
					Notice: "The module is gone - closing the tunnel."})
				_ = s.Disconnect()
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			continue
		}
		misses = 0

		// The reason is followed as well as the answer: a device that stays
		// away for a new reason - it answered, now the certificate is refused -
		// is a change worth redrawing for, and the old text would otherwise sit
		// there describing something that is no longer what is wrong.
		if now != present || reason != why {
			present, why = now, reason
			if present {
				s.askPhone(ctx)
				s.askProfiles(ctx)
				s.emit(Event{State: Ready, HEM: s.hemURL})
			} else {
				s.emit(Event{State: NoModule, HEM: s.hemURL, Reach: reason})
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// askPhone finds out whether the module that has just appeared has an
// Authenticator app paired with it: the device's own answer, from an anonymous
// search for the key the app leaves behind. Asked on appearance rather than on
// every poll - pairing is done once, and a module plugged out and in again is
// asked again.
func (s *liveSession) askPhone(ctx context.Context) {
	s.mu.Lock()
	url := s.hemURL
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, presenceTimeout)
	defer cancel()
	paired := session.PhonePaired(ctx, hem.NewClient(url, hem.Config{}))
	s.mu.Lock()
	s.phone = paired
	s.mu.Unlock()
}

// errListHidden is the token a profile listing does without: asked for one, the
// device has said it lists keys only to a token.
var errListHidden = errors.New("the module lists its profiles only after sign-in")

// askProfiles reads the module's list of profiles without a token - the search
// a device with allow_keysearch answers anonymously - so the window can show
// them before anybody signs in. Asked when the module appears and after
// anything that changes the list.
func (s *liveSession) askProfiles(ctx context.Context) {
	s.mu.Lock()
	url := s.hemURL
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, presenceTimeout)
	defer cancel()
	none := func(context.Context, string) (string, error) { return "", errListHidden }
	ids, err := config.Identities(ctx, hem.NewClient(url, hem.Config{}), none)
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case errors.Is(err, errListHidden):
		s.profiles, s.hidden = nil, true
	case err != nil:
		// Not known, which is not the same as none: a list that says "no
		// profiles" over a failed search would send somebody to import one.
		s.profiles, s.hidden = nil, true
	default:
		s.profiles, s.hidden = profilesOf(ids), false
	}
}

// profilesOf turns what config lists into what the window draws.
func profilesOf(ids []config.Identity) []Profile {
	out := make([]Profile, 0, len(ids))
	for _, id := range ids {
		p := Profile{KID: id.KID, Label: id.Label, Locked: id.Locked}
		for _, a := range id.Addrs {
			p.Addrs = append(p.Addrs, a.String())
		}
		out = append(out, p)
	}
	return out
}

// Delete removes one locked profile. One approval, for keymgmt:del alone.
func (s *liveSession) Delete(ctx context.Context, kid string, passphrase []byte) error {
	defer session.Zero(passphrase)
	s.mu.Lock()
	var target Profile
	for _, p := range s.profiles {
		if p.KID == kid {
			target = p
		}
	}
	s.mu.Unlock()
	if !target.Locked {
		return session.Fail(session.KindUsage, "only a locked profile can be deleted here")
	}
	dev := s.device(passphrase, time.Hour,
		func(msg string) { s.emit(Event{State: s.state(), HEM: s.hemURL, Notice: msg}) })
	dev.Expect = []string{"keymgmt:del"}
	client, auth, err := dev.Connect(ctx)
	if err != nil {
		return byPhone(dev, err)
	}
	defer auth.Wipe()
	tok, err := auth.Token(ctx, "keymgmt:del")
	if err != nil {
		return byPhone(dev, err)
	}
	if err := client.DeleteKey(ctx, tok, kid); err != nil {
		return session.Classify(err, session.KindDevice, "deleting the profile")
	}
	s.askProfiles(ctx)
	s.emit(Event{State: s.state(), HEM: s.hemURL, Notice: fmt.Sprintf("Profile %q deleted.", target.Label)})
	return nil
}

// device is how each of Connect, Renew and Import reaches the module. An empty
// passphrase means the phone: the window offers that only when an app is
// paired, and if it is not after all, session.Device says so rather than
// sending a push to nobody.
func (s *liveSession) device(passphrase []byte, length time.Duration, notify func(string)) session.Device {
	d := session.Device{URL: s.hemURL, ExpSecs: int(length.Seconds()), Notify: notify}
	if len(passphrase) == 0 {
		d.Mobile = true
	} else {
		// Handed over rather than read: the reading was done by a password
		// field, and this is only where it is spent.
		d.Passphrase = func() ([]byte, error) { return passphrase, nil }
	}
	return d
}

// viaPhone marks an error from an attempt approved on the phone, so that the
// window does not answer a declined push with "that passphrase was not
// accepted".
type viaPhone struct{ error }

func (e viaPhone) Unwrap() error { return e.error }

// byPhone wraps err when the attempt was a phone's to approve.
func byPhone(d session.Device, err error) error {
	if err == nil || !d.Mobile {
		return err
	}
	return viaPhone{err}
}

// tunnelUp says whether the component is holding a tunnel for this session.
func (s *liveSession) tunnelUp() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conn != nil && !s.closed
}

// probe asks the device whether it is there.
//
// It used to stop asking once a tunnel was up, on the grounds that the answer
// was then obvious or was being carried over the tunnel itself. Neither was
// true of the case that matters: a module unplugged mid-session is not obvious
// to anybody, and the tunnel carries on drawing a live connection until its
// next rekey discovers there is nothing to rekey against.
func (s *liveSession) probe(ctx context.Context) (bool, string) {
	s.mu.Lock()
	closed := s.closed
	url := s.hemURL
	s.mu.Unlock()
	if closed {
		return true, ""
	}

	ctx, cancel := context.WithTimeout(ctx, presenceTimeout)
	defer cancel()
	_, err := hem.NewClient(url, hem.Config{}).GetVersion(ctx)
	if err != nil {
		// Kept rather than discarded, and shown in the advanced panel rather
		// than on the main screen. "No module" is four different facts wearing
		// one word - nothing plugged in, no route to it, a name that does not
		// resolve, a certificate the system will not accept - and they are
		// indistinguishable from the outside, which on Windows cost an evening.
		// The friendly sentence stays where it is, because on a machine with
		// nothing plugged in a dial error is a worse first thing to read than
		// "plug in your key".
		return false, reachReason(err)
	}
	return true, ""
}

// reachReason names which of the four facts behind "no module" this one is.
//
// The SDK's text is the whole chain - "GET https://my.ence.do/api/system/version:
// Get \"https://my.ence.do/api/system/version\": context deadline exceeded" -
// which says the address twice, and the address is on the line above it. The
// cause is what the panel is opened for. The SDK flattens it into the message
// rather than wrapping it, so the kinds are told apart by the words Go's
// resolver, dialer and TLS put there, on Linux and on Windows; a cause none of
// them matches is shown as it came, less the repetition.
func reachReason(err error) string {
	msg := err.Error()
	var he *hem.HemError
	if errors.As(err, &he) && he.Code == "timeout" {
		return fmt.Sprintf("no answer in %s - nothing plugged in, or no route to it", presenceTimeout)
	}
	low := strings.ToLower(msg)
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(low, w) {
				return true
			}
		}
		return false
	}
	cause := msg
	if i := strings.LastIndex(msg, "\": "); i >= 0 {
		cause = msg[i+3:]
	}
	switch {
	case has("no such host", "server misbehaving"):
		return "the name does not resolve"
	case has("connection refused", "actively refused"):
		return "the address answered and refused the connection"
	case has("network is unreachable", "no route to host", "unreachable network", "unreachable host"):
		return "no route to the address"
	case has("x509:", "tls:", "certificate"):
		return "certificate not accepted: " + cause
	default:
		return cause
	}
}

// setHEM points the session at another appliance. The window offers this on the
// one screen where "no module" and "wrong address" are indistinguishable.
func (s *liveSession) setHEM(url string) {
	s.mu.Lock()
	s.hemURL = url
	s.phone = false
	s.mu.Unlock()
}

const (
	presencePoll    = 3 * time.Second
	presenceTimeout = 2 * time.Second

	// presenceMisses is how many polls in a row have to fail before a running
	// tunnel is taken down. See watch.
	presenceMisses = 2
)

// Import writes a configuration into the module. See Session.Import.
//
// A separate authorisation from Connect's, and deliberately so: this asks for
// keymgmt:gen, imp, upd and search, none of which a running tunnel needs, and
// the token is wiped when the write is done rather than living as long as a
// session. Somebody importing a profile is not somebody starting a tunnel, and
// the module is asked for exactly what each of those is.
func (s *liveSession) Import(ctx context.Context, passphrase []byte, p provision.Params) (provision.Result, error) {
	defer session.Zero(passphrase)

	// Long enough to write a configuration and no longer. Provisioning is a
	// handful of round trips; the eight hours a tunnel asks for would be eight
	// hours of a token that can create and delete keys.
	dev := s.device(passphrase, importSessionLength,
		func(msg string) { s.emit(Event{State: s.state(), HEM: s.hemURL, Notice: msg}) })
	// Everything provisioning will ask for, in the first request: two
	// approvals on a phone rather than one per scope, as on the command line.
	dev.Expect = provision.Expect(p)

	client, auth, err := dev.Connect(ctx)
	if err != nil {
		return provision.Result{}, byPhone(dev, err)
	}
	defer auth.Wipe()

	res, cleanup, err := provision.Run(ctx, client, auth, p,
		func(msg string) { s.emit(Event{State: s.state(), HEM: s.hemURL, Notice: msg}) })
	if err != nil {
		return provision.Result{}, importFailure(byPhone(dev, err), cleanup)
	}
	// The list now has one more; the window shows it without a restart.
	s.askProfiles(ctx)
	s.emit(Event{State: s.state(), HEM: s.hemURL})
	return res, nil
}

// importSessionLength is how long the token that writes a configuration lives.
var importSessionLength = 5 * time.Minute

// state is what the window is showing right now, so a progress line does not
// also change the screen underneath it.
func (s *liveSession) state() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last.State
}

// importFailure adds what was left in the module to the reason it failed.
//
// The command line prints these as instructions naming flags. A window has no
// flags, so it says the same facts as a sentence - and says them at all, because
// a failed import that leaves a key behind and does not mention it is how a
// module ends up with keys nobody can account for.
func importFailure(err error, c provision.Cleanup) error {
	switch {
	case c.RemovalErr != nil:
		return fmt.Errorf("%w\n\nThe key it created (%s) could not be removed either: %v. "+
			"It carries no configuration record, so it has to be deleted by key id.",
			err, c.IdentityKID, c.RemovalErr)
	case c.IdentityRemoved && c.ImportedPeers > 0:
		return fmt.Errorf("%w\n\nThe identity key it created was removed, but %d peer key(s) "+
			"were written before it failed and are still there.", err, c.ImportedPeers)
	case c.IdentityRemoved:
		return fmt.Errorf("%w\n\nNothing was left behind: the key it created was removed.", err)
	}
	return err
}

// Renew replaces the token a running tunnel acts with, without dropping it.
//
// This is not the token refresh recorded as a deliberate non-goal. That one
// would have needed the passphrase to outlive the authentication step, so that
// something could re-authorise on its own; here a person types it again, which
// is the whole difference. Nothing is kept, nothing renews itself, and a
// session that nobody renews still ends.
//
// The component has been able to do this since it was written - ipc.OpRefresh,
// and Tunnel.Refresh swapping the token into the live HSM session - and its
// author left a note saying why: renewal is a human act and the human is at the
// window. This is the window finally asking.
func (s *liveSession) Renew(ctx context.Context, passphrase []byte) error {
	defer session.Zero(passphrase)

	s.mu.Lock()
	conn, kid := s.conn, s.ifKID
	s.mu.Unlock()
	if conn == nil {
		return session.Fail(session.KindDevice, "there is no tunnel to renew")
	}
	if kid == "" {
		return session.Fail(session.KindDevice, "this session does not know which identity it is running as")
	}

	s.emit(Event{State: Connected, HEM: s.hemURL, Notice: "Renewing the session..."})

	dev := s.device(passphrase, sessionLength,
		func(msg string) { s.emit(Event{State: Connected, HEM: s.hemURL, Notice: msg}) })
	_, auth, err := dev.Connect(ctx)
	if err != nil {
		return byPhone(dev, err)
	}
	defer auth.Wipe()

	tok, err := auth.Token(ctx, "keymgmt:use:"+kid)
	if err != nil {
		return byPhone(dev, err)
	}
	if err := ipc.WriteMsg(conn, ipc.Request{Op: ipc.OpRefresh, Token: tok}); err != nil {
		return session.Classify(err, session.KindNetwork, "asking the component to take the new token")
	}
	// The new expiry arrives the way every other fact about the tunnel does -
	// the component reads it off the token and reports it - so nothing is
	// computed here from the length that was asked for.
	return nil
}
