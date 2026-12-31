package main

import (
	"context"
	"time"

	"github.com/encedo/encedo-wg-hsm/internal/provision"
)

// State is what the window shows. The module being present is a state of its
// own rather than a disabled button, because for this product the identity is a
// physical object and "plug in your key" is a thing a person can act on.
type State int

const (
	NoModule State = iota
	Ready
	Connecting
	Connected
	Disconnecting
	Ended
)

func (s State) String() string {
	switch s {
	case NoModule:
		return "no module"
	case Ready:
		return "ready"
	case Connecting:
		return "connecting"
	case Connected:
		return "connected"
	case Disconnecting:
		return "disconnecting"
	default:
		return "ended"
	}
}

// Event is everything the interface knows. It is a snapshot rather than a delta
// so a late subscriber cannot end up displaying a state that was never true.
type Event struct {
	State State
	Peer  string

	// Addrs is what the tunnel's interface was given, in CIDR form. Usually one;
	// the window shows the first and says how many more there are, because the
	// question this answers - "what is my address on the VPN" - has one answer
	// in every configuration anybody has written so far.
	Addrs []string

	// HEM is where the module is being looked for. It belongs in the state
	// rather than in a settings dialogue: a personal appliance answers at a
	// fixed address on its own link and nobody ever changes it, while an
	// enterprise one is somewhere on the network and cannot be guessed. The
	// window has to be able to say which it is looking at, or "no module" is
	// indistinguishable from "wrong address".
	HEM string

	// ExpiresAt is read from the token, never computed from the requested
	// session length. A soak run on 2026-08-11 asked for eight hours and the
	// session ended after seven and a half; a countdown derived from the request
	// would have been wrong by twenty-seven minutes, and wrong in the direction
	// that strands somebody mid-afternoon.
	ExpiresAt time.Time

	LastHandshake time.Time
	Rx, Tx        uint64

	// Phone is whether the module has an Authenticator app paired with it, so
	// that an empty passphrase can mean "approve on the phone". Set on Ready.
	Phone bool

	// Reach is why the device did not answer, when it did not. Empty otherwise.
	//
	// It is deliberately not a Notice: the presence check runs every three
	// seconds and a machine with nothing plugged in fails it forever, so this
	// would be an alert that never stops. It belongs in the advanced panel,
	// where somebody is already looking for a reason.
	Reach string

	// Notice carries something worth telling the user that is not an error -
	// failover moving to another peer, most of all.
	Notice string
	Err    error

	// Profiles are the VPN profiles the module holds, as its anonymous key
	// search lists them - what the window's list shows. Read when the module
	// appears and after an import or a delete; nothing vouches for it until a
	// profile is loaded to connect. ProfilesHidden says the device lists its
	// keys only to a token (allow_keysearch off): the list is then unknown
	// until somebody signs in, and Connect asks which one.
	Profiles       []Profile
	ProfilesHidden bool

	// Active is the KID of the profile being connected or connected.
	Active string
}

// Profile is one entry of the list: a configuration the module holds.
type Profile struct {
	KID   string
	Label string
	Addrs []string
	// Locked is a profile in its key's own read-only description; the
	// editable tree of records (provision --editable) is not.
	Locked bool
}

// ProfileByKID finds a profile of the event's list.
func (e Event) ProfileByKID(kid string) (Profile, bool) {
	for _, p := range e.Profiles {
		if p.KID == kid {
			return p, true
		}
	}
	return Profile{}, false
}

// Session is the whole of what the interface drives. The skeleton runs against
// fakeSession; the real one arrives when the tunnel lifecycle moves out of
// cmd/wg-hem into internal/. That move is a separate change on main, and this
// interface is its specification: if the window only ever reads Events, then
// swapping the implementation should not touch a line of interface code.
type Session interface {
	// Connect starts the tunnel with the profile kid, or - kid empty, when the
	// list is hidden - the one the module holds or the person picks. The
	// passphrase is passed rather than read, because the thing doing the
	// reading is a window now; empty means the phone.
	Connect(ctx context.Context, kid string, passphrase []byte) error

	// Delete removes one locked profile: its identity key, which cannot be
	// recovered. Not for a tree, whose peer records would be left behind.
	Delete(ctx context.Context, kid string, passphrase []byte) error

	// Disconnect brings the tunnel down and leaves the session usable.
	Disconnect() error

	// Renew replaces the token a running tunnel acts with, so a session can be
	// extended without the tunnel going down.
	//
	// It takes a passphrase because that is the entire difference between this
	// and the token refresh recorded as a deliberate non-goal: that one would
	// have needed the passphrase to outlive the authentication step so that
	// something could re-authorise unattended. Here a person authorises again.
	// A session nobody renews still ends.
	Renew(ctx context.Context, passphrase []byte) error

	// Import writes a configuration into the module and returns what the far
	// end has to be told. It does not start a tunnel, and it needs nothing
	// privileged: provisioning talks to the module over its own API and touches
	// no interface, no route and no file.
	//
	// The passphrase is passed and spent here, the same way Connect spends one,
	// because this is a separate authorisation - different scopes, and a token
	// that has no business outliving the write it was asked for.
	Import(ctx context.Context, passphrase []byte, p provision.Params) (provision.Result, error)

	// Events emits a snapshot whenever anything changes. Closed by Close.
	Events() <-chan Event

	// Close ends the session for good. Closing the window calls this, which is
	// the whole architecture in one line: the window is the session, so nothing
	// holding a credential outlives it.
	Close() error
}
