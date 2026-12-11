package session

import "time"

// The range a phone request may ask for: the SDK refuses anything outside it,
// and the device cuts any token at 12 h (firmware DEV-519).
const (
	minPhoneTTL = time.Minute
	maxPhoneTTL = 12 * time.Hour
)

// PhoneTTL is the period a phone request asks for, from the session length in
// seconds: held to 1 min .. 12 h, and zero (ask for nothing) for zero.
//
// It is a suggestion, not a setting. The Authenticator preselects it on the
// request screen - 15 min when nothing is asked - and the person approving can
// still pick another; the token says what was granted, and renewal is
// scheduled from that.
func PhoneTTL(secs int) time.Duration {
	if secs <= 0 {
		return 0
	}
	d := time.Duration(secs) * time.Second
	if d < minPhoneTTL {
		return minPhoneTTL
	}
	if d > maxPhoneTTL {
		return maxPhoneTTL
	}
	return d
}
