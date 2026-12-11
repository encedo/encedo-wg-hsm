package session

import (
	"testing"
	"time"
)

func TestPhoneTTL(t *testing.T) {
	for _, tc := range []struct {
		secs int
		want time.Duration
	}{
		{0, 0},
		{-5, 0},
		{30, time.Minute},
		{8 * 3600, 8 * time.Hour},
		{12 * 3600, 12 * time.Hour},
		{24 * 3600, 12 * time.Hour},
	} {
		if got := PhoneTTL(tc.secs); got != tc.want {
			t.Errorf("PhoneTTL(%d) = %v, want %v", tc.secs, got, tc.want)
		}
	}
}
