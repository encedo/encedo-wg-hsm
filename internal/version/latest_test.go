package version

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"0.9.6", "0.9.5", true},
		{"0.9.5", "0.9.5", false},
		{"0.9.5", "0.9.6", false},
		{"0.10.0", "0.9.9", true},
		{"1.0.0", "0.9.9", true},
		{"0.9.5", "0.9.5-rc2", true}, // the release after its candidate
		{"0.9.5-rc2", "0.9.5", false},
		{"0.9.5-rc3", "0.9.5-rc2", true},
		{"0.9.5-rc10", "0.9.5-rc9", true},
		{"0.9.5-rc2", "0.9.5-rc2-3-gabc1234", false}, // a build past the tag
		{"0.9.5-rc2", "0.9.5-rc2-dirty", false},
		{"0.9.6-rc1", "0.9.5+v0.9.4-7-gabc1234", true}, // a build between releases
		{"0.9.5-rc1", "0.9.5+v0.9.4-7-gabc1234", false},
		{"0.9.6", "", false}, // unstamped: not told
		{"0.9.6", "dev", false},
	} {
		if got := newer(c.a, c.b); got != c.want {
			t.Errorf("newer(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// TestLatest: the number comes from the redirect, and only a number gets
// through - it is put into a notification, which on Windows is a script.
func TestLatest(t *testing.T) {
	for _, c := range []struct {
		location string
		want     string
		ok       bool
	}{
		{"/encedo/encedo-wg-hsm/releases/tag/v0.9.6", "0.9.6", true},
		{"https://github.com/encedo/encedo-wg-hsm/releases/tag/v0.9.5-rc2", "0.9.5-rc2", true},
		{"/encedo/encedo-wg-hsm/releases/tag/v0.9.6'; calc; '", "", false},
		{"/encedo/encedo-wg-hsm/releases/tag/v0.9.6-beta", "", false},
		{"/encedo/encedo-wg-hsm/releases", "", false}, // no release published
		{"", "", false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodHead || r.URL.Path != "/releases/latest" {
				t.Errorf("asked %s %s", r.Method, r.URL.Path)
			}
			if c.location != "" {
				w.Header().Set("Location", c.location)
				w.WriteHeader(http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		got, err := latest(context.Background(), srv.URL)
		srv.Close()
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("Location %q: got %q, %v; want %q, ok=%v", c.location, got, err, c.want, c.ok)
		}
	}
}
