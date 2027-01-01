package version

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"time"
)

// Project is the program's page on GitHub. Its releases are where a newer
// version is looked up, and only when the person turned that on (the window's
// Settings, New versions), as Encedo Bridge does.
const Project = "https://github.com/encedo/encedo-wg-hsm"

// Page is where a version is downloaded.
func Page(number string) string { return Project + "/releases/tag/v" + number }

// released takes the number from the redirect of releases/latest. Digits, dots
// and an -rcN, nothing else: the number goes into a notification, which on
// Windows is a PowerShell script. The release candidates count because they are
// what is published until 1.0; a release marked as a pre-release on GitHub is
// skipped by releases/latest itself, and so are drafts.
var released = regexp.MustCompile(`/releases/tag/v(\d{1,5}\.\d{1,5}\.\d{1,5}(?:-rc\d{1,3})?)$`)

// Latest asks GitHub for the newest published release. The answer is a
// redirect to its page, so nothing is downloaded and no API limit applies.
func Latest(ctx context.Context) (string, error) { return latest(ctx, Project) }

func latest(ctx context.Context, project string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, project+"/releases/latest", nil)
	if err != nil {
		return "", err
	}
	c := http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	m := released.FindStringSubmatch(resp.Header.Get("Location"))
	if m == nil {
		return "", fmt.Errorf("GitHub did not name a release (HTTP %d)", resp.StatusCode)
	}
	return m[1], nil
}

// Newer says whether a release is newer than this build.
func Newer(number string) bool { return newer(number, Version) }

// stamp reads x.y.z and an optional -rcN from the front of a version. What
// follows is ignored: the commit of a build past a tag (0.9.5-rc2-3-gabc1234),
// of one between releases (0.9.5+v0.9.4-7-gabc1234), or -dirty. rc 0 is the
// release itself, which comes after every candidate for it.
var stamp = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)(?:-rc(\d+))?`)

func parse(s string) (v [4]int, ok bool) {
	m := stamp.FindStringSubmatch(s)
	if m == nil {
		return v, false
	}
	for i := 0; i < 3; i++ {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	v[3] = 1 << 30 // no -rc: the release
	if m[4] != "" {
		v[3], _ = strconv.Atoi(m[4])
	}
	return v, true
}

// newer reports whether a is a later version than b. A build whose version
// cannot be read is never told of another: it is not one anybody downloaded.
func newer(a, b string) bool {
	x, okA := parse(a)
	y, okB := parse(b)
	if !okA || !okB {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return false
}
