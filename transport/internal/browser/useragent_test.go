package browser

import (
	"strings"
	"testing"

	utls "github.com/refraction-networking/utls"
)

func TestChromeUserAgentMatchesUTLSVersionAndPlatform(t *testing.T) {
	ver := "Chrome/" + utls.HelloChrome_Auto.Version + ".0.0.0"
	for _, tc := range []struct {
		goos string
		want string
	}{
		{"windows", "Windows NT 10.0"},
		{"darwin", "Macintosh; Intel Mac OS X"},
		{"android", "Android 10"},
		{"linux", "X11; Linux x86_64"},
	} {
		got := ChromeUserAgentFor(tc.goos)
		if !strings.Contains(got, tc.want) || !strings.Contains(got, ver) {
			t.Fatalf("ChromeUserAgentFor(%q) = %q, want platform %q and version %q", tc.goos, got, tc.want, ver)
		}
	}
}
