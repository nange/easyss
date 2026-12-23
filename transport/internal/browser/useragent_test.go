package browser

import (
	"testing"

	utls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/require"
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
		require.Contains(t, got, tc.want, "ChromeUserAgentFor(%q) = %q, want platform %q and version %q", tc.goos, got, tc.want, ver)
		require.Contains(t, got, ver, "ChromeUserAgentFor(%q) = %q, want platform %q and version %q", tc.goos, got, tc.want, ver)
	}
}
