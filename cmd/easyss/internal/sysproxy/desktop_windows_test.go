//go:build windows

package sysproxy

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	wsysproxy "github.com/wzshiming/sysproxy"
)

func TestWindowsDesktopNormalizesBypassAndWritesSingleAddress(t *testing.T) {
	t.Parallel()

	var legacyCalls []wsysproxy.Settings
	var singleCalls []string
	desktop := &windowsDesktop{
		setLegacy: func(settings wsysproxy.Settings) error {
			legacyCalls = append(legacyCalls, settings)
			return nil
		},
		setSingle: func(proxy string) error {
			singleCalls = append(singleCalls, proxy)
			return nil
		},
	}
	settings := wsysproxy.Settings{
		HTTP:    "127.0.0.1:5080",
		HTTPS:   "127.0.0.1:5080",
		NoProxy: []string{" localhost ", "", "127.0.0.1", "::1", "[::1]"},
	}

	err := desktop.set(settings)
	require.NoError(t, err, "set")
	require.Len(t, legacyCalls, 1, "legacy calls")
	require.Equal(t, []string{"localhost", "127.0.0.1", "[::1]", "[::1]"}, legacyCalls[0].NoProxy)
	require.Equal(t, "127.0.0.1:5080", legacyCalls[0].HTTP)
	require.Equal(t, "127.0.0.1:5080", legacyCalls[0].HTTPS)
	require.Equal(t, []string{"127.0.0.1:5080"}, singleCalls)
}

func TestWindowsDesktopClearsWithoutSingleAddress(t *testing.T) {
	t.Parallel()

	var legacyCalls []wsysproxy.Settings
	var singleCalls []string
	desktop := &windowsDesktop{
		setLegacy: func(settings wsysproxy.Settings) error {
			legacyCalls = append(legacyCalls, settings)
			return nil
		},
		setSingle: func(proxy string) error {
			singleCalls = append(singleCalls, proxy)
			return nil
		},
	}

	err := desktop.set(wsysproxy.Settings{})
	require.NoError(t, err, "set")
	require.Len(t, legacyCalls, 1, "legacy calls")
	require.Empty(t, singleCalls, "single-address calls")
}

// WinINET 把无协议前缀的地址用于 SOCKS 之外的协议，因此 FTP 也会走同一代理；
// 这里锁定该取舍，避免后续误以为 FTP 仍被关闭。
func TestWindowsSingleProxyServerIntentionallyCoversFTP(t *testing.T) {
	t.Parallel()

	settings := wsysproxy.Settings{HTTP: "127.0.0.1:5080", HTTPS: "127.0.0.1:5080"}
	require.Equal(t, "127.0.0.1:5080", windowsSingleProxyServer(settings))

	settings.FTP = "ftp.example:2121"
	require.Empty(t, windowsSingleProxyServer(settings))
}

func TestWindowsDesktopKeepsProtocolSplitWhenAddressesDiffer(t *testing.T) {
	t.Parallel()

	var legacyCalls []wsysproxy.Settings
	var singleCalls []string
	desktop := &windowsDesktop{
		setLegacy: func(settings wsysproxy.Settings) error {
			legacyCalls = append(legacyCalls, settings)
			return nil
		},
		setSingle: func(proxy string) error {
			singleCalls = append(singleCalls, proxy)
			return nil
		},
	}
	settings := wsysproxy.Settings{
		HTTP:  "http.example:8080",
		HTTPS: "https.example:8443",
		SOCKS: "socks.example:1080",
	}

	err := desktop.set(settings)
	require.NoError(t, err, "set")
	require.Len(t, legacyCalls, 1, "legacy calls")
	require.Equal(t, settings.HTTP, legacyCalls[0].HTTP)
	require.Equal(t, settings.HTTPS, legacyCalls[0].HTTPS)
	require.Equal(t, settings.SOCKS, legacyCalls[0].SOCKS)
	require.Equal(t, settings.FTP, legacyCalls[0].FTP)
	require.Equal(t, settings.PAC, legacyCalls[0].PAC)
	require.Equal(t, settings.AutoDetect, legacyCalls[0].AutoDetect)
	require.Empty(t, legacyCalls[0].NoProxy)
	require.Empty(t, singleCalls, "single-address calls")
}

func TestWindowsDesktopStopsOnLegacyError(t *testing.T) {
	t.Parallel()

	legacyErr := errors.New("registry locked")
	singleCalls := 0
	desktop := &windowsDesktop{
		setLegacy: func(wsysproxy.Settings) error { return legacyErr },
		setSingle: func(string) error {
			singleCalls++
			return nil
		},
	}

	err := desktop.set(wsysproxy.Settings{HTTP: "127.0.0.1:5080", HTTPS: "127.0.0.1:5080"})
	require.ErrorIs(t, err, legacyErr, "set")
	require.Zero(t, singleCalls, "single-address calls")
}

func TestWindowsDesktopPropagatesSingleAddressError(t *testing.T) {
	t.Parallel()

	writeErr := errors.New("registry locked")
	desktop := &windowsDesktop{
		setLegacy: func(wsysproxy.Settings) error { return nil },
		setSingle: func(string) error { return writeErr },
	}

	err := desktop.set(wsysproxy.Settings{HTTP: "127.0.0.1:5080", HTTPS: "127.0.0.1:5080"})
	require.ErrorIs(t, err, writeErr, "set")
}
