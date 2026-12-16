package config

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
)

func TestH3CongestionDefaults(t *testing.T) {
	t.Parallel()

	var fc FileConfig
	applyDefaults(&fc)
	require.Equal(t, config.H3CongestionAuto, fc.Transport.H3Congestion)
	require.Equal(t, uint64(config.DefaultServerH3MaxTxMbps), fc.Transport.H3MaxTxMbps)
	require.Equal(t, uint64(config.DefaultServerH3MaxRxMbps), fc.Transport.H3MaxRxMbps)
	require.True(t, fc.Transport.H3EnabledOrDefault())
}

func TestLoadConfigH3Enabled(t *testing.T) {
	t.Parallel()

	cases := []struct {
		body         string
		wantEnabled  bool
		wantExplicit bool
	}{
		{`{"server":{"host":"example.com"}}`, true, false},
		{`{"server":{"host":"example.com"},"transport":{"h3_enabled":true}}`, true, true},
		{`{"server":{"host":"example.com"},"transport":{"h3_enabled":false}}`, false, false},
	}
	for _, tc := range cases {
		fc, err := LoadConfig(writeConfig(t, tc.body))
		require.NoError(t, err, tc.body)
		require.Equal(t, tc.wantEnabled, fc.Transport.H3EnabledOrDefault(), tc.body)
		require.Equal(t, tc.wantExplicit, fc.Transport.H3ExplicitlyEnabled(), tc.body)
	}
}

func TestH3CongestionValidation(t *testing.T) {
	t.Parallel()

	var fc FileConfig
	applyDefaults(&fc)
	require.NoError(t, fc.validateTransport())

	fc.Transport.H3Congestion = "cubic"
	require.Error(t, fc.validateTransport())

	fc.Transport.H3Congestion = "brutal"
	require.NoError(t, fc.validateTransport(), "default bandwidth covers brutal")
}

func TestExampleConfigH3Fields(t *testing.T) {
	t.Parallel()

	fc := ExampleConfig()
	require.Equal(t, config.DefaultH3Congestion, fc.Transport.H3Congestion)
	require.Equal(t, uint64(config.DefaultServerH3MaxTxMbps), fc.Transport.H3MaxTxMbps)
	require.Equal(t, uint64(config.DefaultServerH3MaxRxMbps), fc.Transport.H3MaxRxMbps)
	require.NotNil(t, fc.Transport.H3Enabled)
	require.True(t, *fc.Transport.H3Enabled)
	require.True(t, fc.Transport.H3EnabledOrDefault())
}
