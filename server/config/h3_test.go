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
}
