package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBPSToMbps(t *testing.T) {
	t.Parallel()

	require.Zero(t, BPSToMbps(0))
	require.Equal(t, uint64(1), BPSToMbps(MbpsToBPS(1)))
	require.Equal(t, uint64(100), BPSToMbps(MbpsToBPS(100)))
}

func TestResolveH3BandwidthBPS(t *testing.T) {
	t.Parallel()

	tx, rx := ResolveClientH3BandwidthBPS(0, 0)
	require.Equal(t, uint64(MbpsToBPS(DefaultClientH3MaxTxMbps)), tx)
	require.Equal(t, uint64(MbpsToBPS(DefaultClientH3MaxRxMbps)), rx)

	tx, rx = ResolveServerH3BandwidthBPS(0, 0)
	require.Equal(t, uint64(MbpsToBPS(DefaultServerH3MaxTxMbps)), tx)
	require.Equal(t, uint64(MbpsToBPS(DefaultServerH3MaxRxMbps)), rx)

	tx, rx = ResolveClientH3BandwidthBPS(MbpsToBPS(100), 0)
	require.Equal(t, uint64(MbpsToBPS(100)), tx)
	require.Equal(t, uint64(MbpsToBPS(DefaultClientH3MaxRxMbps)), rx)
}
