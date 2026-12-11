package bbr

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBandwidthEstimateBPS(t *testing.T) {
	t.Parallel()

	b := NewBbrSender(DefaultClock{}, 1200, ProfileStandard)
	b.maxBandwidth.Update(Bandwidth(8_000_000), b.roundTripCount) // 8 Mbit/s
	b.pacingRate = Bandwidth(80_000_000)                          // must not leak into the estimate
	require.Equal(t, uint64(1_000_000), b.BandwidthEstimateBPS())
}

func TestSetMaxDatagramSizeShrinkDefaultBranch(t *testing.T) {
	t.Parallel()

	b := NewBbrSender(DefaultClock{}, 1500, ProfileStandard)
	b.congestionWindow = b.minCongestionWindow + b.maxDatagramSize
	require.NotEqual(t, b.minCongestionWindow, b.congestionWindow)
	require.NotEqual(t, b.initialCongestionWindow, b.congestionWindow)

	require.NotPanics(t, func() { b.SetMaxDatagramSize(1200) })
	require.GreaterOrEqual(t, b.congestionWindow, b.minCongestionWindow)
	require.LessOrEqual(t, b.congestionWindow, b.maxCongestionWindow)
}
