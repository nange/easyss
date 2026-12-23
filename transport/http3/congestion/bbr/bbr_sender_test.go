// Ported from github.com/apernet/hysteria core/internal/congestion/bbr (MIT, Copyright 2023 Toby)
// See LICENSE in this directory for the full license text.

package bbr

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
	"github.com/stretchr/testify/require"
)

func TestSetMaxDatagramSizeRescalesPacketSizedWindows(t *testing.T) {
	const oldMaxDatagramSize = congestion.ByteCount(1000)
	const newMaxDatagramSize = congestion.ByteCount(1400)
	const initialCongestionWindowPackets = congestion.ByteCount(20)
	const maxCongestionWindowPackets = congestion.ByteCount(80)

	b := newBbrSender(
		DefaultClock{},
		oldMaxDatagramSize,
		initialCongestionWindowPackets*oldMaxDatagramSize,
		maxCongestionWindowPackets*oldMaxDatagramSize,
		ProfileStandard,
	)
	b.congestionWindow = b.initialCongestionWindow

	b.SetMaxDatagramSize(newMaxDatagramSize)

	require.Equal(t, initialCongestionWindowPackets*newMaxDatagramSize, b.initialCongestionWindow)
	require.Equal(t, maxCongestionWindowPackets*newMaxDatagramSize, b.maxCongestionWindow)
	require.Equal(t, minCongestionWindowPackets*newMaxDatagramSize, b.minCongestionWindow)
	require.Equal(t, initialCongestionWindowPackets*newMaxDatagramSize, b.congestionWindow)
}

func TestSetMaxDatagramSizeClampsCongestionWindow(t *testing.T) {
	const oldMaxDatagramSize = congestion.ByteCount(1000)
	const newMaxDatagramSize = congestion.ByteCount(1400)

	b := NewBbrSender(DefaultClock{}, oldMaxDatagramSize, ProfileStandard)
	b.congestionWindow = b.minCongestionWindow + oldMaxDatagramSize
	b.recoveryWindow = b.minCongestionWindow + oldMaxDatagramSize

	b.SetMaxDatagramSize(newMaxDatagramSize)

	require.Equal(t, b.minCongestionWindow, b.congestionWindow)
	require.Equal(t, b.minCongestionWindow, b.recoveryWindow)
}

func TestReseedWindowRaisesWindowToTarget(t *testing.T) {
	b := NewBbrSender(DefaultClock{}, 1500, ProfileStandard)
	b.minRtt = 100 * time.Millisecond
	b.maxBandwidth.Update(Bandwidth(40_000_000), 0)
	b.congestionWindow = b.minCongestionWindow
	b.recoveryState = bbrRecoveryStateGrowth
	b.recoveryWindow = b.minCongestionWindow

	b.ReseedWindow()

	require.False(t, b.InRecovery())
	require.Zero(t, b.recoveryWindow)
	require.Greater(t, b.congestionWindow, b.minCongestionWindow)
	require.Equal(t, b.getTargetCongestionWindow(b.congestionWindowGain), b.GetCongestionWindow())

	bigger := b.congestionWindow + 1500
	b.congestionWindow = bigger
	b.ReseedWindow()
	require.Equal(t, bigger, b.congestionWindow, "已在目标之上的窗口不得下调")
}

func TestReseedWindowExitsProbeRtt(t *testing.T) {
	b := NewBbrSender(DefaultClock{}, 1500, ProfileStandard)
	b.minRtt = 100 * time.Millisecond
	b.maxBandwidth.Update(Bandwidth(40_000_000), 0)
	b.isAtFullBandwidth = true
	b.congestionWindow = b.minCongestionWindow
	b.mode = bbrModeProbeRtt
	b.exitProbeRttAt = DefaultClock{}.Now()
	b.probeRttRoundPassed = true

	b.ReseedWindow()

	require.NotEqual(t, bbrMode(bbrModeProbeRtt), b.mode, "handoff must leave ProbeRTT")
	require.False(t, b.InRecovery())
	require.Equal(t, b.getTargetCongestionWindow(b.congestionWindowGain), b.GetCongestionWindow())
	require.Greater(t, b.GetCongestionWindow(), b.minCongestionWindow,
		"effective window returned after handoff must be the reseeded BDP window")
}

func TestNewBbrSenderAppliesProfiles(t *testing.T) {
	testCases := []struct {
		name                                string
		profile                             Profile
		highGain                            float64
		highCwndGain                        float64
		congestionWindowGainConstant        float64
		numStartupRtts                      int64
		drainToTarget                       bool
		detectOvershooting                  bool
		bytesLostMultiplier                 uint8
		enableAckAggregationDuringStartup   bool
		expireAckAggregationInStartup       bool
		enableOverestimateAvoidance         bool
		reduceExtraAckedOnBandwidthIncrease bool
	}{
		{
			name:                         "standard",
			profile:                      ProfileStandard,
			highGain:                     defaultHighGain,
			highCwndGain:                 derivedHighCWNDGain,
			congestionWindowGainConstant: 2.0,
			numStartupRtts:               roundTripsWithoutGrowthBeforeExitingStartup,
			bytesLostMultiplier:          2,
		},
		{
			name:                                "conservative",
			profile:                             ProfileConservative,
			highGain:                            2.25,
			highCwndGain:                        1.75,
			congestionWindowGainConstant:        1.75,
			numStartupRtts:                      2,
			drainToTarget:                       true,
			detectOvershooting:                  true,
			bytesLostMultiplier:                 1,
			enableOverestimateAvoidance:         true,
			reduceExtraAckedOnBandwidthIncrease: true,
		},
		{
			name:                              "aggressive",
			profile:                           ProfileAggressive,
			highGain:                          3.0,
			highCwndGain:                      2.25,
			congestionWindowGainConstant:      2.5,
			numStartupRtts:                    4,
			bytesLostMultiplier:               2,
			enableAckAggregationDuringStartup: true,
			expireAckAggregationInStartup:     true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b := NewBbrSender(DefaultClock{}, congestion.InitialPacketSize, tc.profile)
			require.Equal(t, tc.profile, b.profile)
			require.InDelta(t, tc.highGain, b.highGain, 1e-9)
			require.InDelta(t, tc.highCwndGain, b.highCwndGain, 1e-9)
			require.InDelta(t, tc.congestionWindowGainConstant, b.congestionWindowGainConstant, 1e-9)
			require.Equal(t, tc.numStartupRtts, b.numStartupRtts)
			require.Equal(t, tc.drainToTarget, b.drainToTarget)
			require.Equal(t, tc.detectOvershooting, b.detectOvershooting)
			require.Equal(t, tc.bytesLostMultiplier, b.bytesLostMultiplierWhileDetectingOvershooting)
			require.Equal(t, tc.enableAckAggregationDuringStartup, b.enableAckAggregationDuringStartup)
			require.Equal(t, tc.expireAckAggregationInStartup, b.expireAckAggregationInStartup)
			require.Equal(t, tc.enableOverestimateAvoidance, b.sampler.IsOverestimateAvoidanceEnabled())
			require.Equal(t, tc.reduceExtraAckedOnBandwidthIncrease, b.sampler.maxAckHeightTracker.reduceExtraAckedOnBandwidthIncrease)
			require.InDelta(t, b.highGain, b.pacingGain, 1e-9)
			require.InDelta(t, b.highCwndGain, b.congestionWindowGain, 1e-9)
		})
	}
}

func TestParseProfile(t *testing.T) {
	profile, err := ParseProfile("")
	require.NoError(t, err)
	require.Equal(t, ProfileStandard, profile)

	profile, err = ParseProfile("Aggressive")
	require.NoError(t, err)
	require.Equal(t, ProfileAggressive, profile)

	_, err = ParseProfile("turbo")
	require.EqualError(t, err, `unsupported BBR profile "turbo"`)
}

// 上游在尺寸减小时 panic；本仓库初始 EMSGSIZE 回退会让 PMTU 下降，必须安全收缩并夹取窗口。
func TestSetMaxDatagramSizeShrinkIsSafe(t *testing.T) {
	const largeMaxDatagramSize = congestion.ByteCount(1452)
	const smallMaxDatagramSize = congestion.ByteCount(1200)

	b := NewBbrSender(DefaultClock{}, largeMaxDatagramSize, ProfileStandard)
	// 相等尺寸与重复设置必须幂等。
	b.SetMaxDatagramSize(largeMaxDatagramSize)
	require.Equal(t, largeMaxDatagramSize, b.maxDatagramSize)

	require.NotPanics(t, func() {
		b.SetMaxDatagramSize(smallMaxDatagramSize)
	})
	require.Equal(t, smallMaxDatagramSize, b.maxDatagramSize)
	require.Equal(t, congestion.ByteCount(minCongestionWindowPackets)*smallMaxDatagramSize, b.minCongestionWindow)
	require.GreaterOrEqual(t, b.congestionWindow, b.minCongestionWindow)
	require.LessOrEqual(t, b.congestionWindow, b.maxCongestionWindow)
	require.GreaterOrEqual(t, b.recoveryWindow, b.minCongestionWindow)
	require.LessOrEqual(t, b.recoveryWindow, b.maxCongestionWindow)

	cwnd := b.congestionWindow
	b.SetMaxDatagramSize(smallMaxDatagramSize)
	require.Equal(t, cwnd, b.congestionWindow)
}

type fakeRTTStats struct {
	srtt   time.Duration
	minRTT time.Duration
}

func (f fakeRTTStats) MinRTT() time.Duration                  { return f.minRTT }
func (f fakeRTTStats) LatestRTT() time.Duration               { return f.srtt }
func (f fakeRTTStats) SmoothedRTT() time.Duration             { return f.srtt }
func (f fakeRTTStats) MeanDeviation() time.Duration           { return 0 }
func (f fakeRTTStats) MaxAckDelay() time.Duration             { return 0 }
func (f fakeRTTStats) PTO(bool) time.Duration                 { return f.srtt }
func (f fakeRTTStats) UpdateRTT(time.Duration, time.Duration) {}
func (f fakeRTTStats) SetMaxAckDelay(time.Duration)           {}
func (f fakeRTTStats) SetInitialRTT(time.Duration)            {}

func newIdleBbrSender() *bbrSender {
	b := NewBbrSender(DefaultClock{}, congestion.InitialPacketSize, ProfileStandard)
	b.SetRTTStatsProvider(fakeRTTStats{srtt: 50 * time.Millisecond, minRTT: 50 * time.Millisecond})
	b.isAtFullBandwidth = true
	b.mode = bbrModeProbeBw
	b.pacingGain = 1
	b.congestionWindow = b.minCongestionWindow
	return b
}

// 发送方向空闲超过 1 个 RTT 后必须回到 STARTUP 重新测量，否则 PROBE_BW 会带着过期估计
// 把 cwnd 锁在初始窗口（代理流量的典型形状）。
func TestBbrRestartsStartupAfterIdle(t *testing.T) {
	b := newIdleBbrSender()
	b.lastSentTime = monotime.Now().Add(-time.Second)

	now := monotime.Now()
	size := congestion.ByteCount(congestion.InitialPacketSize)
	b.OnPacketSent(now, size, 1, size, true)

	require.True(t, b.InSlowStart())
	require.False(t, b.isAtFullBandwidth)
	require.InDelta(t, b.highGain, b.pacingGain, 1e-9)
}

func TestBbrIdleRestartRequiresIdleWindow(t *testing.T) {
	size := congestion.ByteCount(congestion.InitialPacketSize)

	t.Run("other packets in flight", func(t *testing.T) {
		b := newIdleBbrSender()
		now := monotime.Now()
		b.lastSentTime = now.Add(-time.Second)
		// fork 传入的 bytesInFlight 已含本包：4 个包在飞说明发送方向并不空闲。
		b.OnPacketSent(now, 4*size, 1, size, true)
		require.False(t, b.InSlowStart())
	})

	t.Run("idle shorter than min rtt", func(t *testing.T) {
		b := newIdleBbrSender()
		now := monotime.Now()
		b.lastSentTime = now.Add(-10 * time.Millisecond)
		b.OnPacketSent(now, size, 1, size, true)
		require.False(t, b.InSlowStart())
	})

	t.Run("ack only packet", func(t *testing.T) {
		b := newIdleBbrSender()
		now := monotime.Now()
		b.lastSentTime = now.Add(-time.Second)
		b.OnPacketSent(now, size, 1, size, false)
		require.False(t, b.InSlowStart())
	})
}
