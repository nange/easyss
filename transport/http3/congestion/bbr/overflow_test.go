package bbr

import (
	"math"
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
	"github.com/stretchr/testify/require"
)

// 10Gbps × 1s 曾让 bytesFromBandwidthAndTimeDelta 的 int64 乘法回绕成负数。
func TestBytesFromBandwidthAndTimeDeltaNoOverflow(t *testing.T) {
	t.Parallel()

	require.Equal(t, congestion.ByteCount(1_250_000_000), bytesFromBandwidthAndTimeDelta(Bandwidth(10_000_000_000), time.Second))
	require.Equal(t, congestion.ByteCount(1_437_500_000), bdpFromRttAndBandwidth(230*time.Millisecond, Bandwidth(50_000_000_000)))
	require.Equal(t, congestion.ByteCount(0), bytesFromBandwidthAndTimeDelta(Bandwidth(1), 0))
	require.Equal(t, congestion.ByteCount(0), bytesFromBandwidthAndTimeDelta(0, time.Second))
	require.Equal(t, maxSafeBytes, bytesFromBandwidthAndTimeDelta(Bandwidth(math.MaxUint64), time.Duration(math.MaxInt64)))
}

func TestMaxAckHeightTrackerUpdateNoOverflow(t *testing.T) {
	t.Parallel()

	tr := newMaxAckHeightTracker(10)
	t0 := monotime.Now()
	require.Zero(t, tr.Update(Bandwidth(10_000_000_000), false, 1, 100, 90, t0, 100))
	// 1s 后 expected=1.25GB > epochBytes，应正常开新 epoch，而不是算出 ~1GB 的伪 extraAcked。
	require.Zero(t, tr.Update(Bandwidth(10_000_000_000), false, 1, 200, 190, t0.Add(time.Second), 100))
}

func TestBandwidthFromDeltaNoOverflow(t *testing.T) {
	t.Parallel()

	require.Equal(t, Bandwidth(80_000_000_000), BandwidthFromDelta(10_000_000_000, time.Second))
	require.Equal(t, Bandwidth(0), BandwidthFromDelta(0, time.Second))
	require.Equal(t, Bandwidth(0), BandwidthFromDelta(100, 0))
	require.Equal(t, Bandwidth(math.MaxUint64), BandwidthFromDelta(10_000_000_000, time.Nanosecond))
}

func TestBandwidthSamplerInFlightAndIdle(t *testing.T) {
	t.Parallel()

	s := newBandwidthSampler(10)
	now := monotime.Now()
	const size congestion.ByteCount = 1200

	// fork 的 SentPacket 传入的 bytesInFlight 已经包含本包：记录值不得再加一次。
	s.OnPacketSent(now, 1, size, size, true)
	state := s.connectionStateMap.GetEntry(1)
	require.NotNil(t, state)
	require.Equal(t, size, state.sendTimeState.bytesInFlight)
	s.OnPacketSent(now.Add(time.Millisecond), 2, size, 2*size, true)
	state = s.connectionStateMap.GetEntry(2)
	require.NotNil(t, state)
	require.Equal(t, 2*size, state.sendTimeState.bytesInFlight)

	s.onPacketAcknowledged(now.Add(10*time.Millisecond), 1)
	oldAckTime := s.lastAckedPacketAckTime

	// 空闲 5s 后只有本包在飞（bytesInFlight == bytes）：必须重开 ack epoch。
	idleSend := now.Add(5 * time.Second)
	s.OnPacketSent(idleSend, 3, size, size, true)
	require.True(t, s.lastAckedPacketAckTime.Equal(idleSend), "空闲后首包必须以发送时间重置 ack 基准")
	require.Equal(t, idleSend, s.lastAckedPacketSentTime)
	require.Equal(t, s.totalBytesSent, s.totalBytesSentAtLastAckedPacket)
	require.False(t, oldAckTime.Equal(s.lastAckedPacketAckTime))

	// 首包样本按两包之间的短间隔算，不得把 5s 空闲摊进带宽。
	sample := s.onPacketAcknowledged(idleSend.Add(10*time.Millisecond), 3)
	require.Equal(t, BandwidthFromDelta(size, 10*time.Millisecond), sample.bandwidth)
}

func TestBbrSenderInProbeRtt(t *testing.T) {
	t.Parallel()

	b := NewBbrSender(DefaultClock{}, congestion.InitialPacketSize, ProfileStandard)
	require.False(t, b.InProbeRtt())
	b.mode = bbrModeProbeRtt
	require.True(t, b.InProbeRtt())
	b.enterProbeBandwidthMode(DefaultClock{}.Now())
	require.False(t, b.InProbeRtt())
}
