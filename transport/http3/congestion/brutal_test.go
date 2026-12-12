package congestion

import (
	"testing"
	"time"

	quiccongestion "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
)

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

func TestBrutalCongestionWindowAndLoss(t *testing.T) {
	t.Parallel()

	h := newHandle(config.MbpsToBPS(50))
	b := newBrutalSender(h, brutalExplicitMinAckRate, nil)
	b.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	b.SetMaxDatagramSize(1200)

	// 50 Mbps * 100ms * 2 / ackRate(1) = 1.25 MB
	require.Equal(t, quiccongestion.ByteCount(1_250_000), b.GetCongestionWindow())
	require.True(t, b.CanSend(1_000_000))
	require.False(t, b.CanSend(2_000_000))

	now := monotime.Now()
	acked := make([]quiccongestion.AckedPacketInfo, 90)
	lost := make([]quiccongestion.LostPacketInfo, 10)
	b.OnCongestionEventEx(0, now, acked, lost)
	require.InDelta(t, 0.9, b.ackRate, 1e-9)
	require.InDelta(t, float64(1_250_000)/0.9, float64(b.GetCongestionWindow()), 1)

	loss, samples := b.lossStats(now)
	require.InDelta(t, 0.1, loss, 1e-9)
	require.Equal(t, uint64(100), samples)

	loss, samples = b.lossStats(now.Add(6 * time.Second))
	require.Zero(t, loss)
	require.Zero(t, samples, "5s window must expire old samples")

	// 对端声明更小的接收上限：目标立即下降。
	h.SetPeerBPS(config.MbpsToBPS(20))
	require.InDelta(t, float64(config.MbpsToBPS(20))*0.1*2/0.9, float64(b.GetCongestionWindow()), 1)

	// 极低目标被 16*MTU 下限托住。
	h.SetPeerBPS(MinPeerBPS)
	require.Equal(t, quiccongestion.ByteCount(16*1200), b.GetCongestionWindow())

	// MTU 升降都不能 panic，且下限跟随新 MTU。
	require.NotPanics(t, func() { b.SetMaxDatagramSize(1400) })
	require.NotPanics(t, func() { b.SetMaxDatagramSize(1200) })
	require.GreaterOrEqual(t, b.GetCongestionWindow(), quiccongestion.ByteCount(16*1200))
}

func TestBrutalClampsLossCompensation(t *testing.T) {
	t.Parallel()

	h := newHandle(config.MbpsToBPS(50))
	b := newBrutalSender(h, brutalExplicitMinAckRate, nil)
	b.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	b.SetMaxDatagramSize(1200)

	// 80% 丢包：显式 brutal 把 ackRate 夹在 0.8，最多 25% 补偿。
	b.OnCongestionEventEx(0, monotime.Now(), make([]quiccongestion.AckedPacketInfo, 20), make([]quiccongestion.LostPacketInfo, 80))
	require.InDelta(t, 0.8, b.ackRate, 1e-9)
	require.InDelta(t, float64(1_250_000)/0.8, float64(b.GetCongestionWindow()), 1)
}

func TestBrutalAutoMinAckRate(t *testing.T) {
	t.Parallel()

	h := newHandle(config.MbpsToBPS(50))
	b := newBrutalSender(h, brutalAutoMinAckRate, nil)
	b.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	b.SetMaxDatagramSize(1200)
	b.OnCongestionEventEx(0, monotime.Now(), make([]quiccongestion.AckedPacketInfo, 20), make([]quiccongestion.LostPacketInfo, 80))
	require.InDelta(t, 0.6, b.ackRate, 1e-9)
}
