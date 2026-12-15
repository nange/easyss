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

	w := b.windowStats(now)
	require.InDelta(t, 0.1, w.lossRate(), 1e-9)
	require.Equal(t, uint64(100), w.samples())

	w = b.windowStats(now.Add(6 * time.Second))
	require.Zero(t, w.lossRate())
	require.Zero(t, w.samples(), "5s window must expire old samples")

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

// 同一个 5 秒窗口还要给出投递吞吐：包数会被 MTU 与 ACK 聚合照骗，判断"接管有没有把
// 吞吐提上去"只能按确认字节算。
func TestBrutalWindowCountsAckedBytes(t *testing.T) {
	t.Parallel()

	b := newBrutalSender(newHandle(config.MbpsToBPS(50)), brutalExplicitMinAckRate, nil)
	now := monotime.Now()

	acks := make([]quiccongestion.AckedPacketInfo, 10)
	for i := range acks {
		acks[i].BytesAcked = 1200
	}
	b.OnCongestionEventEx(0, now, acks, nil)

	w := b.windowStats(now)
	require.Equal(t, uint64(10), w.samples())
	require.Equal(t, uint64(12_000), w.ackBytes)
	require.Equal(t, int64(1), w.span, "只有一秒有样本，跨度必须是 1s")
	require.Equal(t, uint64(12_000), w.deliveredBPS(), "空槽不得进分母")

	// 第二个秒桶：两秒都有样本，速率按两秒摊。
	b.OnCongestionEventEx(0, now.Add(time.Second), acks, nil)
	w = b.windowStats(now.Add(time.Second))
	require.Equal(t, uint64(24_000), w.ackBytes)
	require.Equal(t, int64(2), w.span)
	require.Equal(t, uint64(12_000), w.deliveredBPS())

	// 中间空一秒（t+2 没有样本）：按首尾跨度会算成 4s，按有样本的秒数只有 3s。
	b.OnCongestionEventEx(0, now.Add(3*time.Second), acks, nil)
	w = b.windowStats(now.Add(3 * time.Second))
	require.Equal(t, uint64(36_000), w.ackBytes)
	require.Equal(t, int64(3), w.span, "窗口内部的空秒同样不得进分母")
	require.Equal(t, uint64(12_000), w.deliveredBPS())

	// 窗口过期后不能沿用旧字节。
	w = b.windowStats(now.Add(9 * time.Second))
	require.Zero(t, w.samples())
	require.Zero(t, w.deliveredBPS())
}

// 同一个窗口还要给出实际发送速率，用来区分本端超发与应用受限。
func TestBrutalWindowCountsSentBytes(t *testing.T) {
	t.Parallel()

	b := newBrutalSender(newHandle(config.MbpsToBPS(50)), brutalAutoMinAckRate, nil)
	now := monotime.Now()
	acks := make([]quiccongestion.AckedPacketInfo, 10)

	b.OnPacketSent(now, 0, 0, 1200, true)
	b.OnCongestionEventEx(0, now, acks, nil)
	w := b.windowStats(now)
	require.Equal(t, uint64(1200), w.sentBytes)
	require.Equal(t, uint64(1200), w.sentBPS())

	b.OnPacketSent(now.Add(time.Second), 0, 1, 2400, true)
	b.OnCongestionEventEx(0, now.Add(time.Second), acks, nil)
	w = b.windowStats(now.Add(time.Second))
	require.Equal(t, uint64(3600), w.sentBytes)
	require.Equal(t, uint64(1800), w.sentBPS(), "发送速率按有样本的秒数平均")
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
	// 0.7 是调过的默认值：它同时决定饱和链路的稳态丢包（1-0.7）和拥塞退出的可达上限
	// （1-0.7/1.25），改它必须一起看 auto.go 的 autoCongestionLoss。
	require.InDelta(t, 0.7, b.ackRate, 1e-9)
	require.Less(t, b.minAckRate, brutalExplicitMinAckRate, "auto 比显式 brutal 更激进")
	require.Less(t, autoCongestionLoss, 1-brutalAutoMinAckRate/autoUpgradeMaxTargetRatio,
		"拥塞退出阈值必须低于目标上限处的自造丢包")
}
