package congestion

import (
	"testing"
	"time"

	quiccongestion "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
)

func TestSnapshotReportsModeAndTarget(t *testing.T) {
	t.Parallel()

	f, err := New(Config{Mode: ModeAuto, MaxTxBPS: config.MbpsToBPS(30)})
	require.NoError(t, err)
	c := f.NewConn()

	s := c.Snapshot()
	require.Equal(t, "auto", s.Mode)
	require.Equal(t, "bbr", s.Active, "auto must start on BBR")
	require.Equal(t, config.MbpsToBPS(30), s.TargetBPS)
	require.True(t, s.LocalBinds, "without a peer declaration the local max binds")
	require.Zero(t, s.Switches)

	fb, err := New(Config{Mode: ModeBBR})
	require.NoError(t, err)
	b := fb.NewConn().Snapshot()
	require.Equal(t, "bbr", b.Active)
	require.Zero(t, b.TargetBPS, "bbr has no send target")
	require.True(t, b.LocalBinds, "bbr has no target, so nothing can bind it")
}

func TestSnapshotTracksSwitches(t *testing.T) {
	t.Parallel()

	f, err := New(Config{Mode: ModeAuto, MaxTxBPS: config.MbpsToBPS(30)})
	require.NoError(t, err)
	c := f.NewConn()
	a, ok := c.controller.(*autoSender)
	require.True(t, ok)

	a.switchMode(monotime.Now(), autoModeBrutal, "random_loss", 0.12, 200)

	s := c.Snapshot()
	require.Equal(t, "brutal", s.Active)
	require.Equal(t, uint64(1), s.Switches)
	require.Equal(t, "random_loss", s.LastReason)
}

// fork 的 SentPacket 先把本包计入 bytesInFlight 再回调：快照必须原样记录，不能再加一次。
func TestSnapshotInflightMatchesForkAccounting(t *testing.T) {
	t.Parallel()

	now := monotime.Now()
	b := newBrutalSender(newHandle(config.MbpsToBPS(30)), brutalAutoMinAckRate, &observation{})
	b.OnPacketSent(now, 2400, 1, 1200, true)
	require.Equal(t, int64(2400), b.sample().Inflight, "bytesInFlight already includes the packet being sent")

	b.OnCongestionEventEx(2400, now, []quiccongestion.AckedPacketInfo{
		{PacketNumber: 1, BytesAcked: 1200, ReceivedTime: now},
	}, nil)
	require.Equal(t, int64(1200), b.sample().Inflight, "acked bytes leave bytesInFlight")
}

// 采样按最小间隔丢弃中间事件：消费端是 2s 一次的 /stats，热路径不该每条 ACK 都算快照。
func TestObservationSamplingInterval(t *testing.T) {
	t.Parallel()

	o := &observation{}
	calls := 0
	sample := func() Snapshot { calls++; return Snapshot{Samples: uint64(calls)} }

	start := monotime.Now()
	o.storeSampled(start, sample)
	o.storeSampled(start.Add(10*time.Millisecond), sample)
	require.Equal(t, 1, calls, "events inside the interval must not recompute")
	require.Equal(t, uint64(1), o.load().Samples)

	o.storeSampled(start.Add(sampleInterval+time.Millisecond), sample)
	require.Equal(t, 2, calls)
	require.Equal(t, uint64(2), o.load().Samples)
}

// 事件驱动的采样：丢包窗口与样本数必须进快照，否则 auto 的切换在 /stats 里无法解释。
func TestSnapshotSamplesCongestionEvents(t *testing.T) {
	t.Parallel()

	f, err := New(Config{Mode: ModeAuto, MaxTxBPS: config.MbpsToBPS(30)})
	require.NoError(t, err)
	c := f.NewConn()
	// 生产路径由 quic-go 在安装时注入 RTT 统计；没有它时 bbr 的窗口计算会空指针。
	c.controller.(quiccongestion.CongestionControlEx).SetRTTStatsProvider(
		fakeRTTStats{srtt: 50 * time.Millisecond, minRTT: 50 * time.Millisecond})

	now := monotime.Now()
	acked := make([]quiccongestion.AckedPacketInfo, 8)
	lost := make([]quiccongestion.LostPacketInfo, 2)
	for i := range acked {
		acked[i] = quiccongestion.AckedPacketInfo{
			PacketNumber: quiccongestion.PacketNumber(i + 1),
			BytesAcked:   1200,
			ReceivedTime: now,
		}
	}
	for i := range lost {
		lost[i] = quiccongestion.LostPacketInfo{
			PacketNumber: quiccongestion.PacketNumber(len(acked) + i + 1),
			BytesLost:    1200,
		}
	}
	c.controller.(quiccongestion.CongestionControlEx).OnCongestionEventEx(12000, now, acked, lost)

	s := c.Snapshot()
	require.Equal(t, uint64(10), s.Samples)
	require.InDelta(t, 0.2, s.LossPct, 1e-9)
	require.Zero(t, s.Switches, "10% loss must not switch inside one event")
}
