package connpool

import (
	"testing"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport/diag"
	"github.com/stretchr/testify/require"
)

// h3 的拥塞快照挂在池上，Stats() 必须把它带出来：托盘的 /stats 只从这里读。
func TestH3StatsReportsCongestion(t *testing.T) {
	sched, factory := newH3Fixture(t, 4)
	factory.setCongestion(&diag.CongestionStats{Mode: "auto", Active: "brutal", TargetBPS: 1000})

	slot := acquireSlot(sched, true)
	defer slot.releaseStream()

	st := (&poolTransport{protocol: config.ProtocolH3, sched: sched}).Stats()
	require.NotNil(t, st.H3Congestion, "h3 pool must report a congestion snapshot")
	require.False(t, st.H3Congestion.Active != "brutal" || st.H3Congestion.TargetBPS != 1000, "congestion stats = %+v", *st.H3Congestion)
}

// 轮换排空期间到期槽位仍留在数组前部，报它等于报一条正在退役的连接。
func TestH3StatsPrefersLiveSuccessor(t *testing.T) {
	sched, factory := newH3Fixture(t, 1)

	first := acquireSlot(sched, true)
	defer first.releaseStream()
	second := acquireSlot(sched, true) // 拥挤：生长继任槽位
	defer second.releaseStream()
	require.Equal(t, 2, sched.live, "live slots = %d, want 2", sched.live)

	factory.pool(0).cc, factory.pool(0).hasCC = diag.CongestionStats{Active: "retiring"}, true
	factory.pool(1).cc, factory.pool(1).hasCC = diag.CongestionStats{Active: "successor"}, true

	tr := &poolTransport{protocol: config.ProtocolH3, sched: sched}
	{
		got := tr.Stats().H3Congestion
		require.False(t, got == nil || got.Active != "retiring", "before rotation the first slot answers: %+v", got)
	}

	sched.slots[0].expiring.Store(true)
	{
		got := tr.Stats().H3Congestion
		require.False(t, got == nil || got.Active != "successor", "an expiring slot must not win: %+v", got)
	}
}

// 池还没有控制器时必须报 nil：零值会被读成 bbr + 0 bps。
func TestH3StatsWithoutSnapshot(t *testing.T) {
	sched, _ := newH3Fixture(t, 4)

	slot := acquireSlot(sched, true)
	defer slot.releaseStream()

	{
		st := (&poolTransport{protocol: config.ProtocolH3, sched: sched}).Stats()
		require.Nil(t, st.H3Congestion, "unexpected congestion snapshot: %+v", st.H3Congestion)
	}
}
