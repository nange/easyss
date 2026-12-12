package connpool

import (
	"testing"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

// h3 的拥塞快照挂在池上，Stats() 必须把它带出来：托盘的 /stats 只从这里读。
func TestH3StatsReportsCongestion(t *testing.T) {
	sched, factory := newH3Fixture(t, 4)
	factory.setCongestion(&transport.CongestionStats{Mode: "auto", Active: "brutal", TargetBPS: 1000})

	slot := sched.Acquire(true)
	defer slot.releaseStream()

	st := (&poolTransport{protocol: config.ProtocolH3, sched: sched}).Stats()
	if st.H3Congestion == nil {
		t.Fatal("h3 pool must report a congestion snapshot")
	}
	if st.H3Congestion.Active != "brutal" || st.H3Congestion.TargetBPS != 1000 {
		t.Fatalf("congestion stats = %+v", *st.H3Congestion)
	}
}

// 轮换排空期间到期槽位仍留在数组前部，报它等于报一条正在退役的连接。
func TestH3StatsPrefersLiveSuccessor(t *testing.T) {
	sched, factory := newH3Fixture(t, 1)

	first := sched.Acquire(true)
	defer first.releaseStream()
	second := sched.Acquire(true) // 拥挤：生长继任槽位
	defer second.releaseStream()
	if sched.live != 2 {
		t.Fatalf("live slots = %d, want 2", sched.live)
	}

	factory.pool(0).cc, factory.pool(0).hasCC = transport.CongestionStats{Active: "retiring"}, true
	factory.pool(1).cc, factory.pool(1).hasCC = transport.CongestionStats{Active: "successor"}, true

	tr := &poolTransport{protocol: config.ProtocolH3, sched: sched}
	if got := tr.Stats().H3Congestion; got == nil || got.Active != "retiring" {
		t.Fatalf("before rotation the first slot answers: %+v", got)
	}

	sched.slots[0].expiring.Store(true)
	if got := tr.Stats().H3Congestion; got == nil || got.Active != "successor" {
		t.Fatalf("an expiring slot must not win: %+v", got)
	}
}

// 池还没有控制器时必须报 nil：零值会被读成 bbr + 0 bps。
func TestH3StatsWithoutSnapshot(t *testing.T) {
	sched, _ := newH3Fixture(t, 4)

	slot := sched.Acquire(true)
	defer slot.releaseStream()

	if st := (&poolTransport{protocol: config.ProtocolH3, sched: sched}).Stats(); st.H3Congestion != nil {
		t.Fatalf("unexpected congestion snapshot: %+v", *st.H3Congestion)
	}
}
