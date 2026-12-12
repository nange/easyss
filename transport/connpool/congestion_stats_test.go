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

// 池还没有控制器时必须报 nil：零值会被读成 bbr + 0 bps。
func TestH3StatsWithoutSnapshot(t *testing.T) {
	sched, _ := newH3Fixture(t, 4)

	slot := sched.Acquire(true)
	defer slot.releaseStream()

	if st := (&poolTransport{protocol: config.ProtocolH3, sched: sched}).Stats(); st.H3Congestion != nil {
		t.Fatalf("unexpected congestion snapshot: %+v", *st.H3Congestion)
	}
}
