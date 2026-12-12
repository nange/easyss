package connpool

import (
	"testing"

	"github.com/nange/easyss/v3/config"
)

type stubFactory struct{}

func (stubFactory) NewPool(Gen) Pool { return stubPool{} }

// 冷启动一次起两条：单条连接在起步瞬间就饱和，分层调度没有可比较的对象。
func TestScheduler_ColdStartSlots(t *testing.T) {
	for _, tc := range []struct {
		name          string
		maxSlots      int
		prioritySlots int
	}{
		{name: "narrow priority pool", maxSlots: 3, prioritySlots: 2},
		{name: "wide priority pool", maxSlots: 15, prioritySlots: 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			slots := make([]*transportSlot, tc.maxSlots)
			for i := range slots {
				slots[i] = slotWithPool()
			}
			sch := newH2Scheduler(tc.maxSlots, slots, 32, tc.prioritySlots)

			pool, live := sch.grow(true)
			if pool != sch.priority {
				t.Fatal("grow must activate the priority pool")
			}
			if live != 2 {
				t.Errorf("cold start live = %d, want 2", live)
			}
			if got := sch.priority.liveCount.Load(); got != 2 {
				t.Errorf("priority liveCount = %d, want 2", got)
			}
			if got := sch.bulk.liveCount.Load(); got != 0 {
				t.Errorf("bulk liveCount = %d, want 0", got)
			}
		})
	}
}

// bulk 池同样一次起两条。
func TestScheduler_ColdStartSlotsBulk(t *testing.T) {
	slots := make([]*transportSlot, 15)
	for i := range slots {
		slots[i] = slotWithPool()
	}
	sch := newH2Scheduler(15, slots, 4, 6)
	if pool, _ := sch.grow(false); pool != sch.bulk {
		t.Fatal("grow must activate the bulk pool")
	}
	if got := sch.bulk.liveCount.Load(); got != 2 {
		t.Errorf("bulk liveCount = %d, want 2", got)
	}
}

// 冷启动激活多个槽位时，每条被激活的槽位都要清掉上一条连接留下的轮换/降级标记。
func TestScheduler_ColdStartResetsEveryActivatedSlot(t *testing.T) {
	slots := make([]*transportSlot, 3)
	for i := range slots {
		slots[i] = slotWithPool()
	}
	slots[0].expiring.Store(true)
	slots[1].degraded.Store(true)
	slots[2].expiring.Store(true)

	sch := newH2Scheduler(3, slots, 64, 2)
	if _, live := sch.grow(true); live != 2 {
		t.Fatalf("grow live = %d, want 2", live)
	}
	for i := range 2 {
		if slots[i].expiring.Load() || slots[i].degraded.Load() {
			t.Errorf("slot %d kept stale rotation flags", i)
		}
	}
	if !slots[2].expiring.Load() {
		t.Error("an inactive slot must keep its flags")
	}
}

// h2 的槽位分配仍由 ratio 推导，阈值夹到全局上限。
func TestNewH2SlotSplitAndThresholdCap(t *testing.T) {
	cases := []struct {
		name          string
		cfg           H2Config
		wantPriority  int
		wantBulk      int
		wantThreshold int32
	}{
		{
			name:         "default ratio",
			cfg:          H2Config{MaxSlotCount: 15},
			wantPriority: 6, wantBulk: 9, wantThreshold: 8,
		},
		{
			name:         "threshold clamps to the global cap",
			cfg:          H2Config{MaxSlotCount: 10, StreamThreshold: 200},
			wantPriority: 4, wantBulk: 6, wantThreshold: config.MaxStreamThreshold,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			cfg.Factory = stubFactory{}
			tr, err := NewH2(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = tr.Close() })

			pt, ok := tr.(*poolTransport)
			if !ok {
				t.Fatalf("NewH2 returned %T, want *poolTransport", tr)
			}
			sched := h2Sched(t, pt)
			if got := sched.priority.maxSlots; got != tc.wantPriority {
				t.Errorf("priority maxSlots = %d, want %d", got, tc.wantPriority)
			}
			if got := sched.bulk.maxSlots; got != tc.wantBulk {
				t.Errorf("bulk maxSlots = %d, want %d", got, tc.wantBulk)
			}
			if got := sched.priority.base; got != tc.wantThreshold {
				t.Errorf("priority base = %d, want %d", got, tc.wantThreshold)
			}
		})
	}
}
