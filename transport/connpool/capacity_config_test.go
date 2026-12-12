package connpool

import (
	"testing"

	"github.com/nange/easyss/v3/config"
)

type stubFactory struct{}

func (stubFactory) NewPool(Gen) Pool { return stubPool{} }

// 冷启动槽位数按池配置：h2 一次起 2 条，h3 只起 1 条。
func TestScheduler_ColdStartSlots(t *testing.T) {
	cases := []struct {
		name    string
		initial int
		want    int32
	}{
		{name: "h2 default", initial: 2, want: 2},
		{name: "h3 single", initial: 1, want: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			slots := make([]*transportSlot, 3)
			for i := range slots {
				slots[i] = slotWithPool()
			}
			sch := newScheduler(3, slots, 32, 2, tc.initial)
			pool, live := sch.grow(true)
			if pool != sch.priority {
				t.Fatal("grow must activate the priority pool")
			}
			if int32(live) != tc.want {
				t.Errorf("grow live = %d, want %d", live, tc.want)
			}
			if got := sch.priority.liveCount.Load(); got != tc.want {
				t.Errorf("priority liveCount = %d, want %d", got, tc.want)
			}
			if got := sch.bulk.liveCount.Load(); got != 0 {
				t.Errorf("bulk liveCount = %d, want 0", got)
			}
		})
	}
}

// bulk 池同样按 InitialSlots 冷启动：h2 起 2 条，h3 只起 1 条。
func TestScheduler_ColdStartSlotsBulk(t *testing.T) {
	cases := []struct {
		name          string
		maxSlots      int
		prioritySlots int
		initial       int
		want          int32
	}{
		{name: "h2 bulk pair", maxSlots: 15, prioritySlots: 6, initial: 2, want: 2},
		{name: "h3 bulk single", maxSlots: 3, prioritySlots: 2, initial: 1, want: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			slots := make([]*transportSlot, tc.maxSlots)
			for i := range slots {
				slots[i] = slotWithPool()
			}
			sch := newScheduler(tc.maxSlots, slots, 4, tc.prioritySlots, tc.initial)
			pool, _ := sch.grow(false)
			if pool != sch.bulk {
				t.Fatal("grow must activate the bulk pool")
			}
			if got := sch.bulk.liveCount.Load(); got != tc.want {
				t.Errorf("bulk liveCount = %d, want %d", got, tc.want)
			}
		})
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

	sch := newScheduler(3, slots, 64, 2, 2)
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

// 显式槽位分配覆盖 ratio；MaxStreamThreshold 覆盖全局上限（h3 允许比 h2 更高）。
func TestNew_ExplicitSlotSplitAndThresholdCap(t *testing.T) {
	cases := []struct {
		name          string
		cfg           Config
		wantPriority  int
		wantBulk      int
		wantThreshold int32
		wantInitial   int
	}{
		{
			name: "h3 split overrides ratio",
			cfg: Config{
				MaxSlotCount:       3,
				StreamThreshold:    64,
				PrioritySlotRatio:  0.4,
				PrioritySlots:      2,
				InitialSlots:       1,
				MaxStreamThreshold: config.HTTP3MaxStreamThreshold,
			},
			wantPriority: 2, wantBulk: 1, wantThreshold: 64, wantInitial: 1,
		},
		{
			name: "h2 ratio and global cap",
			cfg: Config{
				MaxSlotCount:    15,
				StreamThreshold: 200,
			},
			wantPriority: 6, wantBulk: 9, wantThreshold: config.MaxStreamThreshold, wantInitial: 2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			cfg.Factory = stubFactory{}
			tr, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = tr.Close() })

			pt, ok := tr.(*poolTransport)
			if !ok {
				t.Fatalf("New returned %T, want *poolTransport", tr)
			}
			if got := pt.sched.priority.maxSlots; got != tc.wantPriority {
				t.Errorf("priority maxSlots = %d, want %d", got, tc.wantPriority)
			}
			if got := pt.sched.bulk.maxSlots; got != tc.wantBulk {
				t.Errorf("bulk maxSlots = %d, want %d", got, tc.wantBulk)
			}
			if got := pt.sched.priority.base; got != tc.wantThreshold {
				t.Errorf("priority base = %d, want %d", got, tc.wantThreshold)
			}
			if got := pt.sched.priority.initialSlots; got != tc.wantInitial {
				t.Errorf("priority initialSlots = %d, want %d", got, tc.wantInitial)
			}
		})
	}
}
