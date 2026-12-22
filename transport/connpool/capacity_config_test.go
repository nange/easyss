package connpool

import (
	"testing"

	"github.com/nange/easyss/v3/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
			require.Same(t, sch.priority, pool, "grow must activate the priority pool")
			assert.Equal(t, int32(2), live, "cold start live = %d, want 2", live)
			{
				got := sch.priority.liveCount.Load()
				assert.Equal(t, int32(2), got, "priority liveCount = %d, want 2", got)
			}
			{
				got := sch.bulk.liveCount.Load()
				assert.Zero(t, got, "bulk liveCount = %d, want 0", got)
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
	{
		pool, _ := sch.grow(false)
		require.Same(t, sch.bulk, pool, "grow must activate the bulk pool")
	}
	{
		got := sch.bulk.liveCount.Load()
		assert.Equal(t, int32(2), got, "bulk liveCount = %d, want 2", got)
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
	{
		_, live := sch.grow(true)
		require.Equal(t, int32(2), live, "grow live = %d, want 2", live)
	}
	for i := range 2 {
		assert.False(t, slots[i].expiring.Load() || slots[i].degraded.Load(), "slot %d kept stale rotation flags", i)
	}
	assert.True(t, slots[2].expiring.Load(), "an inactive slot must keep its flags")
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
			require.NoError(t, err)
			t.Cleanup(func() { _ = tr.Close() })

			pt, ok := tr.(*poolTransport)
			require.True(t, ok, "NewH2 returned %T, want *poolTransport", tr)
			sched := h2Sched(t, pt)
			{
				got := sched.priority.maxSlots
				assert.Equal(t, tc.wantPriority, got, "priority maxSlots = %d, want %d", got, tc.wantPriority)
			}
			{
				got := sched.bulk.maxSlots
				assert.Equal(t, tc.wantBulk, got, "bulk maxSlots = %d, want %d", got, tc.wantBulk)
			}
			{
				got := sched.priority.base
				assert.Equal(t, tc.wantThreshold, got, "priority base = %d, want %d", got, tc.wantThreshold)
			}
		})
	}
}
