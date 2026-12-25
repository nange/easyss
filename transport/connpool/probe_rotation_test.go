package connpool

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// 冷启动探针不触发 Grow，liveCount 始终为 0；探针拨出的连接状态不能被下一次冷启动探针
// 或随后首次业务 Grow 当成上一轮残留清掉，而真正没有连接的空槽位仍要复位。
func TestColdProbePreservesConnectionStateAcrossProbesAndGrow(t *testing.T) {
	slots := make([]*transportSlot, 3)
	for i := range slots {
		slots[i] = slotWithPool()
	}
	sch := newH2Scheduler(len(slots), slots, 8, 2)
	slot := slots[0]

	first := acquireProbeSlot(sch, true)
	require.Same(t, slot, first, "first probe Acquire returned slot %p, want %p", first, slot)
	{
		got := sch.priority.liveCount.Load()
		require.Zero(t, got, "priority liveCount = %d before first probe, want 0", got)
	}
	// 模拟适配器在探针拨号成功后登记连接。
	tok := first.generation().RegisterConn(NewConn(&countingConn{}))
	require.False(t, tok == nil || first.connIdentity() != tok, "probe connection must be registered on the current generation")

	const wantBytes int64 = 128 * 1024
	wantExpire := time.Now().Add(7 * time.Minute).UnixNano()
	first.expireAt.Store(wantExpire)
	first.connBytes.Store(wantBytes)
	first.degraded.Store(true)
	first.reverify.Store(true)
	first.releaseProbe()

	assertProbeConnState := func(stage string) {
		t.Helper()
		{
			got := slot.expireAt.Load()
			require.Equal(t, wantExpire, got, "%s: expireAt = %d, want %d", stage, got, wantExpire)
		}
		{
			got := slot.connBytes.Load()
			require.Equal(t, wantBytes, got, "%s: connBytes = %d, want %d", stage, got, wantBytes)
		}
		require.True(t, slot.degraded.Load(), "%s: degraded cleared", stage)
		require.True(t, slot.reverify.Load(), "%s: reverify cleared", stage)
		require.Same(t, tok, slot.connIdentity(), "%s: connection identity changed", stage)
	}

	// 第二次冷启动探针：两次探针之间没有 Grow，liveCount 仍为 0。
	second := acquireProbeSlot(sch, true)
	require.Same(t, slot, second, "second probe Acquire returned slot %p, want %p", second, slot)
	{
		got := sch.priority.liveCount.Load()
		require.Zero(t, got, "priority liveCount = %d before second probe, want 0", got)
	}
	assertProbeConnState("second cold probe")
	second.releaseProbe()
	assertProbeConnState("second cold probe released")

	// 兄弟槽位没有登记连接，首次 Grow 仍要清掉它上一轮留下的状态。
	slots[1].expireAt.Store(time.Now().Add(-time.Minute).UnixNano())
	slots[1].connBytes.Store(wantBytes)
	slots[1].degraded.Store(true)

	pool, live := sch.grow(true)
	require.False(t, pool != sch.priority || live != 2, "first business Grow = (%v, %d), want (priority, 2)", pool, live)
	assertProbeConnState("first business Grow")
	{
		got := slots[1].expireAt.Load()
		require.Zero(t, got, "revived empty slot expireAt = %d, want 0", got)
	}
	{
		got := slots[1].connBytes.Load()
		require.Zero(t, got, "revived empty slot connBytes = %d, want 0", got)
	}
	require.False(t, slots[1].degraded.Load(), "revived empty slot kept degraded")
}
