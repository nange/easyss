package connpool

import (
	"testing"
	"time"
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

	first := sch.AcquireProbe(true)
	if first != slot {
		t.Fatalf("first AcquireProbe returned slot %p, want %p", first, slot)
	}
	if got := sch.priority.liveCount.Load(); got != 0 {
		t.Fatalf("priority liveCount = %d before first probe, want 0", got)
	}
	// 模拟适配器在探针拨号成功后登记连接。
	tok := first.generation().RegisterConn(&countingConn{})
	if tok == nil || first.connIdentity() != tok {
		t.Fatal("probe connection must be registered on the current generation")
	}

	const wantBytes int64 = 128 * 1024
	wantExpire := time.Now().Add(7 * time.Minute).UnixNano()
	first.expireAt.Store(wantExpire)
	first.connBytes.Store(wantBytes)
	first.degraded.Store(true)
	first.reverify.Store(true)
	first.releaseProbe()

	assertProbeConnState := func(stage string) {
		t.Helper()
		if got := slot.expireAt.Load(); got != wantExpire {
			t.Fatalf("%s: expireAt = %d, want %d", stage, got, wantExpire)
		}
		if got := slot.connBytes.Load(); got != wantBytes {
			t.Fatalf("%s: connBytes = %d, want %d", stage, got, wantBytes)
		}
		if !slot.degraded.Load() {
			t.Fatalf("%s: degraded cleared", stage)
		}
		if !slot.reverify.Load() {
			t.Fatalf("%s: reverify cleared", stage)
		}
		if slot.connIdentity() != tok {
			t.Fatalf("%s: connection identity changed", stage)
		}
	}

	// 第二次冷启动探针：两次探针之间没有 Grow，liveCount 仍为 0。
	second := sch.AcquireProbe(true)
	if second != slot {
		t.Fatalf("second AcquireProbe returned slot %p, want %p", second, slot)
	}
	if got := sch.priority.liveCount.Load(); got != 0 {
		t.Fatalf("priority liveCount = %d before second probe, want 0", got)
	}
	assertProbeConnState("second cold probe")
	second.releaseProbe()
	assertProbeConnState("second cold probe released")

	// 兄弟槽位没有登记连接，首次 Grow 仍要清掉它上一轮留下的状态。
	slots[1].expireAt.Store(time.Now().Add(-time.Minute).UnixNano())
	slots[1].connBytes.Store(wantBytes)
	slots[1].degraded.Store(true)

	poolName, live := sch.Grow(true)
	if poolName != "priority" || live != 2 {
		t.Fatalf("first business Grow = (%q, %d), want (\"priority\", 2)", poolName, live)
	}
	assertProbeConnState("first business Grow")
	if got := slots[1].expireAt.Load(); got != 0 {
		t.Fatalf("revived empty slot expireAt = %d, want 0", got)
	}
	if got := slots[1].connBytes.Load(); got != 0 {
		t.Fatalf("revived empty slot connBytes = %d, want 0", got)
	}
	if slots[1].degraded.Load() {
		t.Fatal("revived empty slot kept degraded")
	}
}
