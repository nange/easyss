package connpool

import (
	"sync"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/stats"
	"github.com/stretchr/testify/require"
)

// blockingPoolGate 让测试把目标池的 RetireNewDials 或 CloseIdleConnections 卡住。
// 只配置一个池：ownerPool 的进入信号是每个池各自的 sync.Once，共享通道会被重复关闭。
type blockingPoolGate struct {
	idleEntered   chan struct{}
	idleRelease   chan struct{}
	retireEntered chan struct{}
	retireRelease chan struct{}

	idleReleaseOnce   sync.Once
	retireReleaseOnce sync.Once
}

func newBlockingPoolGate() *blockingPoolGate {
	return &blockingPoolGate{
		idleEntered:   make(chan struct{}),
		idleRelease:   make(chan struct{}),
		retireEntered: make(chan struct{}),
		retireRelease: make(chan struct{}),
	}
}

func (g *blockingPoolGate) releaseAll() {
	g.idleReleaseOnce.Do(func() { close(g.idleRelease) })
	g.retireReleaseOnce.Do(func() { close(g.retireRelease) })
}

func blockingOwnerFactory(gate *blockingPoolGate, blockIdle, blockRetire bool, blockIndex int) *ownerFactory {
	return &ownerFactory{configure: func(index int, p *ownerPool) {
		if index != blockIndex {
			return
		}
		if blockIdle {
			p.idleEntered, p.idleRelease = gate.idleEntered, gate.idleRelease
		}
		if blockRetire {
			p.retireEntered, p.retireRelease = gate.retireEntered, gate.retireRelease
		}
	}}
}

func newBlockingH2Scheduler(gate *blockingPoolGate, blockIdle, blockRetire bool, maxSlots, threshold, prioritySlots int) (*h2Scheduler, *ownerFactory) {
	f := blockingOwnerFactory(gate, blockIdle, blockRetire, 0)
	slots := newSlots(f, config.Timeouts{Base: time.Second}.Normalize(), maxSlots)
	return newH2Scheduler(maxSlots, slots, int32(threshold), prioritySlots), f
}

func newBlockingH3Scheduler(gate *blockingPoolGate, blockRetire bool) (*h3Scheduler, *ownerFactory) {
	f := blockingOwnerFactory(gate, false, blockRetire, 0)
	slots := newSlots(f, config.Timeouts{Base: time.Second}.Normalize(), h3MaxSlots)
	return newH3Scheduler(slots, config.HTTP3PerConnStreamBaseline, rotator{
		connLifetime: time.Minute,
		connMaxBytes: config.HTTP3ConnMaxBytes,
	}, true), f
}

// mustFinishWhileBlocked 只等一个本应只做内存状态判断的调用完成。超时用于把死锁变成
// 失败而不是挂住测试，不模拟慢速对端。
func mustFinishWhileBlocked(t *testing.T, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		require.FailNow(t, what+" did not finish while a Pool call was stalled")
	}
}

func waitPoolSignal(t *testing.T, what string, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "timed out waiting for "+what)
	}
}

// applySchedEventsAsync 模拟引擎在调度锁外异步执行策略事件；阻塞的 Pool 调用只能卡住这里。
func applySchedEventsAsync(events []schedEvent) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		applySchedEventsForTest(events)
	}()
	return done
}

func TestH2CloseIdleRunsPoolCallsOutsideSchedulerLock(t *testing.T) {
	t.Run("retire old generation", func(t *testing.T) {
		gate := newBlockingPoolGate()
		t.Cleanup(gate.releaseAll)
		sch, f := newBlockingH2Scheduler(gate, false, true, 2, 1, 1)
		if pool, live := sch.grow(true); pool != sch.priority || live != 1 {
			require.FailNowf(t, "unexpected initial grow", "grow(true) = %v, %d; want priority, 1", pool, live)
		}
		slot := sch.priority.slots[0]
		oldGen := slot.generation()
		oldPool := f.pool(0)

		events := sch.CloseIdle()
		require.NotSame(t, oldGen, slot.generation(), "the successor generation must be installed before the engine retires the old pool")
		done := applySchedEventsAsync(events)
		waitPoolSignal(t, "RetireNewDials during CloseIdle", gate.retireEntered)

		var acquired *transportSlot
		mustFinishWhileBlocked(t, "Acquire", func() {
			acquired = acquireSlot(sch, true)
			acquired.releaseStream()
		})
		require.NotSame(t, oldGen, acquired.generation(), "a new stream must not land on the retiring generation")
		mustFinishWhileBlocked(t, "Snapshot", func() { _ = sch.Snapshot() })

		gate.retireReleaseOnce.Do(func() { close(gate.retireRelease) })
		waitPoolSignal(t, "CloseIdle after the pool was unblocked", done)
		require.Equal(t, int32(1), oldPool.retireDials.Load(), "RetireNewDials calls")
		waitFor(t, "old pool closed after its last lease", func() bool { return oldPool.closes.Load() == 1 })
	})

	t.Run("retire both expired pools outside lock", func(t *testing.T) {
		gate := newBlockingPoolGate()
		t.Cleanup(gate.releaseAll)
		sch, f := newBlockingH2Scheduler(gate, false, true, 2, 1, 1)
		if pool, live := sch.grow(true); pool != sch.priority || live != 1 {
			require.FailNowf(t, "unexpected initial grow", "grow(true) = %v, %d; want priority, 1", pool, live)
		}
		if pool, live := sch.grow(false); pool != sch.bulk || live != 1 {
			require.FailNowf(t, "unexpected bulk grow", "grow(false) = %v, %d; want bulk, 1", pool, live)
		}
		oldGen := sch.priority.slots[0].generation()
		oldBulkGen := sch.bulk.slots[0].generation()

		events := sch.CloseIdle()
		require.NotSame(t, oldGen, sch.priority.slots[0].generation(), "CloseIdle must shrink the idle priority slot when deciding")
		require.NotSame(t, oldBulkGen, sch.bulk.slots[0].generation(), "CloseIdle must shrink the idle bulk slot when deciding")
		done := applySchedEventsAsync(events)
		waitPoolSignal(t, "RetireNewDials during CloseIdle", gate.retireEntered)

		// 引擎阻塞在旧池收尾上时，调度器的选择/快照都不能被卡住。
		mustFinishWhileBlocked(t, "Acquire", func() {
			slot := acquireSlot(sch, false)
			slot.releaseStream()
		})
		mustFinishWhileBlocked(t, "Snapshot", func() { _ = sch.Snapshot() })

		gate.retireReleaseOnce.Do(func() { close(gate.retireRelease) })
		waitPoolSignal(t, "CloseIdle after the pool was unblocked", done)
		require.Equal(t, int32(1), f.pool(0).retireDials.Load(), "RetireNewDials calls on the priority pool")
		require.Equal(t, int32(1), f.pool(1).retireDials.Load(), "RetireNewDials calls on the bulk pool")
		require.Zero(t, f.pool(0).idleCloses.Load(), "priority void CloseIdleConnections calls")
		require.Zero(t, f.pool(1).idleCloses.Load(), "bulk void CloseIdleConnections calls")
		waitFor(t, "old priority pool closed", func() bool { return f.pool(0).closes.Load() == 1 })
		waitFor(t, "old bulk pool closed", func() bool { return f.pool(1).closes.Load() == 1 })
	})
}

// h2 健康周期里的退化退役必须在调度决策返回之后、在调度锁之外才调用旧池的 RetireNewDials。
func TestH2TickRunsHealthRetirePoolCallOutsideSchedulerLock(t *testing.T) {
	stats.ResetCounters()
	t.Cleanup(stats.ResetCounters)

	gate := newBlockingPoolGate()
	t.Cleanup(gate.releaseAll)
	sch, f := newBlockingH2Scheduler(gate, false, true, 2, 1, 1)
	sch.health = &h2Health{sched: sch, probeUnsupported: true}
	if pool, live := sch.grow(true); pool != sch.priority || live != 1 {
		require.FailNowf(t, "unexpected initial grow", "grow(true) = %v, %d; want priority, 1", pool, live)
	}
	slot := sch.priority.slots[0]
	slot.degraded.Store(true)
	oldGen := slot.generation()
	oldPool := f.pool(0)

	events := sch.Tick(time.Now(), config.HealthCheckInterval)
	require.NotSame(t, oldGen, slot.generation(), "the successor generation must be installed before the engine retires the old pool")
	done := applySchedEventsAsync(events)
	waitPoolSignal(t, "RetireNewDials during h2 Tick", gate.retireEntered)

	mustFinishWhileBlocked(t, "Acquire", func() {
		acquired := acquireSlot(sch, true)
		acquired.releaseStream()
	})
	mustFinishWhileBlocked(t, "Snapshot", func() { _ = sch.Snapshot() })

	gate.retireReleaseOnce.Do(func() { close(gate.retireRelease) })
	waitPoolSignal(t, "h2 Tick after the pool was unblocked", done)
	require.Equal(t, int32(1), oldPool.retireDials.Load(), "RetireNewDials calls")
	waitFor(t, "old pool closed after its last lease", func() bool { return oldPool.closes.Load() == 1 })
}

func TestH3TickRunsPoolCallsOutsideSchedulerLock(t *testing.T) {
	gate := newBlockingPoolGate()
	t.Cleanup(gate.releaseAll)
	sch, f := newBlockingH3Scheduler(gate, true)
	slot := sch.slots[0]
	slot.expiring.Store(true)
	oldGen := slot.generation()
	oldPool := f.pool(0)

	events := sch.Tick(time.Now(), time.Second)
	require.NotSame(t, oldGen, slot.generation(), "draining the only slot must install the successor before the engine retires the old pool")
	done := applySchedEventsAsync(events)
	waitPoolSignal(t, "RetireNewDials during h3 Tick", gate.retireEntered)

	var acquired *transportSlot
	mustFinishWhileBlocked(t, "Acquire", func() {
		acquired = acquireSlot(sch, false)
		acquired.releaseStream()
	})
	require.NotSame(t, oldGen, acquired.generation(), "a new stream must not land on the retiring generation")
	mustFinishWhileBlocked(t, "Snapshot", func() { _ = sch.Snapshot() })

	gate.retireReleaseOnce.Do(func() { close(gate.retireRelease) })
	waitPoolSignal(t, "h3 Tick after the pool was unblocked", done)
	require.Equal(t, int32(1), oldPool.retireDials.Load(), "RetireNewDials calls")
	waitFor(t, "old pool closed after its last lease", func() bool { return oldPool.closes.Load() == 1 })
}

func TestH3CloseIdleRunsPoolCallsOutsideSchedulerLock(t *testing.T) {
	gate := newBlockingPoolGate()
	t.Cleanup(gate.releaseAll)
	sch, f := newBlockingH3Scheduler(gate, true)
	slot := sch.slots[0]
	slot.expiring.Store(true)
	oldGen := slot.generation()
	oldPool := f.pool(0)

	events := sch.CloseIdle()
	require.NotSame(t, oldGen, slot.generation(), "CloseIdle must install the successor before the engine retires the old pool")
	done := applySchedEventsAsync(events)
	waitPoolSignal(t, "RetireNewDials during h3 CloseIdle", gate.retireEntered)

	mustFinishWhileBlocked(t, "Acquire", func() {
		acquired := acquireSlot(sch, false)
		acquired.releaseStream()
	})
	mustFinishWhileBlocked(t, "Snapshot", func() { _ = sch.Snapshot() })

	gate.retireReleaseOnce.Do(func() { close(gate.retireRelease) })
	waitPoolSignal(t, "h3 CloseIdle after the pool was unblocked", done)
	require.Equal(t, int32(1), oldPool.retireDials.Load(), "RetireNewDials calls")
	waitFor(t, "old pool closed after its last lease", func() bool { return oldPool.closes.Load() == 1 })
}
