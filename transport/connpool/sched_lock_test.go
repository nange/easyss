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

func TestH2CloseIdleRunsPoolCallsOutsideSchedulerLock(t *testing.T) {
	t.Run("retire old generation", func(t *testing.T) {
		gate := newBlockingPoolGate()
		t.Cleanup(gate.releaseAll)
		sch, f := newBlockingH2Scheduler(gate, false, true, 2, 1, 1)
		if pool, live := sch.Grow(true); pool != "priority" || live != 1 {
			require.FailNowf(t, "unexpected initial grow", "Grow(true) = %q, %d; want priority, 1", pool, live)
		}
		slot := sch.priority.slots[0]
		oldGen := slot.generation()
		oldPool := f.pool(0)

		done := make(chan struct{})
		go func() {
			defer close(done)
			sch.CloseIdle()
		}()
		waitPoolSignal(t, "RetireNewDials during CloseIdle", gate.retireEntered)

		require.NotSame(t, oldGen, slot.generation(), "the successor generation must be installed before the old pool is retired")
		var acquired *transportSlot
		mustFinishWhileBlocked(t, "Acquire", func() {
			acquired = sch.Acquire(true)
			acquired.releaseStream()
		})
		require.NotSame(t, oldGen, acquired.generation(), "a new stream must not land on the retiring generation")
		mustFinishWhileBlocked(t, "Stats", func() { _ = sch.Stats() })

		gate.retireReleaseOnce.Do(func() { close(gate.retireRelease) })
		waitPoolSignal(t, "CloseIdle after the pool was unblocked", done)
		require.Equal(t, int32(1), oldPool.retireDials.Load(), "RetireNewDials calls")
		waitFor(t, "old pool closed after its last lease", func() bool { return oldPool.closes.Load() == 1 })
	})

	t.Run("close idle connections", func(t *testing.T) {
		gate := newBlockingPoolGate()
		t.Cleanup(gate.releaseAll)
		sch, f := newBlockingH2Scheduler(gate, true, false, 2, 1, 1)
		if pool, live := sch.Grow(true); pool != "priority" || live != 1 {
			require.FailNowf(t, "unexpected initial grow", "Grow(true) = %q, %d; want priority, 1", pool, live)
		}
		oldGen := sch.priority.slots[0].generation()

		done := make(chan struct{})
		go func() {
			defer close(done)
			sch.CloseIdle()
		}()
		waitPoolSignal(t, "CloseIdleConnections during CloseIdle", gate.idleEntered)

		// CloseIdle 关闭空闲连接时不能仍持有调度读锁，否则 Grow 这样的写路径会被卡住。
		var grown string
		mustFinishWhileBlocked(t, "Grow", func() {
			grown, _ = sch.Grow(false)
		})
		require.Equal(t, "bulk", grown, "Grow pool while CloseIdle is closing idle connections")
		mustFinishWhileBlocked(t, "Acquire", func() {
			slot := sch.Acquire(true)
			slot.releaseStream()
		})
		mustFinishWhileBlocked(t, "Stats", func() { _ = sch.Stats() })

		gate.idleReleaseOnce.Do(func() { close(gate.idleRelease) })
		waitPoolSignal(t, "CloseIdle after the pool was unblocked", done)
		require.NotSame(t, oldGen, sch.priority.slots[0].generation(), "CloseIdle must still shrink the idle slot after closing connections")
		require.Equal(t, int32(1), f.pool(0).retireDials.Load(), "RetireNewDials calls on the priority pool")
		require.Equal(t, int32(1), f.pool(1).retireDials.Load(), "RetireNewDials calls on the bulk pool")
		waitFor(t, "old priority pool closed", func() bool { return f.pool(0).closes.Load() == 1 })
		waitFor(t, "old bulk pool closed", func() bool { return f.pool(1).closes.Load() == 1 })
	})
}

// h2 健康周期里的退化退役必须在释放调度锁之后才调用旧池的 RetireNewDials。
func TestH2TickRunsHealthRetirePoolCallOutsideSchedulerLock(t *testing.T) {
	stats.ResetCounters()
	t.Cleanup(stats.ResetCounters)

	gate := newBlockingPoolGate()
	t.Cleanup(gate.releaseAll)
	sch, f := newBlockingH2Scheduler(gate, false, true, 2, 1, 1)
	sch.health = &h2Health{sched: sch, probeUnsupported: true}
	if pool, live := sch.Grow(true); pool != "priority" || live != 1 {
		require.FailNowf(t, "unexpected initial grow", "Grow(true) = %q, %d; want priority, 1", pool, live)
	}
	slot := sch.priority.slots[0]
	slot.degraded.Store(true)
	oldGen := slot.generation()
	oldPool := f.pool(0)

	done := make(chan struct{})
	go func() {
		defer close(done)
		sch.Tick(time.Now(), config.HealthCheckInterval)
	}()
	waitPoolSignal(t, "RetireNewDials during h2 Tick", gate.retireEntered)

	require.NotSame(t, oldGen, slot.generation(), "the successor generation must be installed before the old pool is retired")
	mustFinishWhileBlocked(t, "Acquire", func() {
		acquired := sch.Acquire(true)
		acquired.releaseStream()
	})
	mustFinishWhileBlocked(t, "Stats", func() { _ = sch.Stats() })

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

	done := make(chan struct{})
	go func() {
		defer close(done)
		sch.Tick(time.Now(), time.Second)
	}()
	waitPoolSignal(t, "RetireNewDials during h3 Tick", gate.retireEntered)

	require.NotSame(t, oldGen, slot.generation(), "draining the only slot must install the successor before retiring the old pool")
	var acquired *transportSlot
	mustFinishWhileBlocked(t, "Acquire", func() {
		acquired = sch.Acquire(false)
		acquired.releaseStream()
	})
	require.NotSame(t, oldGen, acquired.generation(), "a new stream must not land on the retiring generation")
	mustFinishWhileBlocked(t, "Stats", func() { _ = sch.Stats() })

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

	done := make(chan struct{})
	go func() {
		defer close(done)
		sch.CloseIdle()
	}()
	waitPoolSignal(t, "RetireNewDials during h3 CloseIdle", gate.retireEntered)

	require.NotSame(t, oldGen, slot.generation(), "CloseIdle must install the successor before retiring the old pool")
	mustFinishWhileBlocked(t, "Acquire", func() {
		acquired := sch.Acquire(false)
		acquired.releaseStream()
	})
	mustFinishWhileBlocked(t, "Stats", func() { _ = sch.Stats() })

	gate.retireReleaseOnce.Do(func() { close(gate.retireRelease) })
	waitPoolSignal(t, "h3 CloseIdle after the pool was unblocked", done)
	require.Equal(t, int32(1), oldPool.retireDials.Load(), "RetireNewDials calls")
	waitFor(t, "old pool closed after its last lease", func() bool { return oldPool.closes.Load() == 1 })
}
