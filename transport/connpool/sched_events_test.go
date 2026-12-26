package connpool

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/internal/lifecycle"
	"github.com/stretchr/testify/require"
)

// 迟到的旧代收尾事件只能作用于事件携带的那一代：重复投递不会换代、不会关掉后继代。
func TestH2RetireEventBindsExactGeneration(t *testing.T) {
	sch, f := newBlockingH2Scheduler(newBlockingPoolGate(), false, false, 2, 1, 1)
	if pool, live := sch.grow(true); pool != sch.priority || live != 1 {
		require.FailNowf(t, "unexpected initial grow", "grow(true) = %v, %d", pool, live)
	}
	slot := sch.priority.slots[0]
	oldGen := slot.generation()
	oldPool := f.pool(0)

	events := sch.CloseIdle()
	nextGen := slot.generation()
	require.NotSame(t, oldGen, nextGen, "CloseIdle must install the successor generation before returning")
	applySchedEventsForTest(events)
	applySchedEventsForTest(events) // 迟到/重复的事件不得作用于后继代

	require.Same(t, nextGen, slot.generation(), "a replayed old-generation event replaced the successor")
	waitFor(t, "old pool closed exactly once", func() bool { return oldPool.closes.Load() == 1 })
	require.Equal(t, int32(1), oldPool.retireDials.Load(), "RetireNewDials calls on the retired generation")
	{
		successor, ok := nextGen.pool.(*ownerPool)
		require.True(t, ok, "successor pool = %T, want *ownerPool", nextGen.pool)
		require.Zero(t, successor.closes.Load(), "the successor pool was closed by a stale event")
	}
	acquired := acquireSlot(sch, true)
	require.Same(t, nextGen, acquired.generation(), "a new stream must land on the successor generation")
	acquired.releaseStream()
}

func TestH3RetireEventBindsExactGeneration(t *testing.T) {
	f := &h3SpyFactory{}
	slots := newSlots(f, config.Timeouts{Base: time.Second}.Normalize(), 1)
	sch := newH3Scheduler(slots, 8, rotator{
		connLifetime: time.Minute,
		connMaxBytes: config.HTTP3ConnMaxBytes,
	}, true)
	slot := sch.slots[0]
	slot.expiring.Store(true)
	oldGen := slot.generation()
	oldPool := f.pool(0)

	events := sch.Tick(time.Now(), time.Second)
	nextGen := slot.generation()
	require.NotSame(t, oldGen, nextGen, "draining the only slot must install the successor generation")
	require.Len(t, events, 1, "tick events = %#v, want one retire event", events)
	_, ok := events[0].(retireGenEvent)
	require.True(t, ok, "tick event = %T, want retireGenEvent", events[0])

	applySchedEventsForTest(events)
	applySchedEventsForTest(events)
	require.Same(t, nextGen, slot.generation(), "a replayed old-generation event replaced the successor")
	waitFor(t, "old pool closed exactly once", func() bool { return oldPool.closes.Load() == 1 })
	{
		successor, ok := nextGen.pool.(*h3SpyPool)
		require.True(t, ok, "successor pool = %T, want *h3SpyPool", nextGen.pool)
		require.Zero(t, successor.closes.Load(), "the successor pool was closed by a stale event")
	}
	acquired := acquireSlot(sch, false)
	require.Same(t, nextGen, acquired.generation(), "a new stream must land on the successor generation")
	acquired.releaseStream()
}

// Close 必须覆盖已经换下、但回收事件尚未被消费的旧代；之后迟到的事件只能是无操作。
func TestCloseCoversRetiredGenerationWithPendingEvent(t *testing.T) {
	t.Run("h3", func(t *testing.T) {
		f := &h3SpyFactory{}
		slots := newSlots(f, config.Timeouts{Base: time.Second}.Normalize(), 1)
		sched := newH3Scheduler(slots, 8, rotator{
			connLifetime: time.Minute,
			connMaxBytes: config.HTTP3ConnMaxBytes,
		}, true)
		slot := sched.slots[0]
		slot.expiring.Store(true)
		oldPool := f.pool(0)
		events := sched.Tick(time.Now(), time.Second)
		nextPool := slot.generation().pool.(*h3SpyPool)
		require.NotSame(t, oldPool, nextPool, "tick must install a successor generation")

		tr := &poolTransport{protocol: config.ProtocolH3, sched: sched}
		require.NoError(t, tr.Close())
		require.Equal(t, int32(1), oldPool.closes.Load(), "Close must close the retired generation whose event was not consumed")
		require.Equal(t, int32(1), nextPool.closes.Load(), "Close must close the current generation")

		applySchedEventsForTest(events)
		require.Equal(t, int32(1), oldPool.closes.Load(), "a late retire event closed the generation twice")
		require.Equal(t, int32(1), nextPool.closes.Load(), "a late retire event closed the successor")
	})

	t.Run("h2", func(t *testing.T) {
		sch, f := newBlockingH2Scheduler(newBlockingPoolGate(), false, false, 1, 1, 1)
		if pool, live := sch.grow(true); pool != sch.priority || live != 1 {
			require.FailNowf(t, "unexpected initial grow", "grow(true) = %v, %d", pool, live)
		}
		slot := sch.priority.slots[0]
		oldPool := f.pool(0)
		events := sch.CloseIdle()
		nextPool, ok := slot.generation().pool.(*ownerPool)
		require.True(t, ok, "successor pool = %T, want *ownerPool", slot.generation().pool)
		require.NotSame(t, oldPool, nextPool, "CloseIdle must install a successor generation")

		tr := &poolTransport{sched: sch}
		require.NoError(t, tr.Close())
		require.Equal(t, int32(1), oldPool.closes.Load(), "Close must close the retired generation whose event was not consumed")
		require.Equal(t, int32(1), nextPool.closes.Load(), "Close must close the current generation")

		applySchedEventsForTest(events)
		require.Equal(t, int32(1), oldPool.closes.Load(), "a late retire event closed the generation twice")
		require.Equal(t, int32(1), nextPool.closes.Load(), "a late retire event closed the successor")
	})
}

// blockingConnAlivePool 的 ConnAlive 会卡住：调度器与快照只读槽位缓存信号，不得调用它。
type blockingConnAlivePool struct {
	stubPool
	called  atomic.Bool
	release chan struct{}
}

func (p *blockingConnAlivePool) ConnAlive() bool {
	p.called.Store(true)
	<-p.release
	return true
}

type blockingConnAliveFactory struct {
	release chan struct{}
}

func (f blockingConnAliveFactory) NewPool(Gen) Pool {
	return &blockingConnAlivePool{release: f.release}
}

// 调度器的选择、快照、周期与空闲回收都不得调用适配器的 ConnAlive（它会取适配器锁）。
func TestSchedulerDoesNotCallAdapterConnAlive(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	t.Run("h2", func(t *testing.T) {
		tr, err := NewH2(H2Config{
			Factory:         blockingConnAliveFactory{release: release},
			ServerURL:       "https://example.com",
			Timeouts:        config.Timeouts{Base: time.Second},
			MaxSlotCount:    2,
			StreamThreshold: 1,
		})
		require.NoError(t, err, "NewH2")
		t.Cleanup(func() { _ = tr.Close() })
		pt := tr.(*poolTransport)
		sch := h2Sched(t, pt)

		mustFinishWhileBlocked(t, "h2 Acquire", func() {
			slot := acquireSlot(sch, true)
			slot.releaseStream()
		})
		mustFinishWhileBlocked(t, "h2 Snapshot", func() { _ = sch.Snapshot() })
		mustFinishWhileBlocked(t, "h2 Tick", func() {
			applySchedEventsForTest(sch.Tick(time.Now(), config.HealthCheckInterval))
		})
		mustFinishWhileBlocked(t, "h2 CloseIdle", func() { closeIdleSched(sch) })

		for _, pool := range sch.Slots() {
			p, ok := pool.pool().(*blockingConnAlivePool)
			require.True(t, ok, "pool = %T, want *blockingConnAlivePool", pool.pool())
			require.False(t, p.called.Load(), "the scheduler called adapter ConnAlive")
		}
	})

	t.Run("h3", func(t *testing.T) {
		tr, err := NewH3(Config{
			Factory:   blockingConnAliveFactory{release: release},
			ServerURL: "https://example.com",
			Timeouts:  config.Timeouts{Base: time.Second},
			Protocol:  config.ProtocolH3,
		})
		require.NoError(t, err, "NewH3")
		t.Cleanup(func() { _ = tr.Close() })
		pt := tr.(*poolTransport)
		sch, ok := pt.sched.(*h3Scheduler)
		require.True(t, ok, "scheduler = %T, want *h3Scheduler", pt.sched)
		setPoolAlive(sch.slots[0], true)

		mustFinishWhileBlocked(t, "h3 Acquire", func() {
			slot := acquireSlot(sch, true)
			slot.releaseStream()
		})
		mustFinishWhileBlocked(t, "h3 Snapshot", func() { _ = sch.Snapshot() })
		mustFinishWhileBlocked(t, "h3 Tick", func() {
			applySchedEventsForTest(sch.Tick(time.Now(), config.HealthCheckInterval))
		})
		mustFinishWhileBlocked(t, "h3 CloseIdle", func() { closeIdleSched(sch) })

		for _, slot := range sch.Slots() {
			p, ok := slot.pool().(*blockingConnAlivePool)
			require.True(t, ok, "pool = %T, want *blockingConnAlivePool", slot.pool())
			require.False(t, p.called.Load(), "the scheduler called adapter ConnAlive")
		}
	})
}

// 健康探测的网络往返属于引擎执行的事件：Tick 只做判定并返回，不在调度方法内阻塞。
func TestH2TickReturnsProbeAsEngineEvent(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	lc, sch := newTestLifecycle(1, func(context.Context, *transportSlot) (float64, probeVerdict) {
		close(entered)
		<-release
		return 10 * 1024 * 1024, probeFast
	})
	sch.health = lc
	s := sch.priority.slots[0]
	s.heavy.Store(1) // 健康评估只对承载 heavy 流的槽位保留嫌疑
	s.suspected = true

	events := sch.Tick(time.Now(), config.HealthCheckInterval)
	select {
	case <-entered:
		require.FailNow(t, "Tick ran the probe synchronously")
	default:
	}
	require.Len(t, events, 1, "Tick events = %#v, want one health probe event", events)
	_, ok := events[0].(healthProbeEvent)
	require.True(t, ok, "Tick event = %T, want healthProbeEvent", events[0])

	done := make(chan struct{})
	go func() {
		defer close(done)
		applySchedEventsForTest(events)
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "engine never ran the health probe")
	}
	close(release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "engine health probe did not finish")
	}
	require.False(t, s.suspected, "a fast probe must clear the suspicion")
}

// h3 的扩容事件由引擎统一记账，仍写入旧 JSON 字段的底层数据（Pool/Live/Reason）。
func TestH3GrowEventRecordedByEngine(t *testing.T) {
	sched, _ := newH3Fixture(t, 1)
	tr := &poolTransport{protocol: config.ProtocolH3, sched: sched}

	first, events := sched.Acquire(acquireRequest{priority: true})
	defer first.releaseStream()
	tr.applySchedEvents(events, transport.OpenRequest{})
	require.Empty(t, tr.Stats().GrowEvents, "the first slot must not report growth")

	second, events := sched.Acquire(acquireRequest{priority: true})
	defer second.releaseStream()
	tr.applySchedEvents(events, transport.OpenRequest{})
	evs := tr.Stats().GrowEvents
	require.Len(t, evs, 1, "GrowEvents = %+v, want one crowding event", evs)
	require.Equal(t, config.ProtocolH3, evs[0].Pool, "grow event pool")
	require.Equal(t, 2, evs[0].Live, "grow event live")
	require.Equal(t, "crowding", evs[0].Reason, "grow event reason")
}

var _ Pool = (*blockingConnAlivePool)(nil)

// 评审回归 1：槽位在空闲快照时仍 active、随后在 shrink 前释放并被换下时，shrink 返回的
// 旧代仍必须产生 retireGenEvent，不能因为不在 idle 快照里而泄漏。
func TestH2CloseIdleEventsCoverRetiredGenerationsMissingFromIdleSnapshot(t *testing.T) {
	sch, f := newBlockingH2Scheduler(newBlockingPoolGate(), false, false, 1, 1, 1)
	if pool, live := sch.grow(true); pool != sch.priority || live != 1 {
		require.FailNowf(t, "unexpected initial grow", "grow(true) = %v, %d", pool, live)
	}
	slot := sch.priority.slots[0]
	oldGen := slot.generation()
	oldPool := f.pool(0)

	// 直接模拟 CloseIdle 的中间状态：空闲快照未包含该槽位，shrink 却把它换下。
	sch.mu.Lock()
	retired := sch.shrinkIdleLocked()
	sch.mu.Unlock()
	require.Len(t, retired, 1, "shrink must retire the idle slot")
	require.Same(t, oldGen, retired[0], "shrink retired generation")

	events := h2RetireGenEvents(retired)
	require.Len(t, events, 1, "events = %#v, want one retire event for the retired generation", events)
	ev, ok := events[0].(retireGenEvent)
	require.True(t, ok, "event = %T, want retireGenEvent", events[0])
	require.Same(t, oldGen, ev.gen, "retire event generation")

	applySchedEventsForTest(events)
	require.Equal(t, int32(1), oldPool.retireDials.Load(), "RetireNewDials calls on the retired generation")
	require.Zero(t, oldPool.idleCloses.Load(), "CloseIdleConnections calls on a slot that was not idle at snapshot")
	waitFor(t, "retired pool closed after last lease", func() bool { return oldPool.closes.Load() == 1 })
}

// 评审回归 3：迟到的 closeIdleEvent 只能作用于决策时捕获的那一代，不能关闭后继代的空闲连接。
func TestH2CloseIdleRetireEventDoesNotTouchSuccessorGeneration(t *testing.T) {
	sch, _ := newBlockingH2Scheduler(newBlockingPoolGate(), false, false, 2, 1, 1)
	if pool, live := sch.grow(true); pool != sch.priority || live != 1 {
		require.FailNowf(t, "unexpected initial grow", "grow(true) = %v, %d", pool, live)
	}
	events := sch.CloseIdle()
	bulkSlot := sch.bulk.slots[0]
	var stale retireGenEvent
	found := false
	for _, ev := range events {
		if re, ok := ev.(retireGenEvent); ok && re.gen != nil && re.gen.slot == bulkSlot {
			stale = re
			found = true
		}
	}
	require.True(t, found, "CloseIdle must emit a retire event for the non-live idle slot: %#v", events)
	oldGen := stale.gen
	nextGen := bulkSlot.generation()
	require.NotSame(t, oldGen, nextGen, "successor generation")
	nextPool, ok := nextGen.pool.(*ownerPool)
	require.True(t, ok, "successor pool = %T, want *ownerPool", nextGen.pool)

	applySchedEventsForTest(events)
	require.Same(t, nextGen, bulkSlot.generation(), "stale event replaced the successor generation")
	require.Zero(t, nextPool.idleCloses.Load(), "stale retire event ran CloseIdleConnections on the successor generation")
}

// 评审回归 2：owner 阻塞在 RetireNewDials / CloseIdleConnections 时，其他旧代流 Abort 或
// 适配器自然 Retire 不得清除 finalizePending 或抢先启动 Pool.Close。
func TestFinalizePendingBlocksNonOwnerClose(t *testing.T) {
	gate := newBlockingPoolGate()
	t.Cleanup(gate.releaseAll)
	sch, f := newBlockingH2Scheduler(gate, true, true, 1, 1, 1)
	if pool, live := sch.grow(true); pool != sch.priority || live != 1 {
		require.FailNowf(t, "unexpected initial grow", "grow(true) = %v, %d", pool, live)
	}
	slot := sch.priority.slots[0]
	oldGen := slot.generation()
	oldPool := f.pool(0)
	tok := oldGen.RegisterConn(&countingConn{})

	events := sch.CloseIdle()
	require.Len(t, events, 1, "events = %#v, want one retire event", events)
	done := applySchedEventsAsync(events)
	waitPoolSignal(t, "RetireNewDials during finalize", gate.retireEntered)

	// 另一条旧代流 Abort(AbortUnresponsive) 与适配器自然关闭连接同时插进来。
	require.True(t, slot.retireConnForRetry(oldGen), "a retiring generation must still report handled")
	oldGen.Retire(tok)
	require.Zero(t, oldPool.closes.Load(), "Pool.Close started while the owner was blocked in RetireNewDials")

	gate.retireReleaseOnce.Do(func() { close(gate.retireRelease) })
	waitPoolSignal(t, "finalize complete", done)
	waitFor(t, "pool closed after finalize", func() bool { return oldPool.closes.Load() == 1 })
	require.Equal(t, int32(1), oldPool.retireDials.Load(), "RetireNewDials calls")
	require.Zero(t, oldPool.idleCloses.Load(), "h2 retire must not call void CloseIdleConnections")
	require.Equal(t, int32(1), oldPool.closes.Load(), "Pool.Close calls")
}

// 轮换只换下空闲的到期代：新代在 Pool 收尾前安装，旧池的关闭不持有调度锁，
// 后续流也不再落到旧代。
func TestH2IdleRotationInstallsSuccessorBeforeOldPoolFinalize(t *testing.T) {
	gate := newBlockingPoolGate()
	t.Cleanup(gate.releaseAll)
	sch, f := newBlockingH2Scheduler(gate, false, true, 1, 1, 1)
	if pool, live := sch.grow(true); pool != sch.priority || live != 1 {
		require.FailNowf(t, "unexpected initial grow", "grow(true) = %v, %d; want priority, 1", pool, live)
	}
	slot := sch.priority.slots[0]
	oldGen := slot.generation()
	oldPool := f.pool(0)
	slot.expireAt.Store(time.Now().Add(-time.Minute).UnixNano())
	lc := &h2Health{sched: sch, connLifetime: time.Minute}

	// 第一轮只标记到期，第二轮空闲时才产生换代事件。
	applySchedEventsForTest(lc.evaluateRotation(0, slot))
	require.True(t, slot.expiring.Load())
	events := lc.evaluateRotation(0, slot)
	done := applySchedEventsAsync(events)
	waitPoolSignal(t, "RetireNewDials during rotation", gate.retireEntered)

	nextGen := slot.generation()
	require.NotSame(t, oldGen, nextGen, "idle rotation must install the successor before Pool calls")
	require.False(t, slot.expiring.Load(), "expiring must clear with the generation switch")
	require.Zero(t, slot.expireAt.Load())
	require.Zero(t, slot.connBytes.Load())
	require.Equal(t, lifecycle.ResolutionClosed, slot.rotation.Resolution(), "rotation obligation must be closed")
	require.Zero(t, oldPool.idleCloses.Load(), "rotation must not use the void CloseIdleConnections path")

	mustFinishWhileBlocked(t, "Acquire while old pool retires", func() {
		acquired := acquireSlot(sch, true)
		require.Same(t, slot, acquired)
		require.Same(t, nextGen, acquired.generation(), "new stream must land on the successor generation")
		acquired.releaseStream()
	})
	mustFinishWhileBlocked(t, "Snapshot while old pool retires", func() { _ = sch.Snapshot() })

	gate.retireReleaseOnce.Do(func() { close(gate.retireRelease) })
	waitPoolSignal(t, "rotation finalize", done)
	require.Equal(t, int32(1), oldPool.retireDials.Load(), "RetireNewDials calls")
	waitFor(t, "old pool closed after rotation", func() bool { return oldPool.closes.Load() == 1 })
}

// 轮换事件产生后若已有新流进入该槽位，事件必须拒绝换下仍在使用的代，不能清除 expiring；
// 新流结束后下一轮空闲评估才安装后继代。
func TestH2RotationEventRejectsGenerationStillInUse(t *testing.T) {
	f := &ownerFactory{}
	slots := newSlots(f, config.Timeouts{Base: time.Second}.Normalize(), 1)
	sch := newH2Scheduler(1, slots, 1, 1)
	if pool, live := sch.grow(true); pool != sch.priority || live != 1 {
		require.FailNowf(t, "unexpected initial grow", "grow(true) = %v, %d; want priority, 1", pool, live)
	}
	slot := sch.priority.slots[0]
	oldGen := slot.generation()
	oldPool := f.pool(0)
	deadline := time.Now().Add(-time.Minute).UnixNano()
	slot.expireAt.Store(deadline)
	slot.connBytes.Store(1024)
	slot.active.Store(1)
	lc := &h2Health{sched: sch, connLifetime: time.Minute}

	// 第一次仍在用：只标记到期，不产生轮换事件。
	applySchedEventsForTest(lc.evaluateRotation(0, slot))
	require.True(t, slot.expiring.Load())
	require.Same(t, oldGen, slot.generation())
	slot.active.Store(0)

	// 空闲后产生轮换事件；应用前 lastResort 已把槽位交给新流。
	events := lc.evaluateRotation(0, slot)
	acquired := acquireSlot(sch, true)
	require.Same(t, slot, acquired, "singleton expiring slot must be returned as lastResort")
	require.Equal(t, int32(1), slot.active.Load())
	applySchedEventsForTest(events)
	require.True(t, slot.expiring.Load(), "rotation must stay pending after a new stream reused the slot")
	require.Equal(t, deadline, slot.expireAt.Load())
	require.Equal(t, int64(1024), slot.connBytes.Load())
	require.Same(t, oldGen, slot.generation(), "rotation must not replace the generation while in use")
	require.Zero(t, oldPool.closes.Load(), "rejected rotation must not close the old pool")

	acquired.releaseStream()
	applySchedEventsForTest(lc.evaluateRotation(0, slot))
	require.NotSame(t, oldGen, slot.generation(), "next idle evaluation must install a successor")
	require.False(t, slot.expiring.Load())
	require.Zero(t, slot.expireAt.Load())
	require.Zero(t, slot.connBytes.Load())
	waitFor(t, "old pool closed after successful rotation", func() bool { return oldPool.closes.Load() == 1 })
}

// 健康循环捕获的决策代被并发换代后，旧代的轮换/退役事件不得触碰后继代。
func TestH2HealthDecisionStaysBoundToCapturedGeneration(t *testing.T) {
	t.Run("rotation event", func(t *testing.T) {
		gate := newBlockingPoolGate()
		t.Cleanup(gate.releaseAll)
		sch, _ := newBlockingH2Scheduler(gate, false, false, 1, 1, 1)
		if pool, live := sch.grow(true); pool != sch.priority || live != 1 {
			require.FailNowf(t, "unexpected initial grow", "grow(true) = %v, %d; want priority, 1", pool, live)
		}
		slot := sch.priority.slots[0]
		oldGen := slot.generation()
		slot.expireAt.Store(time.Now().Add(-time.Minute).UnixNano())
		slot.expiring.Store(true)
		lc := &h2Health{sched: sch, connLifetime: time.Minute}

		events := lc.evaluateRotation(0, slot)
		require.True(t, slot.advanceGenerationReset(oldGen), "install successor generation")
		nextGen := slot.generation()
		nextPool, ok := nextGen.pool.(*ownerPool)
		require.True(t, ok, "successor pool = %T, want *ownerPool", nextGen.pool)
		applySchedEventsForTest(events)
		require.Same(t, nextGen, slot.generation(), "stale rotation event replaced the successor generation")
		require.Zero(t, nextPool.idleCloses.Load(), "stale rotation event closed idle connections of the successor generation")
	})

	t.Run("retire event", func(t *testing.T) {
		gate := newBlockingPoolGate()
		t.Cleanup(gate.releaseAll)
		sch, _ := newBlockingH2Scheduler(gate, false, false, 1, 1, 1)
		if pool, live := sch.grow(true); pool != sch.priority || live != 1 {
			require.FailNowf(t, "unexpected initial grow", "grow(true) = %v, %d; want priority, 1", pool, live)
		}
		slot := sch.priority.slots[0]
		oldGen := slot.generation()
		require.True(t, slot.advanceGenerationReset(oldGen), "install successor generation")
		nextGen := slot.generation()
		nextPool, ok := nextGen.pool.(*ownerPool)
		require.True(t, ok, "successor pool = %T, want *ownerPool", nextGen.pool)
		lc := &h2Health{sched: sch}

		events := lc.retire(0, slot, oldGen, slot.connSeq.Load())
		require.Empty(t, events, "stale retire decision must not produce events")
		require.Equal(t, int32(1), sch.priority.liveCount.Load(), "stale retire decision must not remove the live slot")
		require.Same(t, nextGen, slot.generation(), "stale retire decision must not replace the successor generation")
		require.Zero(t, nextPool.idleCloses.Load(), "stale retire decision closed idle connections of the successor generation")
		require.Zero(t, nextPool.closes.Load(), "stale retire decision closed the successor pool")
	})
}

// 健康退役决策还必须绑定同一代内的连接版本：同代重拨安装新连接后，即使旧代指针不变，
// 旧连接上的 degraded 结论也不能用来退役新连接。
func TestH2DegradedRetireRejectsSameGenerationRedial(t *testing.T) {
	f := &ownerFactory{}
	slots := newSlots(f, config.Timeouts{Base: time.Second}.Normalize(), 1)
	sch := newH2Scheduler(1, slots, 2, 1)
	if pool, live := sch.grow(true); pool != sch.priority || live != 1 {
		require.FailNowf(t, "unexpected initial grow", "grow(true) = %v, %d; want priority, 1", pool, live)
	}
	slot := sch.priority.slots[0]
	gen := slot.generation()
	oldPool := gen.pool.(*ownerPool)
	gen.RegisterConn(&countingConn{})
	slot.degraded.Store(true)
	decisionGen := slot.generation()
	decisionSeq := slot.connSeq.Load()

	// 同代重拨：generation 不变，但 resetConn 清掉 degraded 并递增连接版本。
	gen.RegisterConn(&countingConn{})
	require.Same(t, gen, slot.generation(), "same-generation redial must keep the generation pointer")
	require.False(t, slot.degraded.Load(), "RegisterConn must clear degraded for the new connection")
	require.NotEqual(t, decisionSeq, slot.connSeq.Load(), "same-generation redial must advance the connection version")

	lc := &h2Health{sched: sch}
	require.Empty(t, lc.retire(0, slot, decisionGen, decisionSeq), "stale degraded decision must not retire the redialed connection")
	require.Equal(t, int32(1), sch.priority.liveCount.Load())
	require.Same(t, gen, slot.generation())
	require.Zero(t, oldPool.idleCloses.Load(), "stale retire decision must not close idle connections")
	require.Zero(t, oldPool.closes.Load(), "stale retire decision must not close the pool")

	// 即使新连接再次被标成 degraded，旧版本的决策仍然无效。
	slot.degraded.Store(true)
	require.Empty(t, lc.retire(0, slot, decisionGen, decisionSeq), "old connection version must not retire the new connection")
	require.Same(t, gen, slot.generation())

	// 绑定当前版本的决策才允许退役。
	events := lc.retire(0, slot, slot.generation(), slot.connSeq.Load())
	require.NotEmpty(t, events)
	require.NotSame(t, gen, slot.generation(), "fresh degraded decision must advance the generation")
	require.Zero(t, sch.priority.liveCount.Load(), "fresh degraded decision must remove the slot")
}

// 健康评估的写入端同样绑定捕获的版本：旧连接上累计的降级结论不能在 resetConn 之后
// 重新写到同代新连接上。
func TestH2HealthEvaluationDiscardsStaleConnectionAfterRedial(t *testing.T) {
	lc := &h2Health{probeUnsupported: true}
	s := slotWithPool()
	s.heavy.Store(1)
	gen := s.generation()
	gen.RegisterConn(&countingConn{})
	s.lastHeavy = 1
	s.lastBytes = 0
	s.bytesRecv.Store(10 * 1024)
	s.lowCycles = config.DegradedPersistCycles - 1
	staleGen := s.generation()
	staleSeq := s.connSeq.Load()

	// 同代重拨：清除旧连接的 degraded、重设期限并递增连接版本。
	gen.RegisterConn(&countingConn{})
	require.Same(t, staleGen, s.generation(), "same-generation redial must keep the generation")
	require.NotEqual(t, staleSeq, s.connSeq.Load(), "same-generation redial must advance the connection version")
	require.False(t, s.degraded.Load())

	lc.evaluateSlotHealthAt(0, s, staleGen, staleSeq, config.HealthCheckInterval, true)
	require.False(t, s.degraded.Load(), "stale health evaluation must not mark the redialed connection degraded")

	lc.evaluateSlotHealthAt(0, s, s.generation(), s.connSeq.Load(), config.HealthCheckInterval, true)
	require.True(t, s.degraded.Load(), "fresh health evaluation with the current version must still be able to mark degraded")
}

// 探测结论的写入端也绑定代与连接版本：旧连接上的慢探测结果不能在重拨后污染新连接。
func TestH2ProbeResultWriteRejectsSameGenerationRedial(t *testing.T) {
	lc := &h2Health{}
	s := slotWithPool()
	gen := s.generation()
	oldTok := gen.RegisterConn(&countingConn{})
	staleGen := s.generation()
	staleSeq := s.connSeq.Load()

	gen.RegisterConn(&countingConn{})
	require.Same(t, staleGen, s.generation(), "same-generation redial must keep the generation")
	require.NotEqual(t, staleSeq, s.connSeq.Load(), "same-generation redial must advance the connection version")
	s.probeLowCycles = config.ProbeConfirmCycles - 1

	lc.applyProbeResult(0, s, staleGen, staleSeq, oldTok, time.Now(), 1024, probeSlow)
	require.False(t, s.degraded.Load(), "stale probe result must not mark the redialed connection degraded")
	require.Nil(t, s.probeConn, "stale probe result must not attach probe state to the new connection")

	s.probeLowCycles = config.ProbeConfirmCycles - 1
	lc.applyProbeResult(0, s, s.generation(), s.connSeq.Load(), s.connIdentity(), time.Now(), 1024, probeSlow)
	require.True(t, s.degraded.Load(), "fresh probe result with the current version must still be able to mark degraded")
}

// 轮换标记与轮换事件同样绑定连接版本：同代重拨后旧判定不能给新连接打 expiring，也不能
// 让旧 expiring 快照产生针对新连接的关闭事件。
func TestH2RotationWriteRejectsStaleConnectionVersion(t *testing.T) {
	f := &ownerFactory{}
	slots := newSlots(f, config.Timeouts{Base: time.Second}.Normalize(), 1)
	sch := newH2Scheduler(1, slots, 2, 1)
	if pool, live := sch.grow(true); pool != sch.priority || live != 1 {
		require.FailNowf(t, "unexpected initial grow", "grow(true) = %v, %d; want priority, 1", pool, live)
	}
	slot := sch.priority.slots[0]
	gen := slot.generation()
	gen.RegisterConn(&countingConn{})
	staleGen := slot.generation()
	staleSeq := slot.connSeq.Load()
	lc := &h2Health{sched: sch, connLifetime: time.Minute}

	// 同代重拨并让新连接处于已到期状态：版本不匹配时旧判定仍不能写 expiring。
	gen.RegisterConn(&countingConn{})
	require.Same(t, staleGen, slot.generation())
	require.NotEqual(t, staleSeq, slot.connSeq.Load())
	slot.expireAt.Store(time.Now().Add(-time.Minute).UnixNano())

	events := lc.evaluateRotationAt(0, slot, staleGen, staleSeq, false)
	require.Empty(t, events, "stale rotation decision must not produce events")
	require.False(t, slot.expiring.Load(), "stale rotation decision must not mark the new connection expiring")

	// 当前版本且确实到期才允许标记。
	events = lc.evaluateRotationAt(0, slot, slot.generation(), slot.connSeq.Load(), false)
	require.NotEmpty(t, events)
	require.True(t, slot.expiring.Load())

	// 已带 expiring 快照的旧判定在再次同代重拨后也不能产生关闭/收尾事件。
	expiringGen := slot.generation()
	expiringSeq := slot.connSeq.Load()
	gen.RegisterConn(&countingConn{})
	require.False(t, slot.expiring.Load(), "same-generation redial reset the old expiring mark")
	events = lc.evaluateRotationAt(0, slot, expiringGen, expiringSeq, true)
	require.Empty(t, events, "stale expiring snapshot must not produce rotation events for the new connection")
}

// 陈旧轮换事件只能核对捕获的代和连接版本；同一代重拨或换代后的新期限不得被清除。
func TestStaleRotationEventKeepsNewConnectionDeadline(t *testing.T) {
	newRotatingSlot := func() *transportSlot {
		s := &transportSlot{}
		s.newGen = func() *slotTransport {
			return &slotTransport{slot: s, pool: stubPool{}, connLifetime: time.Minute}
		}
		s.gen.Store(s.newGen())
		return s
	}

	t.Run("same generation redial", func(t *testing.T) {
		slot := newRotatingSlot()
		gen := slot.generation()
		slot.armRotationObligation(slot.connSeq.Load())
		slot.expiring.Store(true)
		slot.expireAt.Store(time.Now().Add(-time.Minute).UnixNano())
		slot.connBytes.Store(1024)
		oldSeq := slot.connSeq.Load()

		// 轮换事件执行前同一代重拨出新连接：RegisterConn 重设期限并清掉 expiring。
		gen.RegisterConn(&countingConn{})
		newDeadline := slot.expireAt.Load()
		require.Greater(t, newDeadline, time.Now().UnixNano(), "RegisterConn must arm a new deadline")

		require.False(t, slot.rotateIdleGeneration(gen, oldSeq, 0))
		require.Equal(t, newDeadline, slot.expireAt.Load(), "stale rotation cleared the new connection deadline")
		require.Same(t, gen, slot.generation())
		require.False(t, slot.expiring.Load(), "expiring must stay cleared after the redial")
	})

	t.Run("generation replaced and successor connected", func(t *testing.T) {
		slot := newRotatingSlot()
		oldGen := slot.generation()
		slot.armRotationObligation(slot.connSeq.Load())
		slot.expiring.Store(true)
		slot.expireAt.Store(time.Now().Add(-time.Minute).UnixNano())
		oldSeq := slot.connSeq.Load()

		require.True(t, slot.advanceGenerationReset(oldGen), "install successor generation")
		nextGen := slot.generation()
		require.NotSame(t, oldGen, nextGen, "successor generation")
		nextGen.RegisterConn(&countingConn{})
		newDeadline := slot.expireAt.Load()
		require.Greater(t, newDeadline, time.Now().UnixNano(), "successor RegisterConn must arm a new deadline")

		require.False(t, slot.rotateIdleGeneration(oldGen, oldSeq, 0))
		require.Equal(t, newDeadline, slot.expireAt.Load(), "stale rotation cleared the successor connection deadline")
		require.Same(t, nextGen, slot.generation(), "stale rotation replaced the successor generation")
	})
}
