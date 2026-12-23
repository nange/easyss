package connpool

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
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
