package connpool

import (
	"context"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/require"
)

// reviewFactory 记录每个池的关闭次数，并可让下一次 NewPool 阻塞，用来把并发窗口稳定留在测试里。
type reviewFactory struct {
	mu      sync.Mutex
	pools   []*reviewPool
	gate    chan struct{}
	entered chan struct{}
}

type reviewPool struct {
	factory    *reviewFactory
	closed     atomic.Int32
	idleCloses atomic.Int32
	roundTrips atomic.Int32
	alive      atomic.Bool
	double     atomic.Int32
}

func (p *reviewPool) RoundTrip(req *http.Request) (*http.Response, error) {
	p.roundTrips.Add(1)
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/octet-stream"}},
		Body:       http.NoBody,
		Request:    req,
	}, nil
}

func (p *reviewPool) CloseIdleConnections() { p.idleCloses.Add(1) }

func (p *reviewPool) Close() error {
	if p.closed.Add(1) > 1 {
		p.double.Add(1)
	}
	p.alive.Store(false)
	return nil
}

func (p *reviewPool) ConnAlive() bool            { return p.alive.Load() }
func (p *reviewPool) ResolveConn(net.Conn) *Conn { return nil }
func (p *reviewPool) SameGenerationRedial() bool { return false }
func (p *reviewPool) RetireNewDials()            {}

func (f *reviewFactory) NewPool(Gen) Pool {
	f.mu.Lock()
	gate, entered := f.gate, f.entered
	f.gate, f.entered = nil, nil
	f.mu.Unlock()
	if entered != nil {
		close(entered)
	}
	if gate != nil {
		<-gate
	}
	p := &reviewPool{factory: f}
	p.alive.Store(true)
	f.mu.Lock()
	f.pools = append(f.pools, p)
	f.mu.Unlock()
	return p
}

// blockNext 让下一次 NewPool 调用先通知 entered 再等待 release。
func (f *reviewFactory) blockNext() (entered chan struct{}, release func()) {
	gate := make(chan struct{})
	entered = make(chan struct{})
	f.mu.Lock()
	f.gate, f.entered = gate, entered
	f.mu.Unlock()
	return entered, sync.OnceFunc(func() { close(gate) })
}

func (f *reviewFactory) created() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.pools)
}

func (f *reviewFactory) roundTrips() int32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	var n int32
	for _, p := range f.pools {
		n += p.roundTrips.Load()
	}
	return n
}

// assertClosedExactlyOnce 断言 Close 返回后每一个造出来的池都恰好被关过一次。
func (f *reviewFactory) assertClosedExactlyOnce(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	pools := append([]*reviewPool(nil), f.pools...)
	f.mu.Unlock()
	require.NotEmpty(t, pools, "the factory created no pools")
	for i, p := range pools {
		{
			got := p.closed.Load()
			require.Equal(t, int32(1), got, "pool %d closed %d times, want exactly 1", i, got)
		}
	}
}

func TestTransportCloseCoversConcurrentAdvanceAndIsTerminal(t *testing.T) {
	for iter := range 20 {
		f := &reviewFactory{}
		tr, err := NewH2(H2Config{
			Factory:         f,
			ServerURL:       "https://example.com",
			Timeouts:        config.Timeouts{Base: time.Second},
			MaxSlotCount:    1,
			StreamThreshold: 1,
		})
		require.NoError(t, err, "iteration %d: NewH2", iter)
		pt := tr.(*poolTransport)
		slot := h2Sched(t, pt).priority.slots[0]

		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				<-start
				for range 10 {
					gen := slot.generation()
					if gen == nil {
						continue
					}
					slot.advanceGeneration(gen)
				}
			})
		}
		wg.Go(func() {
			<-start
			_ = tr.Close()
		})
		close(start)
		wg.Wait()

		f.assertClosedExactlyOnce(t)
		createdBefore := f.created()
		gen := slot.generation()
		require.False(t, slot.advanceGeneration(gen), "iteration %d: advanceGeneration succeeded after Close", iter)
		{
			got := f.created()
			require.Equal(t, createdBefore, got, "iteration %d: Close allowed %d new pools after it returned", iter, got-createdBefore)
		}
	}
}

// Close 必须等待正在创建新代的换代完成，并把换上来的新代一并关闭；
// 否则 NewPool 返回之后槽位会留着一个再没人关闭的池。
func TestTransportCloseCoversGenerationInstalledDuringClose(t *testing.T) {
	f := &reviewFactory{}
	tr, err := NewH2(H2Config{
		Factory:         f,
		ServerURL:       "https://example.com",
		Timeouts:        config.Timeouts{Base: time.Second},
		MaxSlotCount:    1,
		StreamThreshold: 1,
	})
	require.NoError(t, err, "NewH2")
	pt := tr.(*poolTransport)
	slot := h2Sched(t, pt).priority.slots[0]
	oldGen := slot.generation()

	entered, release := f.blockNext()
	advanceDone := make(chan struct{})
	go func() {
		defer close(advanceDone)
		slot.advanceGeneration(oldGen)
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		require.Fail(t, "advanceGeneration never reached the pool factory")
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- tr.Close() }()
	require.Eventually(t, pt.closing.Load, time.Second, time.Millisecond, "Close never started")
	// 没有可观测的封存入口信号：保留短暂等待让 Close 走到 sealAll 并等换代释放槽位锁，
	// 从而覆盖"Close 开始后才装上的新代"窗口；提前放行会退化成顺序执行。
	time.Sleep(20 * time.Millisecond)
	release()

	select {
	case <-advanceDone:
	case <-time.After(time.Second):
		require.Fail(t, "advanceGeneration did not finish")
	}
	select {
	case err := <-closeDone:
		require.NoError(t, err, "Close")
	case <-time.After(time.Second):
		require.Fail(t, "Close did not return")
	}
	f.assertClosedExactlyOnce(t)
}

// 已经通过入口检查的 Open 在复核期间撞上 Close：Close 返回前不得再提交请求拨号。
func TestOpenAbortsWhenTransportClosesDuringReverify(t *testing.T) {
	f := &reviewFactory{}
	tr, err := NewH2(H2Config{
		Factory:         f,
		ServerURL:       "https://example.com",
		ProbeToken:      "test-token",
		Timeouts:        config.Timeouts{Base: time.Second},
		MaxSlotCount:    2,
		StreamThreshold: 1,
	})
	require.NoError(t, err, "NewH2")
	pt := tr.(*poolTransport)
	sched := h2Sched(t, pt)
	// 先让槽位处于已激活状态，避免 Open 冷启动 Grow 的 resetRotation 清掉复核标记。
	sched.priority.liveCount.Store(1)
	sched.priority.slots[0].reverify.Store(true)

	entered := make(chan struct{})
	release := make(chan struct{})
	pt.liveness = func(context.Context, *slotTransport) (bool, bool) {
		close(entered)
		<-release
		return true, true
	}

	openDone := make(chan error, 1)
	go func() {
		st, err := tr.Open(context.Background(), transport.OpenRequest{
			Endpoint:     config.EndpointTCP,
			Salt:         "salt",
			HighPriority: true,
		})
		if err == nil {
			_ = st.Close()
		}
		openDone <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		require.Fail(t, "Open never entered the suspend reverify")
	}

	{
		err := tr.Close()
		require.NoError(t, err, "Close")
	}
	close(release)

	select {
	case err := <-openDone:
		require.ErrorIs(t, err, context.Canceled, "Open after Close = %v, want context.Canceled", err)
	case <-time.After(time.Second):
		require.Fail(t, "Open did not return after Close released the reverify")
	}
	{
		got := f.roundTrips()
		require.Zero(t, got, "Open submitted %d round trips after Close began", got)
	}
	for _, s := range sched.Slots() {
		require.False(t, s.active.Load() != 0 || s.probeActive.Load() != 0, "slot counters after aborted Open: active=%d probe=%d", s.active.Load(), s.probeActive.Load())
	}
	f.assertClosedExactlyOnce(t)

	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{Probe: true})
		require.ErrorIs(t, err, context.Canceled, "Open after Close returned = %v, want context.Canceled", err)
	}
	{
		got := f.roundTrips()
		require.Zero(t, got, "Open after Close returned submitted %d round trips", got)
	}
}

// 挂起处理从开流 goroutine 重置采样基线时，健康循环的采样必须被串行化：
// 这里不断并发调用两者，配合 -race 能暴露对 lastHeavy/lastBytes 的竞争。
func TestSuspendBaselineResetSerializedWithHealthSampling(t *testing.T) {
	lc, sch := newTestLifecycle(2, nil)
	lc.probeUnsupported = true
	base := time.Now()
	for _, s := range sch.priority.slots {
		s.heavy.Store(1)
		s.bytesRecv.Store(1024)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			<-start
			for range 200 {
				lc.onSuspend(base)
			}
		})
	}
	for range 4 {
		wg.Go(func() {
			<-start
			for i := range 200 {
				for _, s := range sch.priority.slots {
					if i%2 == 0 {
						s.bytesRecv.Add(10 * 1024)
					} else {
						s.bytesRecv.Add(2 * 1024 * 1024)
					}
					lc.evaluateSlotHealth(0, s, config.HealthCheckInterval, true)
				}
			}
		})
	}
	close(start)
	wg.Wait()

	for i, s := range sch.priority.slots {
		lc.onSuspend(base)
		require.Equal(t, 0, s.lastHeavy, "slot %d: lastHeavy = %d after suspend, want baseline reset", i, s.lastHeavy)
		lc.evaluateSlotHealth(0, s, config.HealthCheckInterval, true)
		require.Equal(t, 0, s.lowCycles, "slot %d: lowCycles = %d on the baseline-reset tick, want 0", i, s.lowCycles)
	}
}

// 健康循环退役退化槽位时，移除与换代必须在同一调度锁临界区完成：
// 否则并发的 Grow/Acquire 可以把新流挂到随后被淘汰的旧代上。
func TestH2RetireRemovesAndAdvancesUnderSchedulerLock(t *testing.T) {
	f := &reviewFactory{}
	tr, err := NewH2(H2Config{
		Factory:         f,
		ServerURL:       "https://example.com",
		Timeouts:        config.Timeouts{Base: time.Second},
		MaxSlotCount:    1,
		StreamThreshold: 4,
	})
	require.NoError(t, err, "NewH2")
	t.Cleanup(func() { _ = tr.Close() })
	pt := tr.(*poolTransport)
	sch := h2Sched(t, pt)
	// 模拟健康循环正在评估唯一一个已激活、退化且空闲的槽位。
	sch.priority.liveCount.Store(1)
	slot := sch.priority.slots[0]
	slot.degraded.Store(true)
	oldGen := slot.generation()

	entered, release := f.blockNext()
	retireDone := make(chan struct{})
	var retireEvents []schedEvent
	go func() {
		defer close(retireDone)
		retireEvents = sch.health.retire(0, slot, oldGen, slot.connSeq.Load())
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		require.Fail(t, "retire never reached the pool factory")
	}

	if sch.mu.TryLock() {
		sch.mu.Unlock()
		require.Fail(t, "retire must hold the scheduler write lock while advancing the generation")
	}
	if slot.genMu.TryLock() {
		slot.genMu.Unlock()
		require.Fail(t, "retire must hold the generation lock while creating the new generation")
	}

	acquired := make(chan *transportSlot, 1)
	go func() {
		acquired <- acquireSlot(sch, true)
	}()
	select {
	case s := <-acquired:
		s.releaseStream()
		require.Failf(t, "Grow/Acquire completed during retire", "generation %p (old %p)", s.generation(), oldGen)
	case <-time.After(30 * time.Millisecond):
		// 调度写锁尚未释放：并发 Grow/Acquire 必须等换代完成。
	}
	release()

	select {
	case <-retireDone:
	case <-time.After(time.Second):
		require.Fail(t, "retire did not finish")
	}
	applySchedEventsForTest(retireEvents)
	var next *transportSlot
	select {
	case next = <-acquired:
	case <-time.After(time.Second):
		require.Fail(t, "Grow/Acquire did not resume after retire")
	}
	require.NotSame(t, oldGen, next.generation(), "concurrent Grow/Acquire landed on the retired generation")
	oldPool := oldGen.pool.(*reviewPool)
	waitFor(t, "retired pool closed", func() bool { return oldPool.closed.Load() == 1 })
	{
		got := oldPool.closed.Load()
		require.Equal(t, int32(1), got, "retired generation pool closed %d times, want 1", got)
	}
	next.releaseStream()
	{
		err := tr.Close()
		require.NoError(t, err, "Close")
	}
	f.assertClosedExactlyOnce(t)
}

// h3：连接消失（池不再存活）时，轮换截止时间与字节预算都必须作废，不能凭旧字节误触发轮换。
func TestH3DisappearedConnResetsDeadlineAndByteBudget(t *testing.T) {
	sched, _ := newH3Fixture(t, 8)
	s := sched.slots[0]
	base := time.Now()
	setPoolAlive(sched.slots[0], true)
	tickSched(sched, base, time.Second)
	require.NotZero(t, s.expireAt.Load(), "a live pool must arm the rotation deadline")
	s.connBytes.Store(config.HTTP3ConnMaxBytes)
	setPoolAlive(sched.slots[0], false)
	tickSched(sched, base.Add(2*time.Minute), time.Second)

	{
		got := s.expireAt.Load()
		require.Zero(t, got, "expireAt = %d after the connection disappeared, want 0", got)
	}
	{
		got := s.connBytes.Load()
		require.Zero(t, got, "connBytes = %d after the connection disappeared, want 0", got)
	}
	require.False(t, s.expiring.Load(), "a disappeared connection must not be rotated by the old byte budget")
	require.Equal(t, 1, sched.live, "live slots = %d, want 1 (no successor for a dead connection)", sched.live)

	setPoolAlive(sched.slots[0], true)
	nextNow := base.Add(2*time.Minute + time.Second)
	tickSched(sched, nextNow, time.Second)
	{
		got := s.expireAt.Load()
		require.Greater(t, got, nextNow.UnixNano(), "redialed connection deadline = %d, want after %d", got, nextNow.UnixNano())
	}
	{
		got := s.connBytes.Load()
		require.Zero(t, got, "redialed connection inherited connBytes = %d, want 0", got)
	}
	require.False(t, s.expiring.Load(), "redialed connection must not inherit the old byte budget")
}

// h3：新连接经 Gen.RegisterConn 登记时必须真正复位连接作用域状态。
func TestH3RegisterConnResetsConnectionState(t *testing.T) {
	sched, _ := newH3Fixture(t, 8)
	s := sched.slots[0]
	gen := s.generation()
	s.degraded.Store(true)
	s.expiring.Store(true)
	s.reverify.Store(true)
	s.expireAt.Store(time.Now().Add(-time.Minute).UnixNano())
	s.connBytes.Store(config.HTTP3ConnMaxBytes)

	tok := gen.RegisterConn(&countingConn{})
	require.False(t, tok == nil || gen.conn.Load() != tok, "RegisterConn must publish the connection identity on the current generation")
	require.False(t, s.degraded.Load() || s.expiring.Load() || s.reverify.Load(), "connection-scoped marks survived RegisterConn: degraded=%v expiring=%v reverify=%v", s.degraded.Load(), s.expiring.Load(), s.reverify.Load())
	{
		got := s.connBytes.Load()
		require.Zero(t, got, "connBytes = %d after RegisterConn, want 0", got)
	}
	{
		got := s.expireAt.Load()
		require.Greater(t, got, time.Now().UnixNano(), "expireAt = %d after RegisterConn, want a future deadline", got)
	}
}

// h3：落在已回收一代上的迟到拨号不能重置当前代的连接状态。
func TestH3RegisterConnOnRetiredGenerationIsIgnored(t *testing.T) {
	sched, _ := newH3Fixture(t, 8)
	s := sched.slots[0]
	oldGen := s.generation()
	require.True(t, s.advanceGenerationReset(oldGen), "advanceGenerationReset must replace the generation")
	s.expireAt.Store(12345)
	s.connBytes.Store(67890)

	oldGen.RegisterConn(&countingConn{})

	require.False(t, s.expireAt.Load() != 12345 || s.connBytes.Load() != 67890, "late RegisterConn touched the current slot state: expireAt=%d connBytes=%d", s.expireAt.Load(), s.connBytes.Load())
	require.Nil(t, s.connIdentity(), "late RegisterConn must not publish an identity on the current generation")
}

// h3：旧连接晚关闭时不能淘汰新代，也不能清掉新代已登记的新连接身份。
func TestH3LateOldConnRetireKeepsNewGeneration(t *testing.T) {
	sched, f := newH3Fixture(t, 8)
	s := sched.slots[0]
	setPoolAlive(sched.slots[0], true)
	oldGen := s.generation()
	oldTok := oldGen.RegisterConn(&countingConn{})

	// 唯一槽位到期后原地换代；旧池由槽位所有者异步关闭。
	oldPool := f.pool(0)
	closedBefore := f.closed()
	s.expiring.Store(true)
	sched.mu.Lock()
	retired := sched.drainLocked()
	sched.mu.Unlock()
	applySchedEventsForTest(retired)
	require.NotSame(t, oldGen, s.generation(), "draining the only slot must rotate it in place")
	waitFor(t, "old generation pool closed", func() bool { return f.closed()-closedBefore == 1 })
	{
		got := oldPool.closes.Load()
		require.Equal(t, int32(1), got, "old generation pool closed %d times, want 1", got)
	}

	newGen := s.generation()
	newTok := newGen.RegisterConn(&countingConn{})
	closedBefore = f.closed()
	oldGen.Retire(oldTok)

	require.Same(t, newGen, s.generation(), "late close of the old connection replaced the current generation")
	require.Same(t, newTok, newGen.conn.Load(), "late close of the old connection cleared the current connection identity")
	{
		got := f.closed() - closedBefore
		require.Zero(t, got, "late close of the old connection closed %d pools, want 0", got)
	}
}

// h3：当前连接经 Gen.Retire 结束时换代并清掉连接作用域状态；同代被顶替的旧 token 晚到无效。
func TestH3ConnRetireResetsStateAndIgnoresReplacedToken(t *testing.T) {
	t.Run("retiring the current connection advances and resets", func(t *testing.T) {
		sched, _ := newH3Fixture(t, 8)
		s := sched.slots[0]
		gen := s.generation()
		tok := gen.RegisterConn(&countingConn{})
		s.degraded.Store(true)
		s.expiring.Store(true)
		s.expireAt.Store(time.Now().Add(-time.Minute).UnixNano())
		s.connBytes.Store(config.HTTP3ConnMaxBytes)

		gen.Retire(tok)

		require.NotSame(t, gen, s.generation(), "retiring the current connection must advance the generation")
		require.Nil(t, s.connIdentity(), "new generation must not keep the retired connection identity")
		require.False(t, s.expireAt.Load() != 0 || s.connBytes.Load() != 0 || s.degraded.Load() || s.expiring.Load(), "retired connection state leaked into the new generation: expireAt=%d connBytes=%d degraded=%v expiring=%v", s.expireAt.Load(), s.connBytes.Load(), s.degraded.Load(), s.expiring.Load())
	})

	t.Run("late retire of a replaced token is a no-op", func(t *testing.T) {
		sched, _ := newH3Fixture(t, 8)
		s := sched.slots[0]
		gen := s.generation()
		oldTok := gen.RegisterConn(&countingConn{})
		newTok := gen.RegisterConn(&countingConn{})

		gen.Retire(oldTok)

		require.False(t, s.generation() != gen || gen.conn.Load() != newTok, "late retire of a replaced token killed the current connection")
	})
}

// probeReviewPool 阻塞到 release 关闭（nil 则立即返回），让测试能在探针流在飞时检查槽位占用。
type probeReviewPool struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	idle    atomic.Int32
	closed  atomic.Int32
}

func (p *probeReviewPool) RoundTrip(req *http.Request) (*http.Response, error) {
	p.once.Do(func() {
		if p.started != nil {
			close(p.started)
		}
	})
	if p.release != nil {
		<-p.release
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/octet-stream"}},
		Body:       http.NoBody,
		Request:    req,
	}, nil
}

func (p *probeReviewPool) CloseIdleConnections()      { p.idle.Add(1) }
func (p *probeReviewPool) RetireNewDials()            {}
func (p *probeReviewPool) Close() error               { p.closed.Add(1); return nil }
func (p *probeReviewPool) ConnAlive() bool            { return true }
func (p *probeReviewPool) ResolveConn(net.Conn) *Conn { return nil }
func (p *probeReviewPool) SameGenerationRedial() bool { return false }

type probeReviewFactory struct {
	mu      sync.Mutex
	pools   []*probeReviewPool
	release chan struct{}
}

func (f *probeReviewFactory) NewPool(Gen) Pool {
	p := &probeReviewPool{release: f.release}
	f.mu.Lock()
	f.pools = append(f.pools, p)
	f.mu.Unlock()
	return p
}

// OpenRequest.Probe 的端到端隔离：不计业务流统计、不记 GrowEvent、不触发 Grow，
// 不增加 active，但仍通过探针位占住槽位。
func TestProbeOpenIsolatedFromBusinessAccounting(t *testing.T) {
	f := &probeReviewFactory{}
	tr, err := NewH2(H2Config{
		Factory:         f,
		ServerURL:       "https://example.com",
		Timeouts:        config.Timeouts{Base: time.Second},
		MaxSlotCount:    1,
		StreamThreshold: 1,
	})
	require.NoError(t, err, "NewH2")
	t.Cleanup(func() { _ = tr.Close() })
	pt := tr.(*poolTransport)
	sched := h2Sched(t, pt)

	stats.ResetCounters()
	t.Cleanup(stats.ResetCounters)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointProbe,
		Salt:         "salt",
		HighPriority: true,
		Probe:        true,
		Target:       "probe",
	})
	require.NoError(t, err, "Open(probe)")

	{
		got := sched.priority.liveCount.Load()
		require.Zero(t, got, "probe triggered Grow: priority liveCount = %d, want 0", got)
	}
	require.Empty(t, tr.Stats().GrowEvents, "GrowEvents = %d, want 0 for a probe", len(tr.Stats().GrowEvents))
	var probeSlot *transportSlot
	for _, s := range sched.Slots() {
		if s.probeActive.Load() == 1 {
			probeSlot = s
		}
		require.Zero(t, s.active.Load(), "probe incremented business active to %d", s.active.Load())
	}
	require.NotNil(t, probeSlot, "probe must occupy a slot while in flight")
	ts := tr.Stats()
	require.False(t, ts.ActiveStreams != 0 || ts.PriorityActiveStreams != 0 || ts.BulkActiveStreams != 0, "transport stats counted probe as active: %+v", ts)
	snap := stats.Collect()
	require.False(t, snap.TotalStreamsOpened != 0 || snap.PriorityStreamsOpened != 0 || snap.BulkStreamsOpened != 0, "probe counted as a business stream: opened=%d priority=%d bulk=%d", snap.TotalStreamsOpened, snap.PriorityStreamsOpened, snap.BulkStreamsOpened)
	require.False(t, snap.SlotGrownPriority != 0 || snap.SlotGrownBulk != 0 || snap.SlotGrownH3 != 0, "probe recorded growth: priority=%d bulk=%d h3=%d", snap.SlotGrownPriority, snap.SlotGrownBulk, snap.SlotGrownH3)

	// 探针在飞期间槽位不可被回收/关闭。
	pool := probeSlot.pool().(*probeReviewPool)
	tr.CloseIdle()
	{
		got := pool.idle.Load()
		require.Zero(t, got, "CloseIdle closed the probe-held slot %d times, want 0", got)
	}
	{
		err := stream.Close()
		require.NoError(t, err, "stream.Close")
	}
	{
		got := probeSlot.probeActive.Load()
		require.Zero(t, got, "probeActive = %d after stream close, want 0", got)
	}
	snap = stats.Collect()
	require.Zero(t, snap.TotalStreamsClosed, "probe counted as a closed business stream: %d", snap.TotalStreamsClosed)
}

// 探针位必须阻止 h2 槽位被退化退役、空闲收缩、挂起空闲回收与 CloseIdle 关闭连接，
// 释放后这些路径恢复工作。同时验证探针不触发 Grow。
func TestProbeOccupancyProtectsH2SlotFromReclaimAndRetire(t *testing.T) {
	f := &reviewFactory{}
	tr, err := NewH2(H2Config{
		Factory:         f,
		ServerURL:       "https://example.com",
		Timeouts:        config.Timeouts{Base: time.Second},
		MaxSlotCount:    1,
		StreamThreshold: 4,
	})
	require.NoError(t, err, "NewH2")
	t.Cleanup(func() { _ = tr.Close() })
	pt := tr.(*poolTransport)
	sch := h2Sched(t, pt)
	lc := sch.health
	sch.priority.liveCount.Store(1)
	slot := sch.priority.slots[0]
	slot.degraded.Store(true)
	oldGen := slot.generation()
	oldPool := oldGen.pool.(*reviewPool)

	got := acquireProbeSlot(sch, true)
	require.Same(t, slot, got, "probe Acquire returned slot %p, want %p", got, slot)
	require.False(t, slot.active.Load() != 0 || slot.probeActive.Load() != 1, "probe counters: active=%d probe=%d, want 0/1", slot.active.Load(), slot.probeActive.Load())
	{
		live := sch.priority.liveCount.Load()
		require.Equal(t, int32(1), live, "probe changed liveCount to %d, want 1", live)
	}

	// CloseIdle 的关闭连接阶段必须跳过在飞探针的槽位。
	tr.CloseIdle()
	{
		got := oldPool.idleCloses.Load()
		require.Zero(t, got, "CloseIdle sent %d idle closes to a probe-held slot, want 0", got)
	}
	{
		live := sch.priority.liveCount.Load()
		require.Equal(t, int32(1), live, "CloseIdle shrank a probe-held slot: liveCount=%d", live)
	}

	// 健康循环的退化退役必须被探针位挡住。
	applySchedEventsForTest(lc.retire(0, slot, oldGen, slot.connSeq.Load()))
	require.False(t, sch.priority.liveCount.Load() != 1 || slot.generation() != oldGen, "retire removed/replaced a probe-held slot")
	{
		got := oldPool.closed.Load()
		require.Zero(t, got, "retire closed the probe-held generation %d times, want 0", got)
	}

	// 挂起空闲回收同样必须跳过。
	lc.idleTimeout = time.Minute
	slot.idleSince.Store(time.Now().Add(-2 * time.Minute).UnixNano())
	{
		_, n := lc.retireIdlePastH2Timeout(time.Now())
		require.Equal(t, 0, n, "suspend idle sweep retired %d probe-held slots, want 0", n)
	}
	require.Same(t, oldGen, slot.generation(), "suspend idle sweep replaced the probe-held generation")

	// 槽位饱和时探针也不能触发扩容/增长统计。
	stats.ResetCounters()
	t.Cleanup(stats.ResetCounters)
	slot.probeActive.Store(0)
	slot.active.Store(4)
	liveBefore := sch.priority.liveCount.Load()
	probe := acquireProbeSlot(sch, true)
	probe.releaseProbe()
	require.Equal(t, liveBefore, sch.priority.liveCount.Load(), "probe Acquire grew the pool")
	snap := stats.Collect()
	require.False(t, snap.PriorityFallback != 0 || snap.SlotGrownPriority != 0 || snap.TierDegradedScheduled != 0 ||
		snap.TierRetiringSkipped != 0, "probe Acquire recorded business scheduling stats: %+v", snap.DispatchStats)

	// 释放后退役路径恢复：槽位被移除、换代并关掉旧池。
	slot.active.Store(0)
	slot.probeActive.Store(1)
	slot.releaseProbe()
	applySchedEventsForTest(lc.retire(0, slot, oldGen, slot.connSeq.Load()))
	require.Zero(t, sch.priority.liveCount.Load(), "liveCount = %d after releasing the probe and retiring, want 0", sch.priority.liveCount.Load())
	require.NotSame(t, oldGen, slot.generation(), "retire after probe release must advance the generation")
	waitFor(t, "degraded slot pool closed", func() bool { return oldPool.closed.Load() == 1 })
	{
		got := oldPool.closed.Load()
		require.Equal(t, int32(1), got, "old pool closed %d times after retire, want 1", got)
	}
}

// h3：探针不触发拥挤生长/生长统计，且在飞探针阻止到期槽位被原地轮换或缩掉。
func TestH3ProbeIsolatedAndProtectsSlot(t *testing.T) {
	sched, f := newH3Fixture(t, 1)
	setPoolAlive(sched.slots[0], true)
	setPoolAlive(sched.slots[1], true)

	stats.ResetCounters()
	t.Cleanup(stats.ResetCounters)

	first := acquireProbeSlot(sched, true)
	require.Same(t, sched.slots[0], first, "the first probe must land on the only live slot")
	require.False(t, first.active.Load() != 0 || first.probeActive.Load() != 1, "probe counters: active=%d probe=%d, want 0/1", first.active.Load(), first.probeActive.Load())
	require.Equal(t, 1, sched.live, "live slots = %d after a probe, want 1 (no growth)", sched.live)
	// 业务流进来时探针不参与拥挤判定：active 从 0 起算，不会因此生长第二个槽位。
	biz := acquireSlot(sched, false)
	sched.mu.Lock()
	live := sched.live
	sched.mu.Unlock()
	require.Equal(t, 1, live, "live slots = %d after one business stream plus probe, want 1 (no crowding)", live)
	biz.releaseStream()

	// 探针在飞时，到期槽位不能被 drainLocked 原地轮换。
	oldGen := first.generation()
	oldPool := f.pool(0)
	sched.mu.Lock()
	first.expiring.Store(true)
	retired := sched.drainLocked()
	sched.mu.Unlock()
	require.Empty(t, retired, "drainLocked returned retiring generations for a probe-held slot")
	require.False(t, first.generation() != oldGen || !first.expiring.Load(), "drainLocked rotated a probe-held expiring slot")
	{
		got := oldPool.closes.Load()
		require.Zero(t, got, "probe-held expiring pool closed %d times, want 0", got)
	}
	first.releaseProbe()
	// 释放后下一次 drain 完成原地轮换。
	sched.mu.Lock()
	retired = sched.drainLocked()
	sched.mu.Unlock()
	applySchedEventsForTest(retired)
	require.NotSame(t, oldGen, first.generation(), "expiring slot must rotate in place once the probe released it")
	waitFor(t, "rotated pool closed", func() bool { return oldPool.closes.Load() == 1 })
	{
		got := oldPool.closes.Load()
		require.Equal(t, int32(1), got, "expiring pool closed %d times after probe release, want 1", got)
	}

	// CloseIdle 不关闭也不缩掉探针占用的槽位。
	stats.ResetCounters()
	sched2, f2 := newH3Fixture(t, 1)
	setPoolAlive(sched2.slots[0], true)
	setPoolAlive(sched2.slots[1], true)
	s1 := acquireSlot(sched2, false)
	s2 := acquireSlot(sched2, false)
	require.Equal(t, 2, sched2.live, "live slots = %d, want 2 after crowding", sched2.live)
	s1.releaseStream()
	s2.releaseStream()
	held := acquireProbeSlot(sched2, false)
	require.Same(t, sched2.slots[0], held, "probe landed on slot %p, want slot0 %p", held, sched2.slots[0])
	closeIdleSched(sched2)
	require.False(t, sched2.live != 1 || sched2.slots[0] != held, "CloseIdle dropped a probe-held slot: live=%d, slot0=%p", sched2.live, sched2.slots[0])
	{
		got := f2.pool(0).idleCloses.Load()
		require.Zero(t, got, "CloseIdle sent %d idle closes to the probe-held slot, want 0", got)
	}
	{
		got := f2.pool(1).idleCloses.Load()
		require.Zero(t, got, "CloseIdle sent %d void idle closes to the other idle slot, want 0", got)
	}
	waitFor(t, "other idle slot's generation closed by owner", func() bool { return f2.pool(1).closes.Load() == 1 })
	require.Equal(t, int32(1), held.probeActive.Load(), "probeActive = %d after CloseIdle, want 1", held.probeActive.Load())
	held.releaseProbe()
}
