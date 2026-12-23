package connpool

import (
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport/diag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// h3SpyPool 记录关闭次数，并让测试控制"这一代还有没有可用的连接"。
type h3SpyPool struct {
	closes     atomic.Int32
	idleCloses atomic.Int32
	alive      atomic.Bool
	// cc/hasCC 让测试控制这个池上报的拥塞快照。
	cc    diag.CongestionStats
	hasCC bool
}

func (p *h3SpyPool) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("h3SpyPool: unused")
}
func (p *h3SpyPool) CloseIdleConnections()      { p.idleCloses.Add(1) }
func (p *h3SpyPool) RetireNewDials()            {}
func (p *h3SpyPool) Close() error               { p.closes.Add(1); return nil }
func (p *h3SpyPool) ConnAlive() bool            { return p.alive.Load() }
func (p *h3SpyPool) ResolveConn(net.Conn) *Conn { return nil }
func (p *h3SpyPool) SameGenerationRedial() bool { return true }
func (p *h3SpyPool) CongestionStats() (diag.CongestionStats, bool) {
	return p.cc, p.hasCC
}

type h3SpyFactory struct {
	mu    sync.Mutex
	pools []*h3SpyPool
	cc    *diag.CongestionStats
}

// setCongestion 让这一代及之后创建的池上报这份快照。
func (f *h3SpyFactory) setCongestion(cs *diag.CongestionStats) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cc = cs
	for _, p := range f.pools {
		p.cc, p.hasCC = *cs, true
	}
}

func (f *h3SpyFactory) NewPool(Gen) Pool {
	p := &h3SpyPool{}
	f.mu.Lock()
	if f.cc != nil {
		p.cc, p.hasCC = *f.cc, true
	}
	f.pools = append(f.pools, p)
	f.mu.Unlock()
	return p
}

func (f *h3SpyFactory) pool(i int) *h3SpyPool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pools[i]
}

func (f *h3SpyFactory) closed() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	var n int32
	for _, p := range f.pools {
		n += p.closes.Load()
	}
	return int(n)
}

func newH3Fixture(t *testing.T, crowdAt int32) (*h3Scheduler, *h3SpyFactory) {
	t.Helper()
	return newH3FixtureWithProbe(t, crowdAt, true)
}

// newH3FixtureWithProbe 的 canReverify 模拟"引擎是否配置了探测令牌"。
func newH3FixtureWithProbe(t *testing.T, crowdAt int32, canReverify bool) (*h3Scheduler, *h3SpyFactory) {
	t.Helper()
	f := &h3SpyFactory{}
	slots := newSlots(f, config.Timeouts{Base: time.Second}.Normalize(), h3MaxSlots)
	return newH3Scheduler(slots, crowdAt, rotator{
		connLifetime: time.Minute,
		connMaxBytes: config.HTTP3ConnMaxBytes,
	}, canReverify), f
}

func expireNow(s *transportSlot) {
	s.resetRotation()
	s.expireAt.Store(time.Now().Add(-time.Second).UnixNano())
}

// 冷启动只有一个槽位：第二条连接只在拥挤或轮换时才拨。
func TestH3ColdStartSingleSlot(t *testing.T) {
	sched, _ := newH3Fixture(t, 4)

	slot := acquireSlot(sched, true)
	defer slot.releaseStream()

	require.Equal(t, 1, sched.live, "live slots = %d, want 1", sched.live)
	require.Same(t, sched.slots[0], slot, "the first stream must land on the only slot")
	{
		got := sched.Snapshot().Pools[0].Live
		assert.Equal(t, 1, got, "stats live = %d, want 1", got)
	}
}

// h3 不区分 priority/bulk：两类流落同一条连接。
func TestH3NoPriorityBulkSplit(t *testing.T) {
	sched, _ := newH3Fixture(t, 8)

	interactive := acquireSlot(sched, true)
	bulk := acquireSlot(sched, false)
	defer interactive.releaseStream()
	defer bulk.releaseStream()

	require.Same(t, bulk, interactive, "h3 must not split streams by priority")
}

// 在飞流吃满基准时才为容量生长第二个槽位。
func TestH3GrowOnCrowding(t *testing.T) {
	sched, _ := newH3Fixture(t, 2)

	first := acquireSlot(sched, false)
	second := acquireSlot(sched, false)
	require.Equal(t, 1, sched.live, "live slots = %d below the baseline, want 1", sched.live)

	third := acquireSlot(sched, false)
	require.Equal(t, 2, sched.live, "live slots = %d when crowded, want 2", sched.live)
	require.NotSame(t, first, third, "the crowded stream must land on the fresh slot")
	require.NotSame(t, second, third, "the crowded stream must land on the fresh slot")

	fourth := acquireSlot(sched, false)
	require.Equal(t, h3MaxSlots, sched.live, "live slots = %d, want the cap %d", sched.live, h3MaxSlots)
	assert.LessOrEqual(t, fourth.active.Load(), int32(2), "streams piled on one slot: active = %d", fourth.active.Load())
}

// 到期后标记 expiring 并生长替身：新流绕开老槽位，老槽位才能在排空后被移除。
func TestH3RotationGrowsSuccessor(t *testing.T) {
	sched, _ := newH3Fixture(t, 8)
	first := sched.slots[0]
	setPoolAlive(sched.slots[0], true)
	expireNow(first)

	tickSched(sched, time.Now(), time.Second)

	require.True(t, first.expiring.Load(), "a slot past its lifetime must be marked expiring")
	require.Equal(t, 2, sched.live, "live slots = %d after rotation, want a successor", sched.live)

	slot := acquireSlot(sched, true)
	defer slot.releaseStream()
	require.NotSame(t, first, slot, "new streams must avoid the expiring slot")
}

// 至多一个槽位处于 expiring：前一个还在排空时，本轮推迟轮换。
func TestH3OneExpiringAtMost(t *testing.T) {
	sched, _ := newH3Fixture(t, 8)
	first := sched.slots[0]
	setPoolAlive(sched.slots[0], true)
	setPoolAlive(sched.slots[1], true)

	// 先让槽位上有在飞流，否则到期槽位会被下一个 tick 立刻排空。
	busy := acquireSlot(sched, true)
	defer busy.releaseStream()
	expireNow(first)
	tickSched(sched, time.Now(), time.Second)
	require.False(t, !first.expiring.Load() || sched.live != 2, "rotation did not happen: expiring=%v live=%d", first.expiring.Load(), sched.live)

	second := sched.slots[1]
	expireNow(second)
	tickSched(sched, time.Now(), time.Second)

	require.False(t, second.expiring.Load(), "a second slot must not expire while the predecessor is still draining")
	require.Equal(t, 2, sched.live, "live slots = %d, want the cap", sched.live)
}

// 排空后的到期槽位被移除，并把它那一代的池关掉（含 UDP socket）。
func TestH3DrainedSlotIsRemovedAndPoolClosed(t *testing.T) {
	sched, f := newH3Fixture(t, 8)
	setPoolAlive(sched.slots[0], true)
	expireNow(sched.slots[0])
	tickSched(sched, time.Now(), time.Second)
	require.Equal(t, 2, sched.live, "live slots = %d, want 2", sched.live)

	before := f.closed()
	// 老槽位没有在飞流：下一个 tick 排空并回收它的池。
	tickSched(sched, time.Now(), time.Second)

	require.Equal(t, 1, sched.live, "live slots = %d after the drain, want 1", sched.live)
	waitFor(t, "drained pool closed", func() bool { return f.closed()-before == 1 })
	{
		got := f.closed() - before
		assert.Equal(t, 1, got, "closed pools = %d, want exactly the retired generation", got)
	}
}

// 容量回落后，多余的空闲槽位由 CloseIdle 收回。
func TestH3CloseIdleDropsIdleCapacitySlot(t *testing.T) {
	sched, _ := newH3Fixture(t, 1)

	busy := acquireSlot(sched, false)
	extra := acquireSlot(sched, false)
	require.Equal(t, 2, sched.live, "live slots = %d, want 2", sched.live)
	busy.releaseStream()
	extra.releaseStream()

	closeIdleSched(sched)

	require.Equal(t, 1, sched.live, "live slots = %d after close idle, want 1", sched.live)
}

// 空闲回收不碰承载在飞流的槽位：h3 只认响应头回来就判空闲，会连整条连接一起关掉。
func TestH3CloseIdleSkipsActiveSlot(t *testing.T) {
	sched, f := newH3Fixture(t, 8)
	slot := acquireSlot(sched, true)
	defer slot.releaseStream()

	closeIdleSched(sched)

	require.Equal(t, 1, sched.live, "live slots = %d, want 1", sched.live)
	{
		got := f.pool(0).idleCloses.Load()
		assert.Zero(t, got, "CloseIdleConnections calls on an active slot = %d, want 0", got)
	}
}

// 轮换时钟只能按池的存活信号起算：h3 观测不到连接身份，没有 RegisterConn 这条写入路径。
func TestH3RotationFromPoolLiveness(t *testing.T) {
	sched, _ := newH3Fixture(t, 8)
	base := time.Now()
	setPoolAlive(sched.slots[0], true)

	tickSched(sched, base, time.Second)
	require.NotZero(t, sched.slots[0].expireAt.Load(), "a live pool must start the rotation clock on its own")

	// 抖动最多 +30%：推进到 2 倍生命周期就一定到期。
	tickSched(sched, base.Add(2*time.Minute), time.Second)
	require.True(t, sched.slots[0].expiring.Load(), "a slot past its lifetime must be marked expiring")
	require.Equal(t, 2, sched.live, "live slots = %d after rotation, want a successor", sched.live)
}

// 字节预算与时间预算互补：重度传输的连接不必等到时间到期，就能把新流引到继任槽位。
func TestH3ByteBudgetTriggersRotation(t *testing.T) {
	sched, _ := newH3Fixture(t, 8)
	setPoolAlive(sched.slots[0], true)
	sched.Tick(time.Now(), time.Second) // 起算时钟，同时清空字节 epoch

	sched.slots[0].connBytes.Store(config.HTTP3ConnMaxBytes)
	tickSched(sched, time.Now(), time.Second)

	require.True(t, sched.slots[0].expiring.Load(), "a connection past the byte budget must be marked expiring")
	require.Equal(t, 2, sched.live, "live slots = %d, want a successor", sched.live)
}

// 两个预算共用一个 epoch：起算轮换时钟时清掉旧连接累计的字节数。
func TestH3ArmingClockResetsByteEpoch(t *testing.T) {
	sched, _ := newH3Fixture(t, 8)
	setPoolAlive(sched.slots[0], true)
	sched.slots[0].connBytes.Store(128 << 20)

	tickSched(sched, time.Now(), time.Second)

	{
		got := sched.slots[0].connBytes.Load()
		require.Zero(t, got, "byte epoch = %d after arming the clock, want 0", got)
	}
	require.NotZero(t, sched.slots[0].expireAt.Load(), "the rotation clock must be armed")
	require.False(t, sched.slots[0].expiring.Load(), "128 MiB is below the budget: the slot must not expire")
}

// 轮换时钟必须存在：字节 epoch 与它共用起算点，没有时间预算就没有 epoch 可对齐。
func TestH3SchedulerRequiresPositiveLifetime(t *testing.T) {
	defer func() {
		require.NotNil(t, recover(), "a zero conn lifetime must be rejected at construction")
	}()
	f := &h3SpyFactory{}
	slots := newSlots(f, config.Timeouts{Base: time.Second}.Normalize(), h3MaxSlots)
	newH3Scheduler(slots, 8, rotator{connMaxBytes: config.HTTP3ConnMaxBytes}, true)
}

// 连接被空闲回收后重新拨号：新连接重新起算，不继承旧连接的截止时间。
func TestH3ReconnectRestartsClock(t *testing.T) {
	sched, _ := newH3Fixture(t, 8)
	base := time.Now()
	setPoolAlive(sched.slots[0], true)
	sched.Tick(base, time.Second) // 起算时钟

	setPoolAlive(sched.slots[0], false)          // 空闲回收：连接没了
	sched.Tick(base.Add(time.Hour), time.Second) // 时钟作废，不算轮换
	require.False(t, sched.slots[0].expiring.Load(), "a closed connection must not expire the slot")
	{
		got := sched.slots[0].expireAt.Load()
		require.Zero(t, got, "stale deadline after the connection went away: %d", got)
	}

	setPoolAlive(sched.slots[0], true) // 重拨成功
	tickSched(sched, base.Add(time.Hour), time.Second)
	{
		got := sched.slots[0].expireAt.Load()
		require.Greater(t, got, base.Add(time.Hour).UnixNano(), "the redialed connection must restart the rotation clock, got %d", got)
	}
}

// 没拨通的槽位不起算轮换时钟：否则一条还没建起来的连接会被反复"换掉"。
func TestH3NoRotationWithoutConn(t *testing.T) {
	sched, _ := newH3Fixture(t, 8)
	base := time.Now()

	tickSched(sched, base, time.Second)
	tickSched(sched, base.Add(time.Hour), time.Second)

	require.False(t, sched.slots[0].expiring.Load(), "a slot without a connection must not expire")
	require.Equal(t, 1, sched.live, "live slots = %d, want 1", sched.live)
}

// 没有探测令牌时不得按嫌疑标记槽位：没有复核手段的嫌疑等于按嫌疑判死。
func TestH3SuspendRequiresProbeToken(t *testing.T) {
	sched, _ := newH3FixtureWithProbe(t, 8, false)
	setPoolAlive(sched.slots[0], true)

	sched.OnSuspend(time.Now())

	require.False(t, sched.slots[0].reverify.Load(), "a slot must not be armed without any way to reverify")
}

// 排空期间不能收回承接方：否则到期槽位无处可去，新流会被迫回到它上面。
func TestH3CloseIdleKeepsSuccessorWhileDraining(t *testing.T) {
	sched, _ := newH3Fixture(t, 8)
	setPoolAlive(sched.slots[0], true)
	busy := acquireSlot(sched, true)
	defer busy.releaseStream()
	expireNow(sched.slots[0])
	tickSched(sched, time.Now(), time.Second)
	require.Equal(t, 2, sched.live, "live slots = %d, want 2", sched.live)

	closeIdleSched(sched)

	require.Equal(t, 2, sched.live, "live slots = %d, want the successor kept during the drain", sched.live)
}

// 只有一个槽位到期时不能把它移出活跃区间：原地换代，开流永远有落点。
func TestH3OnlySlotRotatesInPlace(t *testing.T) {
	sched, f := newH3Fixture(t, 8)
	sched.live = 1
	first := sched.slots[0]
	first.expiring.Store(true)

	before := f.closed()
	applySchedEventsForTest(sched.drainLocked())

	require.Equal(t, 1, sched.live, "live slots = %d after draining the only slot, want 1", sched.live)
	assert.False(t, first.expiring.Load(), "the slot must leave expiring once rotated in place")
	waitFor(t, "in-place rotated pool closed", func() bool { return f.closed()-before == 1 })
	{
		got := f.closed() - before
		assert.Equal(t, 1, got, "closed pools = %d, want 1", got)
	}
	{
		slot := acquireSlot(sched, true)
		require.NotNil(t, slot, "acquire must never fail")
	}
}

// Stats 的 Conns 是实际连接数，不是槽位数。
func TestH3StatsConns(t *testing.T) {
	sched, _ := newH3Fixture(t, 8)

	{
		got := sched.Snapshot().Pools[0].Conns
		require.Equal(t, 0, got, "conns without a dial = %d, want 0", got)
	}
	setPoolAlive(sched.slots[0], true)
	snap := sched.Snapshot()
	require.Len(t, snap.Pools, 1, "h3 must report exactly one neutral pool: %+v", snap.Pools)
	p := snap.Pools[0]
	require.False(t, p.Name != "primary" || p.Conns != 1 || p.Live != 1, "stats = %+v, want primary conns 1 live 1", p)
}

// h3 的逐槽位状态既要进调度器的 Priority 视图，也要以 h3_conns_status 暴露；
// auto 的 failover 汇总依赖后者，不能只留下连接计数。
func TestH3StatsReportsSlotStatus(t *testing.T) {
	sched, _ := newH3Fixture(t, 8)
	setPoolAlive(sched.slots[0], true)
	slot := acquireSlot(sched, true)
	defer slot.releaseStream()

	ts := (&poolTransport{protocol: config.ProtocolH3, sched: sched}).Stats()
	const want = "[0:1:active]"
	require.Equal(t, want, ts.H3ConnsStatus, "h3 slot status = %q, want %q", ts.H3ConnsStatus, want)
	require.Equal(t, want, ts.PriorityConnsStatus, "priority alias = %q, want %q", ts.PriorityConnsStatus, want)
	require.False(t, ts.H3Conns != 1 || ts.H3ActiveStreams != 1, "h3 counts = conns %d active %d, want 1/1", ts.H3Conns, ts.H3ActiveStreams)
}
