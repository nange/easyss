package connpool

import (
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/stretchr/testify/require"
)

// 逻辑时钟只调度测试事件（租约到期与强制关闭时刻），不驱动生产代码：租约的领取、
// 释放与退役仍由真实调用触发。closer 在 closeAt 之前不会封存槽位，所以 closeAt 前的
// 关闭全部来自租约归零或零租约退役的正常路径。
type virtualClock struct {
	mu      sync.Mutex
	cond    *sync.Cond
	now     int64
	closeAt int64
}

func newVirtualClock(closeAt int64) *virtualClock {
	c := &virtualClock{closeAt: closeAt}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func (c *virtualClock) Now() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance 把逻辑时间推进 delta 个 tick，但不超过 closeAt：closeAt 时的租约持有情况
// 由随机历史决定，不会被先醒来的 worker 无限推后。
func (c *virtualClock) Advance(delta int64) int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	next := min(c.now+delta, c.closeAt)
	if next > c.now {
		c.now = next
		c.cond.Broadcast()
	}
	return c.now
}

func (c *virtualClock) WaitUntil(target int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.now < target {
		c.cond.Wait()
	}
}

// lifecycleModel 收集跨 worker 共享的模型状态。retired 记录已观察到不再发放租约的代
// （退役、关闭或槽位已封存），并附带观察顺序号，用来区分“领取前已退役”和“领取后才退役”。
type lifecycleModel struct {
	seed uint64

	mu          sync.Mutex
	order       uint64
	retired     map[*slotTransport]uint64
	retiredList []*slotTransport
	errs        []string

	acquireAttempts    atomic.Int64
	acquireNil         atomic.Int64
	leaseProbesRetired atomic.Int64
	leaseProbesHeld    atomic.Int64
	retireAttempts     atomic.Int64
	retireTrue         atomic.Int64
	releaseCalls       atomic.Int64
	postCloseAcquires  atomic.Int64
}

func newLifecycleModel(seed uint64) *lifecycleModel {
	return &lifecycleModel{seed: seed, retired: make(map[*slotTransport]uint64)}
}

func (m *lifecycleModel) fail(worker int, op, format string, args ...any) {
	msg := fmt.Sprintf("seed=%d worker=%d op=%s: %s", m.seed, worker, op, fmt.Sprintf(format, args...))
	m.mu.Lock()
	if len(m.errs) < 32 {
		m.errs = append(m.errs, msg)
	}
	m.mu.Unlock()
}

func (m *lifecycleModel) failures() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.errs...)
}

// beginOp 取一个顺序号，用来判断“观察到退役”是否发生在某次领取租约之前。
func (m *lifecycleModel) beginOp() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.order++
	return m.order
}

func (m *lifecycleModel) markRetired(gen *slotTransport) {
	if gen == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.retired[gen]; ok {
		return
	}
	m.order++
	m.retired[gen] = m.order
	m.retiredList = append(m.retiredList, gen)
}

func (m *lifecycleModel) retiredBefore(gen *slotTransport, op uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	at, ok := m.retired[gen]
	return ok && at < op
}

func (m *lifecycleModel) randomRetired(r *rand.Rand) *slotTransport {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.retiredList) == 0 {
		return nil
	}
	return m.retiredList[r.IntN(len(m.retiredList))]
}

func (m *lifecycleModel) retiredGens() []*slotTransport {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]*slotTransport(nil), m.retiredList...)
}

// observe 在 genMu 下读取代的真实状态：已退役、已关闭或槽位已封存的代不会再发租约，
// 记入 retired 供后续领取尝试校验。
func (m *lifecycleModel) observe(gen *slotTransport) {
	if gen == nil || gen.slot == nil {
		return
	}
	s := gen.slot
	s.genMu.Lock()
	dead := s.sealed || s.gen.Load() != gen || gen.state >= genRetiring
	s.genMu.Unlock()
	if dead {
		m.markRetired(gen)
	}
}

// modelPool 是绑定到某一代的假池。Close 在槽位 genMu 下读取封存标志与租约数，使
// “带租约关闭只允许发生在 sealAll 之后”的判定与租约、封存变更原子可见。
type modelPool struct {
	gen   *slotTransport
	slot  *transportSlot
	clock *virtualClock
	model *lifecycleModel

	closes      atomic.Int32
	retireCalls atomic.Int32
	idleCalls   atomic.Int32
	alive       atomic.Bool
	closed      chan struct{}

	mu           sync.Mutex
	closedAt     int64
	closedSealed bool
	closedLeases int
}

type modelPoolSnapshot struct {
	closedAt int64
	sealed   bool
	leases   int
}

func newModelPool(gen *slotTransport, clock *virtualClock, model *lifecycleModel) *modelPool {
	p := &modelPool{
		gen:    gen,
		clock:  clock,
		model:  model,
		closed: make(chan struct{}),
	}
	if gen != nil {
		p.slot = gen.slot
	}
	p.alive.Store(true)
	return p
}

func (p *modelPool) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, http.ErrNotSupported
}

func (p *modelPool) RetireNewDials() {
	if n := p.retireCalls.Add(1); n > 1 {
		p.model.fail(-1, "pool.RetireNewDials", "gen=%p called %d times", p.gen, n)
	}
}

func (p *modelPool) CloseIdleConnections() {
	p.idleCalls.Add(1)
}

func (p *modelPool) ConnAlive() bool {
	return p.alive.Load()
}

func (p *modelPool) ResolveConn(net.Conn) *Conn { return nil }

func (p *modelPool) SameGenerationRedial() bool {
	return false
}

func (p *modelPool) Close() error {
	n := p.closes.Add(1)
	if p.gen == nil || p.slot == nil {
		p.model.fail(-1, "pool.Close", "detached pool closed %d times", n)
		return nil
	}
	s := p.slot
	// 与 sealAll、租约变更共用 genMu：这里看到的是同一时刻的封存标志与租约数。
	s.genMu.Lock()
	sealed := s.sealed
	leases := p.gen.leases
	s.genMu.Unlock()
	now := p.clock.Now()
	switch {
	case n > 1:
		p.model.fail(-1, "pool.Close", "gen=%p closed %d times", p.gen, n)
	case leases > 0 && !sealed:
		p.model.fail(-1, "pool.Close", "gen=%p closed with %d live leases before sealAll", p.gen, leases)
	}
	if n == 1 {
		p.mu.Lock()
		p.closedAt = now
		p.closedSealed = sealed
		p.closedLeases = leases
		p.mu.Unlock()
		p.alive.Store(false)
		close(p.closed)
	}
	return nil
}

func (p *modelPool) snapshot() modelPoolSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	return modelPoolSnapshot{
		closedAt: p.closedAt,
		sealed:   p.closedSealed,
		leases:   p.closedLeases,
	}
}

// modelFactory 为槽位的每一代造一个绑定该代的假池，并记录全部 pool/gen 供最终检查。
type modelFactory struct {
	clock *virtualClock
	model *lifecycleModel

	mu    sync.Mutex
	pools []*modelPool
	gens  []*slotTransport
}

func (f *modelFactory) NewPool(g Gen) Pool {
	gen, ok := g.(*slotTransport)
	if !ok || gen == nil {
		f.model.fail(-1, "factory.NewPool", "unexpected Gen %T", g)
		return newModelPool(nil, f.clock, f.model)
	}
	p := newModelPool(gen, f.clock, f.model)
	f.mu.Lock()
	f.pools = append(f.pools, p)
	f.gens = append(f.gens, gen)
	f.mu.Unlock()
	return p
}

func (f *modelFactory) snapshot() ([]*modelPool, []*slotTransport) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*modelPool(nil), f.pools...), append([]*slotTransport(nil), f.gens...)
}

func (f *modelFactory) poolCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.pools)
}

// newModelSlot 复用生产构造器：每代一个自己的假池，换代走真实工厂路径。
func newModelSlot(f *modelFactory) *transportSlot {
	return newSlot(f, config.NewTimeouts(time.Second))
}

func slotSealed(s *transportSlot) bool {
	s.genMu.Lock()
	defer s.genMu.Unlock()
	return s.sealed
}

func slotOwnedGenCount(s *transportSlot) int {
	s.genMu.Lock()
	defer s.genMu.Unlock()
	return len(s.gens)
}

func slotGenSnapshot(s *transportSlot, gen *slotTransport) (genState, int) {
	s.genMu.Lock()
	defer s.genMu.Unlock()
	return gen.state, gen.leases
}

// waitGenClosed 等 runClose 发布完成（含从 slot.gens 摘除）。超时只是死锁兜底，
// 正常路径由 closeDone 通道唤醒。
func waitGenClosed(t *testing.T, s *transportSlot, gen *slotTransport) {
	t.Helper()
	s.genMu.Lock()
	state := gen.state
	done := gen.closeDone
	s.genMu.Unlock()
	if state == genClosed {
		return
	}
	require.NotNil(t, done, "generation %p has no closeDone channel (state=%d)", gen, state)
	select {
	case <-done:
	case <-time.After(lifecycleWaitTimeout):
		require.Failf(t, "timed out waiting for generation to close", "generation %p", gen)
	}
}

// warmNormalDrain 在随机阶段前确定性地走一遍“租约归零 -> 异步关闭”的正常路径：
// 带租约退役不关池，释放最后一个租约才关，并等 runClose 完成。
func warmNormalDrain(t *testing.T, slot *transportSlot, model *lifecycleModel) *modelPool {
	t.Helper()
	gen := slot.acquireGeneration()
	require.NotNil(t, gen, "warm-up: acquireGeneration returned nil before sealAll")
	pool, ok := gen.pool.(*modelPool)
	require.True(t, ok, "warm-up: generation pool type = %T, want *modelPool", gen.pool)
	require.True(t, slot.retireConnForRetry(gen), "warm-up: retireConnForRetry(current) = false, want true")
	model.markRetired(gen)
	{
		got := pool.closes.Load()
		require.Zero(t, got, "warm-up: retired leased pool closed %d times before lease release, want 0", got)
	}
	slot.releaseLease(gen)
	waitGenClosed(t, slot, gen)
	{
		got := pool.closes.Load()
		require.Equal(t, int32(1), got, "warm-up: pool closed %d times after last lease release, want 1", got)
	}
	snap := pool.snapshot()
	require.False(t, snap.sealed || snap.leases != 0 || snap.closedAt != 0, "warm-up: normal close snapshot = %+v, want unsealed with zero leases", snap)
	return pool
}

const (
	lifecycleWorkers     = 6
	lifecycleMaxHeld     = 4
	lifecycleCloseAt     = 600
	lifecycleMaxStep     = 5
	lifecycleLeaseTTL    = 40
	lifecycleIterBudget  = 200000
	lifecycleWaitTimeout = 20 * time.Second
)

// 固定种子表，可复现地覆盖 32 组随机交错。
var lifecycleModelSeeds = []uint64{
	1, 2, 3, 5, 8, 13, 21, 34,
	55, 89, 144, 233, 377, 610, 987, 1597,
	2584, 4181, 6765, 10946, 17711, 28657, 46368, 75025,
	121393, 196418, 317811, 514229, 832040, 1346269, 2178309, 3524578,
}

type forceResult struct {
	closedGens int
	err        error
}

// forceSlotClose 复刻 Transport.Close 的封存顺序：sealAll 返回全部未关闭代后逐个
// closeGen，由 closeGen 等待并发已开始的异步关闭完成。
func forceSlotClose(slot *transportSlot, done *atomic.Bool) forceResult {
	gens := slot.sealAll()
	res := forceResult{closedGens: len(gens)}
	for _, gen := range gens {
		if err := slot.closeGen(gen); err != nil && res.err == nil {
			res.err = err
		}
	}
	done.Store(true)
	return res
}

func TestSlotLifecycleModel(t *testing.T) {
	for _, seed := range lifecycleModelSeeds {
		t.Run(fmt.Sprintf("seed_%d", seed), func(t *testing.T) {
			runLifecycleModelSeed(t, seed)
		})
	}
}

func runLifecycleModelSeed(t *testing.T, seed uint64) {
	t.Helper()
	clock := newVirtualClock(lifecycleCloseAt)
	model := newLifecycleModel(seed)
	factory := &modelFactory{clock: clock, model: model}
	slot := newModelSlot(factory)

	warmNormalDrain(t, slot, model)

	// pinned 租约所在的代在随机阶段开始前就退役：它不会再发新租约，也不会因租约归零
	// 被正常关闭，只能由 closeAt 的封存强制关闭打断。
	pinned := slot.acquireGeneration()
	require.NotNil(t, pinned, "acquireGeneration returned nil before sealAll")
	pinnedPool, ok := pinned.pool.(*modelPool)
	require.True(t, ok, "pinned generation pool type = %T, want *modelPool", pinned.pool)
	require.True(t, slot.retireConnForRetry(pinned), "retireConnForRetry(pinned generation) = false, want true")
	model.markRetired(pinned)
	{
		got := pinnedPool.closes.Load()
		require.Zero(t, got, "pinned retired pool closed %d times while its lease is held, want 0", got)
	}
	baselinePools := factory.poolCount()

	var forceDone atomic.Bool
	forceCh := make(chan forceResult, 1)
	go func() {
		clock.WaitUntil(lifecycleCloseAt)
		forceCh <- forceSlotClose(slot, &forceDone)
	}()

	var wg sync.WaitGroup
	wg.Add(lifecycleWorkers)
	for id := range lifecycleWorkers {
		go func() {
			defer wg.Done()
			runLifecycleWorker(id, seed, slot, model, clock, &forceDone)
		}()
	}

	var res forceResult
	select {
	case res = <-forceCh:
	case <-time.After(lifecycleWaitTimeout):
		require.Fail(t, "timed out waiting for force close")
	}
	workersDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(workersDone)
	}()
	select {
	case <-workersDone:
	case <-time.After(lifecycleWaitTimeout):
		require.Fail(t, "timed out waiting for workers to converge after force close")
	}
	require.NoError(t, res.err, "closeGen returned error: %v", res.err)
	require.GreaterOrEqual(t, res.closedGens, 1, "sealAll returned no generations at closeAt")

	// 强制关闭返回后的迟到释放：租约计数归零，但不得再触发一次关闭。
	slot.releaseLease(pinned)
	model.releaseCalls.Add(1)
	{
		state, leases := slotGenSnapshot(slot, pinned)
		require.False(t, state != genClosed || leases != 0, "pinned generation after late release = state %d leases %d, want closed/0", state, leases)
	}

	checkLifecycleSeed(t, model, factory, slot, pinned, pinnedPool, res, baselinePools)
}

func runLifecycleWorker(id int, seed uint64, slot *transportSlot, model *lifecycleModel, clock *virtualClock, forceDone *atomic.Bool) {
	r := rand.New(rand.NewPCG(seed, uint64(id)+1))
	type lease struct {
		gen      *slotTransport
		expireAt int64
	}
	var held []lease
	release := func(i int) {
		l := held[i]
		held = append(held[:i], held[i+1:]...)
		slot.releaseLease(l.gen)
		model.releaseCalls.Add(1)
	}
	for iter := 0; ; iter++ {
		if forceDone.Load() {
			break
		}
		if iter >= lifecycleIterBudget {
			model.fail(id, "loop", "exceeded %d iterations before force close finished", lifecycleIterBudget)
			break
		}
		now := clock.Advance(int64(1 + r.IntN(lifecycleMaxStep)))
		for i := 0; i < len(held); {
			if held[i].expireAt <= now {
				release(i)
				continue
			}
			i++
		}
		if len(held) < lifecycleMaxHeld && r.IntN(100) < 60 {
			start := model.beginOp()
			model.acquireAttempts.Add(1)
			gen := slot.acquireGeneration()
			if gen == nil {
				model.acquireNil.Add(1)
				if !slotSealed(slot) {
					model.fail(id, "acquireGeneration", "returned nil before sealAll")
				}
			} else {
				if model.retiredBefore(gen, start) {
					model.fail(id, "acquireGeneration", "returned generation %p retired before the call", gen)
				}
				model.observe(gen)
				held = append(held, lease{gen: gen, expireAt: now + int64(1+r.IntN(lifecycleLeaseTTL))})
			}
		}
		if len(held) > 0 && r.IntN(100) < 25 {
			release(r.IntN(len(held)))
		}
		if r.IntN(100) < 35 {
			var target *slotTransport
			if len(held) > 0 && r.IntN(100) < 65 {
				target = held[r.IntN(len(held))].gen
			} else {
				target = slot.generation()
			}
			if target != nil {
				model.retireAttempts.Add(1)
				if slot.retireConnForRetry(target) {
					model.retireTrue.Add(1)
					model.markRetired(target)
				}
			}
		}
		if r.IntN(100) < 25 {
			if gen := model.randomRetired(r); gen != nil {
				model.leaseProbesRetired.Add(1)
				if slot.acquireGenerationLease(gen) {
					model.fail(id, "acquireGenerationLease(retired)", "granted a lease on generation %p already observed retired", gen)
					slot.releaseLease(gen)
				}
			}
		}
		if len(held) > 0 && r.IntN(100) < 25 {
			i := r.IntN(len(held))
			gen := held[i].gen
			start := model.beginOp()
			alreadyRetired := model.retiredBefore(gen, start)
			model.leaseProbesHeld.Add(1)
			if slot.acquireGenerationLease(gen) {
				if alreadyRetired {
					model.fail(id, "acquireGenerationLease(held)", "granted a lease on generation %p retired before the call", gen)
					slot.releaseLease(gen)
				} else {
					held = append(held, lease{gen: gen, expireAt: now + int64(1+r.IntN(lifecycleLeaseTTL))})
				}
			} else {
				model.markRetired(gen)
			}
		}
		if now >= clock.closeAt {
			runtime.Gosched()
		}
	}
	// 强制关闭返回之后：不得再发租约；迟到释放只把租约计数归零，不再触发关闭。
	model.postCloseAcquires.Add(1)
	if gen := slot.acquireGeneration(); gen != nil {
		model.fail(id, "acquireGeneration(after close)", "returned generation %p after force close returned", gen)
		slot.releaseLease(gen)
	}
	for len(held) > 0 {
		release(0)
	}
}

func checkLifecycleSeed(t *testing.T, model *lifecycleModel, factory *modelFactory, slot *transportSlot, pinned *slotTransport, pinnedPool *modelPool, res forceResult, baselinePools int) {
	t.Helper()
	{
		errs := model.failures()
		require.Empty(t, errs, "lifecycle violations:\n%s", strings.Join(errs, "\n"))
	}
	pools, gens := factory.snapshot()
	require.False(t, len(pools) == 0 || len(pools) != len(gens), "factory recorded %d pools / %d generations, want equal and non-zero", len(pools), len(gens))
	var normalCloses, randomNormalCloses, forcedSealed, forcedWithLease, idleCalls int
	for i, pool := range pools {
		{
			got := pool.closes.Load()
			require.Equal(t, int32(1), got, "seed=%d pool[%d] (gen=%p) Close called %d times, want exactly 1", model.seed, i, pool.gen, got)
		}
		select {
		case <-pool.closed:
		default:
			require.Failf(t, "Close returned but closed channel is not closed", "seed=%d pool[%d]", model.seed, i)
		}
		// RetireNewDials 可能与 Close 并发（先置 dialsRetired 的调用方尚未执行到池方法），
		// 所以只能在 workers 收敛后要求每代恰好调用一次。
		{
			got := pool.retireCalls.Load()
			require.Equal(t, int32(1), got, "seed=%d pool[%d] RetireNewDials called %d times, want exactly 1", model.seed, i, got)
		}
		require.False(t, pool.alive.Load(), "seed=%d pool[%d] still reports ConnAlive after Close", model.seed, i)
		idleCalls += int(pool.idleCalls.Load())
		snap := pool.snapshot()
		require.False(t, snap.leases > 0 && !snap.sealed, "seed=%d pool[%d] closed with %d live leases before sealAll", model.seed, i, snap.leases)
		require.False(t, snap.sealed && snap.closedAt != lifecycleCloseAt, "seed=%d pool[%d] closed after seal at virtual time %d, want closeAt %d", model.seed, i, snap.closedAt, lifecycleCloseAt)
		switch {
		case snap.sealed && snap.leases > 0:
			forcedSealed++
			forcedWithLease++
		case snap.sealed:
			forcedSealed++
		default:
			require.Equal(t, 0, snap.leases, "seed=%d pool[%d] unsealed close observed %d leases, want 0", model.seed, i, snap.leases)
			normalCloses++
			if i >= baselinePools {
				randomNormalCloses++
			}
		}
		state, leases := slotGenSnapshot(slot, gens[i])
		require.False(t, state != genClosed || leases != 0, "seed=%d gen[%d]=%p final state=%d leases=%d, want closed/0", model.seed, i, gens[i], state, leases)
	}
	{
		n := slotOwnedGenCount(slot)
		require.Equal(t, 0, n, "seed=%d slot.gens has %d entries after force close returned, want 0", model.seed, n)
	}
	require.True(t, slotSealed(slot), "seed=%d slot is not sealed after force close", model.seed)
	// sealAll 也会返回池已关闭但 runClose 尚未摘除的代（closeGen 必须等待其完成），
	// 因此 forcedSealed 只能小于等于 closedGens，不能大于。
	require.LessOrEqual(t, forcedSealed, res.closedGens, "seed=%d %d pools closed after seal but sealAll returned only %d generations", model.seed, forcedSealed, res.closedGens)
	require.NotZero(t, forcedWithLease, "seed=%d observed no forced close with live leases", model.seed)
	{
		got := model.postCloseAcquires.Load()
		require.Equal(t, int64(lifecycleWorkers), got, "seed=%d post-close acquire checks = %d, want %d", model.seed, got, lifecycleWorkers)
	}
	pinnedSnap := pinnedPool.snapshot()
	require.False(t, !pinnedSnap.sealed || pinnedSnap.leases == 0, "seed=%d pinned pool close snapshot = %+v, want forced close with the pinned lease live", model.seed, pinnedSnap)
	{
		got := pinnedPool.closes.Load()
		require.Equal(t, int32(1), got, "seed=%d pinned pool Close calls = %d, want 1", model.seed, got)
	}
	retired := model.retiredGens()
	require.NotEmpty(t, retired, "seed=%d no generation was observed retired", model.seed)
	for i, gen := range retired {
		state, leases := slotGenSnapshot(slot, gen)
		require.False(t, state != genClosed || leases != 0, "seed=%d retired gen[%d]=%p after close = state %d leases %d, want closed/0", model.seed, i, gen, state, leases)
	}
	{
		gen := slot.acquireGeneration()
		require.Nil(t, gen, "seed=%d acquireGeneration returned %p after force close", model.seed, gen)
	}
	require.False(t, slot.acquireGenerationLease(pinned), "seed=%d acquireGenerationLease granted a lease on closed generation %p", model.seed, pinned)
	// 随机阶段的正常关闭数只作观测：调度可能让某个 worker 先推满时钟，不能据此判定违规；
	// lease-drain 正常路径由 warmNormalDrain 和确定性边界用例保证。
	t.Logf("seed=%d pools=%d normal=%d(random=%d) forced=%d(inFlightAtSeal=%d) forcedWithLease=%d idleCalls=%d retired=%d acquires=%d(nil=%d) leaseProbes(retired/held)=%d/%d retires=%d(true=%d) releases=%d",
		model.seed, len(pools), normalCloses, randomNormalCloses, forcedSealed, res.closedGens-forcedSealed, forcedWithLease, idleCalls, len(retired),
		model.acquireAttempts.Load(), model.acquireNil.Load(),
		model.leaseProbesRetired.Load(), model.leaseProbesHeld.Load(),
		model.retireAttempts.Load(), model.retireTrue.Load(), model.releaseCalls.Load())
}

// 固定时序边界：带租约退役不关池、重复退役不顶掉当前代、释放最后一个租约才正常关闭；
// 封存后 closeGen 必须等待物理关闭完成，即使还有租约；迟到/重复释放不再关闭。
func TestSlotLifecyclePinnedLeaseBlocksSoftRetireClose(t *testing.T) {
	clock := newVirtualClock(100)
	model := newLifecycleModel(0)
	factory := &modelFactory{clock: clock, model: model}
	slot := newModelSlot(factory)

	gen0 := slot.acquireGeneration()
	require.NotNil(t, gen0, "acquireGeneration returned nil on a fresh slot")
	pool0, ok := gen0.pool.(*modelPool)
	require.True(t, ok, "pool type = %T, want *modelPool", gen0.pool)
	require.True(t, slot.retireConnForRetry(gen0), "retireConnForRetry(current generation) = false, want true")
	gen1 := slot.generation()
	require.False(t, gen1 == nil || gen1 == gen0, "current generation after retire = %p, want a new generation (old %p)", gen1, gen0)
	{
		got := pool0.closes.Load()
		require.Zero(t, got, "retired generation pool closed %d times while its lease is held, want 0", got)
	}
	require.False(t, slot.acquireGenerationLease(gen0), "retired generation granted a new lease via acquireGenerationLease")
	again := slot.acquireGeneration()
	require.Same(t, gen1, again, "acquireGeneration after retire = %p, want new current generation %p", again, gen1)
	slot.releaseLease(again)
	require.True(t, slot.retireConnForRetry(gen0), "retireConnForRetry(already retired generation) = false, want true")
	require.Same(t, gen1, slot.generation(), "re-retiring old generation changed current generation to %p, want %p", slot.generation(), gen1)
	{
		got := pool0.retireCalls.Load()
		require.Equal(t, int32(1), got, "RetireNewDials calls = %d for the retired generation, want 1", got)
	}
	{
		got := pool0.closes.Load()
		require.Zero(t, got, "retired generation pool closed %d times before its last lease was released, want 0", got)
	}

	slot.releaseLease(gen0)
	waitGenClosed(t, slot, gen0)
	{
		got := pool0.closes.Load()
		require.Equal(t, int32(1), got, "retired generation pool closed %d times after last lease release, want 1", got)
	}
	snap0 := pool0.snapshot()
	require.False(t, snap0.sealed || snap0.leases != 0, "lease-drain close snapshot = %+v, want unsealed with 0 leases", snap0)

	gen1Pool, ok := gen1.pool.(*modelPool)
	require.True(t, ok, "replacement pool type = %T, want *modelPool", gen1.pool)
	require.True(t, slot.acquireGenerationLease(gen1), "current active generation refused a lease")
	owned := slot.sealAll()
	require.False(t, len(owned) != 1 || owned[0] != gen1, "sealAll returned %d generations, want only current %p", len(owned), gen1)
	require.Nil(t, slot.acquireGeneration(), "sealed slot issued a lease via acquireGeneration")
	require.False(t, slot.acquireGenerationLease(gen1), "sealed slot issued a lease via acquireGenerationLease")
	for _, gen := range owned {
		{
			err := slot.closeGen(gen)
			require.NoError(t, err, "closeGen(%p)", gen)
		}
	}
	{
		got := gen1Pool.closes.Load()
		require.Equal(t, int32(1), got, "force-closed pool Close calls = %d, want 1", got)
	}
	snap1 := gen1Pool.snapshot()
	require.False(t, !snap1.sealed || snap1.leases != 1, "forced close snapshot = %+v, want sealed with the pinned lease still live", snap1)
	{
		n := slotOwnedGenCount(slot)
		require.Equal(t, 0, n, "slot owns %d generations after closeGen returned, want 0", n)
	}
	{
		err := slot.closeGen(gen1)
		require.NoError(t, err, "second closeGen(%p)", gen1)
	}
	slot.releaseLease(gen1)
	slot.releaseLease(gen1)
	{
		state, leases := slotGenSnapshot(slot, gen1)
		require.False(t, state != genClosed || leases != 0, "generation after late release = state %d leases %d, want closed/0", state, leases)
	}
	{
		got := gen1Pool.closes.Load()
		require.Equal(t, int32(1), got, "pool Close calls = %d after late lease releases, want 1", got)
	}
	{
		errs := model.failures()
		require.Empty(t, errs, "pool invariant violations:\n%s", strings.Join(errs, "\n"))
	}
}

// 固定时序边界：租约归零后重复释放不得下溢，也不得误关别的代；零租约退役走异步
// 正常关闭；关闭后的重复释放与封存后的强制关闭都只关一次。
func TestSlotLifecycleReleaseLeaseIsIdempotentAtZero(t *testing.T) {
	clock := newVirtualClock(100)
	model := newLifecycleModel(0)
	factory := &modelFactory{clock: clock, model: model}
	slot := newModelSlot(factory)

	gen0 := slot.acquireGeneration()
	require.NotNil(t, gen0, "acquireGeneration returned nil on a fresh slot")
	pool0, ok := gen0.pool.(*modelPool)
	require.True(t, ok, "pool type = %T, want *modelPool", gen0.pool)
	slot.releaseLease(gen0)
	slot.releaseLease(gen0)
	{
		state, leases := slotGenSnapshot(slot, gen0)
		require.False(t, state != genActive || leases != 0, "generation after double release = state %d leases %d, want active/0", state, leases)
	}
	{
		got := pool0.closes.Load()
		require.Zero(t, got, "active generation pool closed %d times after release, want 0", got)
	}
	require.True(t, slot.retireConnForRetry(gen0), "retireConnForRetry(current generation) = false, want true")
	waitGenClosed(t, slot, gen0)
	{
		got := pool0.closes.Load()
		require.Equal(t, int32(1), got, "zero-lease retired pool Close calls = %d, want 1", got)
	}
	snap0 := pool0.snapshot()
	require.False(t, snap0.sealed || snap0.leases != 0, "zero-lease retire close snapshot = %+v, want unsealed with 0 leases", snap0)
	slot.releaseLease(gen0)
	{
		got := pool0.closes.Load()
		require.Equal(t, int32(1), got, "pool Close calls = %d after releasing a closed generation, want 1", got)
	}

	gen1 := slot.generation()
	require.False(t, gen1 == nil || gen1 == gen0, "current generation after zero-lease retire = %p, want a new generation (old %p)", gen1, gen0)
	gen1Pool, ok := gen1.pool.(*modelPool)
	require.True(t, ok, "replacement pool type = %T, want *modelPool", gen1.pool)
	for _, gen := range slot.sealAll() {
		{
			err := slot.closeGen(gen)
			require.NoError(t, err, "closeGen(%p)", gen)
		}
	}
	{
		state, leases := slotGenSnapshot(slot, gen1)
		require.False(t, state != genClosed || leases != 0, "sealed generation = state %d leases %d, want closed/0", state, leases)
	}
	{
		got := gen1Pool.closes.Load()
		require.Equal(t, int32(1), got, "sealed pool Close calls = %d, want 1", got)
	}
	require.Nil(t, slot.acquireGeneration(), "sealed slot issued a lease via acquireGeneration")
	{
		errs := model.failures()
		require.Empty(t, errs, "pool invariant violations:\n%s", strings.Join(errs, "\n"))
	}
}
