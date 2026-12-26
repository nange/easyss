package connpool

import (
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// 分层压力调度：priority 与 bulk 两个池互相隔离，任一类的突发都不会饿死另一类。
type h2Scheduler struct {
	priority *slotPool // 交互式流，基数 = threshold
	bulk     *slotPool // 其他所有流量，基数 = threshold*2

	// health 承担降级评估/探测/轮换/退役；由构造器注入，nil 时 Tick/OnSuspend 为空操作。
	health *h2Health

	mu sync.RWMutex // 保护池的扩容/收缩；RLock 保护流的分配
}

type slotPool struct {
	slots     []*transportSlot
	liveCount atomic.Int32
	maxSlots  int
	base      int32 // 该池的压力基数（threshold，bulk 池为 2x）
}

// 每个池从 0 重新编号自己的槽位，因此 idx 只在池内有意义。
func newH2Scheduler(maxSlots int, slots []*transportSlot, threshold int32, prioritySlots int) *h2Scheduler {
	pMax := max(min(prioritySlots, maxSlots), 1)
	bMax := maxSlots - pMax
	if bMax < 1 {
		if pMax > 1 {
			pMax = maxSlots - 1
			bMax = 1
		} else {
			// bulk 池保持为空时 poolOf 回退到 priority；强行让 bMax 为 1 会得到 slots 长度为 0 的池，
			// bulk 流越界访问 slots[0]。
			bMax = 0
		}
	}
	for i := 0; i < pMax; i++ {
		slots[i].idx = i
	}
	for i := 0; i < bMax; i++ {
		slots[pMax+i].idx = i
	}
	return &h2Scheduler{
		priority: &slotPool{
			slots:    slots[:pMax],
			maxSlots: pMax,
			base:     threshold,
		},
		bulk: &slotPool{
			slots:    slots[pMax:],
			maxSlots: bMax,
			base:     threshold * 2,
		},
	}
}

func (s *h2Scheduler) poolOf(highPriority bool) *slotPool {
	if highPriority || s.bulk.maxSlots == 0 {
		return s.priority
	}
	return s.bulk
}

type slotTier int

const (
	tierActive slotTier = iota
	tierExpiring
	tierHeavy
	tierDegraded
	tierRetiring
)

// slotWeight（乘法）与 negativeScore（加法）共用这些权重，两处的严重程度顺序必须一致；
// 权重定得很高，让受损槽位一条流就填满。
const (
	weightHeavy    = 4
	weightExpiring = 8
	weightDegraded = 16
)

func slotTierOf(s *transportSlot) slotTier {
	if s.degraded.Load() && s.expiring.Load() {
		return tierRetiring
	}
	if s.degraded.Load() {
		return tierDegraded
	}
	if s.heavy.Load() > 0 {
		return tierHeavy
	}
	if s.expiring.Load() {
		return tierExpiring
	}
	return tierActive
}

// 次级排序键：加权负载相同时负向状态更少的胜出。
func negativeScore(s *transportSlot) int32 {
	var score int32
	if s.degraded.Load() {
		score += weightDegraded
	}
	if s.heavy.Load() > 0 {
		score += weightHeavy
	}
	if s.expiring.Load() {
		score += weightExpiring
	}
	return score
}

// 负向标记权重的乘积；expiring 高于 heavy 是因为它已到轮换期，应尽快回收。
func slotWeight(s *transportSlot) int32 {
	w := int32(1)
	if s.heavy.Load() > 0 {
		w *= weightHeavy
	}
	if s.expiring.Load() {
		w *= weightExpiring
	}
	if s.degraded.Load() {
		w *= weightDegraded
	}
	return w
}

// 带 expiring/degraded 的空闲槽位按一条流计：没有这个下限它看起来就是空闲的，
// 新流会让疲惫的连接一直存活，饿死轮换/退役。
func weightedActive(s *transportSlot) int32 {
	n := s.active.Load()
	if n == 0 && (s.expiring.Load() || s.degraded.Load()) {
		n = 1
	}
	return n * slotWeight(s)
}

// 已到驱逐期的空闲槽位必须排除在选择之外，否则新流会无限推迟它的轮换/退役。
func draining(s *transportSlot) bool {
	return s.active.Load() == 0 && (s.expiring.Load() || s.degraded.Load())
}

// 先在自己的池里分层搜索，饱和后再看兄弟池：回退槽位只要严格更轻就借用。结果永不为 nil。
// 调度统计写入 statSink（nil 表示不记录），由引擎在调度锁外打点。
func (s *h2Scheduler) pick(highPriority bool) *transportSlot {
	return s.pickAt(highPriority, nil)
}

// pickAt 的 statSink 为 nil 时不记业务调度统计：探针流不属于业务调度。
func (s *h2Scheduler) pickAt(highPriority bool, statSink *[]schedStatKind) *transportSlot {
	pool := s.poolOf(highPriority)
	slot, saturated := pool.tieredSelectAt(int(pool.liveCount.Load()), statSink)
	if saturated {
		if statSink != nil {
			if highPriority {
				*statSink = append(*statSink, statPriorityFallback)
			} else {
				*statSink = append(*statSink, statBulkFallback)
			}
		}
		// 兄弟池可能为空（maxSlots == 1）：tieredSelect 会越界索引空数组。
		if other := s.otherPool(pool); other.maxSlots > 0 {
			otherSlot, otherSat := other.tieredSelectAt(int(other.liveCount.Load()), statSink)
			// 按加权负载比较，空闲的 draining 槽位在借用路径上也不能显得空闲。
			if !otherSat || weightedActive(otherSlot) < weightedActive(slot) {
				return otherSlot
			}
		}
	}
	return slot
}

func (s *h2Scheduler) otherPool(pool *slotPool) *slotPool {
	if pool == s.priority {
		return s.bulk
	}
	return s.priority
}

func (p *slotPool) tieredSelect() (*transportSlot, bool) {
	return p.tieredSelectAt(int(p.liveCount.Load()), nil)
}

// 不记录调度统计：grow 只问有没有容量。
func (p *slotPool) saturatedIn(live int) bool {
	_, saturated := p.tieredSelectAt(live, nil)
	return saturated
}

// 只接受加权负载低于该层容量（见 tierCap）的槽位；draining 槽位在搜索和回退中都被排除。
func (p *slotPool) tieredSelectAt(live int, statSink *[]schedStatKind) (*transportSlot, bool) {
	if live == 0 {
		return p.slots[0], false
	}

	level := p.pressureLevel(live)

	var best *transportSlot
	consider := func(tier slotTier) bool {
		cap := tierCap(tier, level, p.base)
		if cap <= 0 {
			return false
		}
		best = nil
		var bestActive int32 = math.MaxInt32
		var bestNeg int32 = math.MaxInt32
		for i := range live {
			sl := p.slots[i]
			if slotTierOf(sl) != tier || draining(sl) {
				continue
			}
			if weightedActive(sl) >= cap {
				continue
			}
			a := sl.active.Load()
			neg := negativeScore(sl)
			if a < bestActive || (a == bestActive && neg < bestNeg) {
				best, bestActive, bestNeg = sl, a, neg
			}
		}
		return best != nil
	}

	if level == 0 {
		if consider(tierActive) {
			return best, false
		}
		level = 1
	}
	if consider(tierExpiring) {
		if statSink != nil {
			*statSink = append(*statSink, statTierExpiring)
		}
		return best, false
	}
	if consider(tierHeavy) {
		if statSink != nil {
			*statSink = append(*statSink, statTierHeavy)
		}
		return best, false
	}
	if consider(tierDegraded) {
		if statSink != nil {
			*statSink = append(*statSink, statTierDegraded)
		}
		return best, false
	}

	// 分层都满时回退到整体负载最少的槽位，否则所有流会叠到一条拥挤的健康连接上。
	return p.leastActive(live, statSink), true
}

// level k 表示每个 active 槽位都已达到 2^(k-1)*base 条流，level 0 表示活跃层仍有容量。
func (p *slotPool) pressureLevel(live int) int32 {
	activeMin, hasActive := p.minActiveInTier(live, tierActive)
	if hasActive {
		if activeMin < p.base {
			return 0
		}
		return 1 + floorLog2(activeMin/p.base)
	}
	poolMin := max(p.minActiveInRange(live), p.base)
	return 1 + floorLog2(poolMin/p.base)
}

func floorLog2(v int32) int32 {
	var n int32
	for v > 1 {
		v >>= 1
		n++
	}
	return n
}

// level 0 只有 active 层有容量（= base），level k 的负向层为 2^(k-1)*base。
// 极端级别会溢出 int32，负容量视为无容量。
func tierCap(tier slotTier, level, base int32) int32 {
	if level == 0 {
		if tier == tierActive {
			return base
		}
		return 0
	}
	if tier == tierActive {
		// 级别 >= 1 时不会主动搜索 active 层（按定义全部已达阈值）。
		return 0
	}
	if tier == tierRetiring {
		return 0
	}
	return base << (level - 1)
}

func (p *slotPool) minActiveInTier(live int, tier slotTier) (int32, bool) {
	var min int32 = math.MaxInt32
	found := false
	for i := range live {
		sl := p.slots[i]
		if slotTierOf(sl) != tier {
			continue
		}
		if a := sl.active.Load(); a < min {
			min = a
		}
		found = true
	}
	return min, found
}

func (p *slotPool) minActiveInRange(live int) int32 {
	var min int32 = math.MaxInt32
	for i := range live {
		if a := p.slots[i].active.Load(); a < min {
			min = a
		}
	}
	if min == math.MaxInt32 {
		return 0
	}
	return min
}

// 最终的无上限回退：加权负载最少者胜出，相同时负向标记更少者胜出。retiring/draining
// 只在所有槽位都面临驱逐时作为最后手段返回，使 pick 永不失败。
func (p *slotPool) leastActive(live int, statSink *[]schedStatKind) *transportSlot {
	if live == 0 {
		return p.slots[0]
	}
	var best *transportSlot
	var minWeighted int32 = math.MaxInt32
	var minNeg int32 = math.MaxInt32
	var lastResort *transportSlot
	var resWeighted int32 = math.MaxInt32
	var resNeg int32 = math.MaxInt32
	for i := range live {
		sl := p.slots[i]
		w := weightedActive(sl)
		neg := negativeScore(sl)
		tier := slotTierOf(sl)
		if tier == tierRetiring || draining(sl) {
			if statSink != nil && tier == tierRetiring {
				*statSink = append(*statSink, statTierRetiringSkipped)
			}
			// 负载相同时忙碌槽位胜过 draining 槽位：后者应保持空闲由健康循环驱逐。
			better := w < resWeighted ||
				(w == resWeighted && (neg < resNeg || (neg == resNeg && !draining(sl) && draining(lastResort))))
			if better {
				lastResort, resWeighted, resNeg = sl, w, neg
			}
			continue
		}
		if w > minWeighted || (w == minWeighted && neg >= minNeg) {
			continue
		}
		best, minWeighted, minNeg = sl, w, neg
	}
	if best == nil {
		return lastResort
	}
	return best
}

// 预检读取 slots 必须持读锁；最终决策与 liveCount 更新仍在同一个写锁临界区内完成。
func (s *h2Scheduler) grow(highPriority bool) (*slotPool, int32) {
	pool := s.poolOf(highPriority)
	s.mu.RLock()
	target, _ := s.growTarget(pool)
	s.mu.RUnlock()
	if target == nil {
		return nil, 0
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// 获取锁后再次检查：等待期间另一个扩容者可能已激活槽位或改变了分层。
	target, live := s.growTarget(pool)
	if target == nil {
		return nil, 0
	}
	// shrink/retire 交换删除时不清标记，重新激活的槽位会带着上一条连接的 expiring/degraded
	// 与逾期截止时间，激活前必须清零。
	// 冷启动一次起两条：单条连接在起步瞬间就饱和，分层调度没有可比较的对象。
	if live == 0 && target.maxSlots >= 2 {
		resetRevivedSlot(target.slots[0])
		resetRevivedSlot(target.slots[1])
		target.liveCount.Add(2)
		return target, 2
	}
	resetRevivedSlot(target.slots[live])
	target.liveCount.Add(1)
	return target, live + 1
}

// resetRevivedSlot 清掉未登记连接或存活池的复活槽位状态；探针已拨出的连接必须保留。
// Pool.ConnAlive 不能在持有 genMu 时调用：h3 的 install 持有池锁时经 RegisterConn
// 获取 genMu，反向取锁会形成环。
func resetRevivedSlot(sl *transportSlot) {
	gen := sl.generation()
	if (gen != nil && gen.conn.Load() != nil) || sl.poolAlive() {
		return
	}
	sl.genMu.Lock()
	defer sl.genMu.Unlock()
	if sl.sealed || (gen != nil && sl.generation() != gen) || sl.connIdentity() != nil {
		return
	}
	sl.resetRotation()
}

// 所属池未满且分层饱和才扩它，满了才考虑兄弟池，且兄弟池也必须分层饱和，
// 否则一个池的持续饱和会逐条流撑大另一个池。
func (s *h2Scheduler) growTarget(pool *slotPool) (*slotPool, int32) {
	live := pool.liveCount.Load()
	if int(live) < pool.maxSlots {
		if live == 0 || pool.saturatedIn(int(live)) {
			return pool, live
		}
		return nil, 0
	}
	// 所属池已达上限时，只有它同样分层饱和才去动兄弟池。
	if live > 0 && !pool.saturatedIn(int(live)) {
		return nil, 0
	}
	other := s.otherPool(pool)
	live = other.liveCount.Load()
	if int(live) < other.maxSlots && (live == 0 || other.saturatedIn(int(live))) {
		return other, live
	}
	return nil, 0
}

// 退役两个池的所有空闲槽位并换掉它们的代，返回锁外待收尾的旧代。调用方必须持有 s.mu。
func (s *h2Scheduler) shrinkIdleLocked() []*slotTransport {
	var retired []*slotTransport
	for _, pool := range []*slotPool{s.priority, s.bulk} {
		for {
			sl, ok := pool.removeIdleLocked()
			if !ok {
				break
			}
			if gen := sl.generation(); gen != nil {
				if old := sl.swapGeneration(gen, false); old != nil {
					retired = append(retired, old)
				}
			}
		}
	}
	return retired
}

func (p *slotPool) removeIdleLocked() (*transportSlot, bool) {
	live := int(p.liveCount.Load())
	for i := range live {
		if p.slots[i].inUse() {
			continue
		}
		sl := p.slots[i]
		p.removeAtLocked(i, live)
		return sl, true
	}
	return nil, false
}

// 交换删除位置 i 的槽位；调用方必须持有 s.mu。
func (p *slotPool) removeAtLocked(i, live int) {
	last := live - 1
	if i != last {
		p.slots[i], p.slots[last] = p.slots[last], p.slots[i]
	}
	p.liveCount.Add(-1)
}

// 流数必须在锁内重新检查，否则并发的 Open 会把新流放到正在被移除的槽位上。
func (s *h2Scheduler) remove(sl *transportSlot) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sl.inUse() {
		return false
	}
	return s.removeLocked(sl)
}

func (s *h2Scheduler) removeLocked(sl *transportSlot) bool {
	for _, pool := range []*slotPool{s.priority, s.bulk} {
		live := int(pool.liveCount.Load())
		for i := range live {
			if pool.slots[i] != sl {
				continue
			}
			pool.removeAtLocked(i, live)
			return true
		}
	}
	return false
}

// retireSlot 在同一个写锁临界区内移除空闲槽位并换掉决策时捕获的那一代，返回需要在
// 锁外收尾的旧代。若目标代已并发换代（会话退役/空闲收缩），返回 nil，不能把决定作用
// 到新的代上。
func (s *h2Scheduler) retireSlot(sl *transportSlot, expected *slotTransport, connSeq uint64) *slotTransport {
	if expected == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if sl.inUse() || sl.generation() != expected || !s.hasSlotLocked(sl) {
		return nil
	}
	old := sl.retireDegradedGeneration(expected, connSeq)
	if old == nil {
		return nil
	}
	s.removeLocked(sl)
	return old
}

func (s *h2Scheduler) hasSlotLocked(sl *transportSlot) bool {
	for _, pool := range []*slotPool{s.priority, s.bulk} {
		live := int(pool.liveCount.Load())
		for i := range live {
			if pool.slots[i] == sl {
				return true
			}
		}
	}
	return false
}

// Acquire 实现 scheduler：业务流先按现有压力规则决定是否扩容，再在同一读锁临界区内
// 完成选择与计数，否则并发收缩会把流放到正在被移除的槽位上。探针只占槽位，不扩容。
func (s *h2Scheduler) Acquire(req acquireRequest) (*transportSlot, []schedEvent) {
	var events []schedEvent
	if !req.probe {
		if pool, live := s.grow(req.priority); pool != nil {
			name := "bulk"
			if pool == s.priority {
				name = "priority"
			}
			events = append(events, growEvent{pool: name, live: int(live), attributed: true})
		}
	}
	s.mu.RLock()
	var slot *transportSlot
	if req.probe {
		pool := s.poolOf(req.priority)
		slot = s.pickAt(req.priority, nil)
		if pool.liveCount.Load() == 0 && slot.probeActive.Load() == 0 && slot.active.Load() == 0 {
			// 冷启动的探针尚未触发扩容；无连接信号时才清掉上一轮残留，已有探针连接必须保留。
			resetRevivedSlot(slot)
		}
		slot.acquireProbe()
	} else {
		var st []schedStatKind
		slot = s.pickAt(req.priority, &st)
		slot.acquireStream()
		for _, kind := range st {
			events = append(events, schedStatEvent{kind: kind})
		}
	}
	s.mu.RUnlock()
	return slot, events
}

type idleSlot struct {
	slot *transportSlot
	gen  *slotTransport
}

func h2RetireGenEvents(retired []*slotTransport) []schedEvent {
	seen := make(map[*slotTransport]struct{}, len(retired))
	events := make([]schedEvent, 0, len(retired))
	for _, gen := range retired {
		if gen == nil {
			continue
		}
		if _, ok := seen[gen]; ok {
			continue
		}
		seen[gen] = struct{}{}
		events = append(events, retireGenEvent{gen: gen})
	}
	return events
}

// CloseIdle 实现 scheduler：把所有空闲槽位的当前代换成后继代，并收缩 live 区间。
// 空闲代已经被封住、无法再接新流，因此不需要 void CloseIdleConnections；旧代由 owner
// 在锁外直接排空关闭。
func (s *h2Scheduler) CloseIdle() []schedEvent {
	s.mu.Lock()
	var idle []idleSlot
	for _, pool := range []*slotPool{s.priority, s.bulk} {
		for _, sl := range pool.slots {
			// 空闲回收只处理既无业务流也无探针的槽位：h3 只认响应头是否回来就判空闲，
			// 会把承载流式响应体的连接整条关掉。开流窗口由这里守，响应体生命周期由
			// 适配器自己守（判死/退役路径不经过这里，直接对旧代下发）。
			if sl.inUse() {
				continue
			}
			idle = append(idle, idleSlot{slot: sl, gen: sl.generation()})
		}
	}
	// releaseStream 不持调度锁：快照后被释放为 idle 的槽位也可能在这里被 shrink 换下，
	// 所以事件必须覆盖 shrink 返回的全部 retired，而不能只遍历上面的 idle 快照。
	retired := s.shrinkIdleLocked()
	retiredSet := make(map[*slotTransport]struct{}, len(retired))
	for _, gen := range retired {
		retiredSet[gen] = struct{}{}
	}
	// 已不在 live 区间或刚承载过探针的空闲槽位不在 shrink 范围内，也要封存旧代；
	// 若并发路径已经换过代，swapGeneration 会返回 nil，不能关闭新的当前代。
	for _, entry := range idle {
		if entry.gen == nil {
			continue
		}
		if _, ok := retiredSet[entry.gen]; ok {
			continue
		}
		if old := entry.slot.swapGeneration(entry.gen, false); old != nil {
			retired = append(retired, old)
			retiredSet[old] = struct{}{}
		}
	}
	events := h2RetireGenEvents(retired)
	s.mu.Unlock()
	return events
}

// Cutover 把所有槽位的当前代换成后继代，不等待空闲也不移除槽位。旧代上的在飞流继续
// 由旧代承载，新流只会取得后继代。
func (s *h2Scheduler) Cutover() []schedEvent {
	s.mu.Lock()
	var retired []*slotTransport
	for _, pool := range []*slotPool{s.priority, s.bulk} {
		for _, sl := range pool.slots {
			gen := sl.generation()
			if gen == nil {
				continue
			}
			if old := sl.swapGeneration(gen, true); old != nil {
				retired = append(retired, old)
			}
		}
	}
	events := h2RetireGenEvents(retired)
	s.mu.Unlock()
	return events
}

// Tick 实现 scheduler。
func (s *h2Scheduler) Tick(_ time.Time, interval time.Duration) []schedEvent {
	if s.health == nil {
		return nil
	}
	return s.health.tick(interval)
}

// OnSuspend 实现 scheduler。
func (s *h2Scheduler) OnSuspend(now time.Time) []schedEvent {
	if s.health == nil {
		return nil
	}
	events, armed, retired := s.health.onSuspend(now)
	out := make([]schedEvent, 0, len(events)+1)
	out = append(out, suspendEvent{armed: armed, retired: retired})
	return append(out, events...)
}

// Snapshot 实现 scheduler。
func (s *h2Scheduler) Snapshot() schedSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return schedSnapshot{
		Pools: []PoolSnapshot{
			poolSnapshot("priority", s.priority),
			poolSnapshot("bulk", s.bulk),
		},
	}
}

func poolSnapshot(name string, pool *slotPool) PoolSnapshot {
	live := min(int(pool.liveCount.Load()), pool.maxSlots)
	slots := make([]*transportSlot, live)
	copy(slots, pool.slots[:live])
	st := PoolSnapshot{Name: name, Live: live, Status: slotStatusString(slots)}
	for _, sl := range slots {
		if sl.hasConnSignal() {
			st.Conns++
		}
		st.Active += int(sl.active.Load())
	}
	return st
}

// occupiedSlots 返回所有登记了连接身份的槽位，包括已缩到 live 区间之外、仅由探针拨出
// 连接的预分配槽位：挂起复核与空闲退役必须覆盖它们，否则恢复后首个业务流会复用一条
// 未经复核的休眠前连接。
func (s *h2Scheduler) occupiedSlots() []LiveSlot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]LiveSlot, 0, s.priority.maxSlots+s.bulk.maxSlots)
	for _, ps := range []struct {
		name string
		pool *slotPool
	}{{"priority", s.priority}, {"bulk", s.bulk}} {
		for _, sl := range ps.pool.slots {
			if sl.hasConnSignal() {
				out = append(out, LiveSlot{Pool: ps.name, Slot: sl})
			}
		}
	}
	return out
}

// Slots 实现 scheduler。
func (s *h2Scheduler) Slots() []*transportSlot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*transportSlot, 0, len(s.priority.slots)+len(s.bulk.slots))
	out = append(out, s.priority.slots...)
	return append(out, s.bulk.slots...)
}

var _ scheduler = (*h2Scheduler)(nil)
