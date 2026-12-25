package connpool

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/stats"
)

// slotTransport 是连接池的一"代"：一个 Pool 加它拨出的连接。通常一代一条连接、连接一关
// 即换代；但同代内可能重拨并顶替身份，所以代不单独等于连接身份，流要自己记 GotConn 回报的
// 那一条。
type slotTransport struct {
	slot *transportSlot
	// 使用方必须持有这一代本身，而不是反复读槽位当前一代。
	pool Pool
	// 只由适配器经 RegisterConn 写入，清除走 takeConn 的 CAS。
	conn atomic.Pointer[Conn]
	// poolAlive 是适配器经 Gen 在连接登记/替换/结束时更新的池存活缓存；调度判定只读它，
	// 不再在策略锁内调用 Pool.ConnAlive()。
	poolAlive atomic.Bool
	// 连接轮换基准时长，供迟到的拨号判断是否该重置轮换状态。
	connLifetime time.Duration

	// 以下字段由所属槽位的 genMu 保护。代从 active 进入 retiring 后不再接收新流租约，
	// 最后一个租约释放时进入 closing；closing 到 closed 只有 closeGen 一个执行者。
	state        genState
	leases       int
	dialsRetired bool
	// finalizePending 在换代把它标为 retiring 后置位，直到所有者在锁外完成退役收尾
	// （拨号门禁与空闲回收）才清除；期间最后一个租约释放不得抢先启动关闭。
	finalizePending bool
	closeDone       chan struct{}
	closeErr        error
}

type genState uint8

const (
	genActive genState = iota
	genRetiring
	genClosing
	genClosed
)

// transportSlot 承载一条连接，以及调度与连接生命周期所作用的状态。
type transportSlot struct {
	// 预分配数组中的稳定索引，仅用于统计上报。
	idx int

	// 当前一代连接池，读取一律走 generation()/pool()。
	gen atomic.Pointer[slotTransport]
	// 按构造参数重建一代，供 advanceGeneration 使用；为零表示没有池可换。
	newGen func() *slotTransport
	// genMu 串行化所有代际生命周期变更：换代、封存、租约、退役登记与关闭认领。
	// Pool 的调用一律在锁外进行，适配器的连接关闭回调只在这里登记退役，不同步关池。
	genMu  sync.Mutex
	sealed bool
	// gens 是槽位拥有的全部未关闭代，包含当前代；关闭完成时从这里移除。
	gens map[*slotTransport]struct{}

	active      atomic.Int32
	probeActive atomic.Int32 // 在飞探针流：占槽防回收/退役，但不计入业务 active
	heavy       atomic.Int32 // 活跃 heavy 流数量
	// idleMu 把 active 与 idleSince 配成原子对：首条流清零、最后一条流记时空闲，
	// 避免并发开合留下“有活跃流但 idleSince 非零”的窗口。
	idleMu sync.Mutex
	// 连接进入空闲（active 与 probeActive 都为 0）的墙钟时刻（unix 纳秒；0 表示有流或尚未登记）。
	// 对端同样按墙钟判断空闲，睡眠跳变会让空闲连接立刻越过空闲阈值。
	idleSince atomic.Int64

	// 所有流累计下载字节数，健康循环采样它估算近期吞吐量。
	bytesRecv atomic.Int64
	degraded  atomic.Bool
	// 每次业务流或探针获取槽位时递增，用于判断轮换清理期间是否又有流复用了旧连接。
	acqSeq atomic.Uint64
	// 当前连接身份每次登记或摘除时递增；健康退役决策必须绑定同一代内的连接版本，
	// 否则同代重拨出的新连接会被按旧连接的降级结论退役。
	connSeq atomic.Uint64

	expireAt  atomic.Int64 // 当前连接的 unix 纳秒截止时间
	connBytes atomic.Int64 // 当前连接在任一方向承载的字节数
	expiring  atomic.Bool

	// 该槽位经历过挂起，底层连接可能已被静默丢弃。标记绝不关闭连接：判死由开流前的一次
	// 真实往返给出（Transport.reverifySlot），误判有代价。
	reverify atomic.Bool
	// 串行化挂起复核，避免流在复核进行中溜上尚未验证的连接。
	reverifyMu sync.Mutex

	// sampleMu 保护 lastHeavy：Open 路径识别到挂起时也会重置它，健康循环同时在采样。
	// 只在内存字段赋值期间持有，不跨探测或 I/O。
	sampleMu sync.Mutex
	// 以下状态仅由健康循环 goroutine 访问（lastHeavy 见 sampleMu）。
	lastBytes     int64
	lastHeavy     int // 跟踪 heavy 0->1 的转换
	lowCycles     int
	recoverCycles int

	suspected      bool
	probeLowCycles int
	lastProbeAt    time.Time
	// 探测判定该槽位无责后的静默截止时间，以及连续 inconclusive 的次数（退避用）。
	probeHoldUntil time.Time
	probeBackoff   int
	// 上述探测状态所属的连接身份。换代后通常立刻重拨，健康周期看不到"这一代无连接"的
	// 窗口，只能靠身份比对作废旧连接上的结论。
	probeConn *Conn
}

// RegisterConn 实现 Gen：发布适配器预构造的连接令牌，并按代重置轮换状态。
// 这一代已开始关闭时不发布并返回 nil，迟到拨号由适配器自行关闭。
func (g *slotTransport) RegisterConn(tok *Conn) *Conn {
	if g == nil || tok == nil {
		return nil
	}
	if g.slot == nil {
		g.conn.Store(tok)
		g.poolAlive.Store(true)
		return tok
	}
	s := g.slot
	var second, retired bool
	s.genMu.Lock()
	if g.state >= genClosing {
		s.genMu.Unlock()
		return nil
	}
	s.adoptLocked(g)
	// 用 Swap 而非 Store：归还非 nil 说明这一代已登记过连接——连接满流时 net/http 会
	// 丢掉 persistConn 再拨一条，MaxConnsPerHost=1 挡不住。
	if g.conn.Swap(tok) != nil && (g.pool == nil || !g.pool.SameGenerationRedial()) {
		second = true
	}
	g.poolAlive.Store(true)
	// 只有仍是当前代时才重置轮换状态：新一代的轮换状态不能被迟到的拨号抹掉。
	if !s.sealed && s.gen.Load() == g && g.state == genActive {
		s.resetConn(g.connLifetime)
	} else {
		retired = true
	}
	s.genMu.Unlock()
	if second {
		stats.RecordSecondConnInGeneration()
		log.Warn("[TRANSPORT] second connection dialed in one generation",
			"slot", g.slot.idx,
			"active_streams", g.slot.active.Load())
	}
	if retired {
		// 落在已回收的一代上，不参与健康循环与轮换，直到自身空闲超时。
		log.Debug("[TRANSPORT] dial landed on a retired generation", "slot", g.slot.idx)
	}
	return tok
}

// Retire 实现 Gen：连接关闭即整代作废。
func (g *slotTransport) Retire(expect *Conn) {
	if g == nil {
		return
	}
	g.slot.retireGeneration(g, expect)
}

// resetRotation 把连接作用域的状态清回"无连接"基线。expireAt 必须清零而不是设新截止时间：
// rotationDue 只在 expireAt > 0 时触发，否则每个周期都会重复轮换。
func (s *transportSlot) resetRotation() {
	s.expireAt.Store(0)
	s.connBytes.Store(0)
	s.expiring.Store(false)
	s.degraded.Store(false)
	s.reverify.Store(false)
}

// resetConn 初始化新连接的截止时间（含抖动），并清掉前一条连接的轮换与降级结论。
func (s *transportSlot) resetConn(connLifetime time.Duration) {
	s.resetRotation()
	s.expireAt.Store(time.Now().Add(rotationLifetime(connLifetime)).UnixNano())
	s.markConnRegistered()
	s.connSeq.Add(1)
}

func (s *transportSlot) acquireStream() {
	s.idleMu.Lock()
	s.active.Add(1)
	s.acqSeq.Add(1)
	s.idleSince.Store(0)
	s.idleMu.Unlock()
}

func (s *transportSlot) releaseStream() {
	s.idleMu.Lock()
	s.active.Add(-1)
	if s.active.Load() == 0 && s.probeActive.Load() == 0 {
		s.idleSince.Store(time.Now().UnixNano())
	}
	s.idleMu.Unlock()
}

func (s *transportSlot) acquireProbe() {
	s.idleMu.Lock()
	s.probeActive.Add(1)
	s.acqSeq.Add(1)
	s.idleSince.Store(0)
	s.idleMu.Unlock()
}

func (s *transportSlot) releaseProbe() {
	s.idleMu.Lock()
	s.probeActive.Add(-1)
	if s.active.Load() == 0 && s.probeActive.Load() == 0 {
		s.idleSince.Store(time.Now().UnixNano())
	}
	s.idleMu.Unlock()
}

// inUse 报告槽位是否被业务流或探针流占用：这些路径不得回收、退役或关闭它脚下的连接。
func (s *transportSlot) inUse() bool {
	return s.active.Load() != 0 || s.probeActive.Load() != 0
}

// resetHeavyBaseline 丢弃当前 heavy 采样窗口：下次健康周期在第一笔新字节上重设基线。
func (s *transportSlot) resetHeavyBaseline() {
	s.sampleMu.Lock()
	s.lastHeavy = 0
	s.sampleMu.Unlock()
}

// markConnRegistered 在新连接登记时启动空闲计时；有活跃流时由 acquireStream 清零。
func (s *transportSlot) markConnRegistered() {
	s.idleMu.Lock()
	if s.active.Load() == 0 && s.probeActive.Load() == 0 {
		s.idleSince.Store(time.Now().UnixNano())
	}
	s.idleMu.Unlock()
}

// idleFor 返回当前连接已空闲的墙钟时长；0 表示有活跃流或尚未登记连接。用墙钟而不是单调钟：
// 对端的空闲判定同样按墙钟，睡眠期间的跳变必须体现在这里。
func (s *transportSlot) idleFor(now time.Time) time.Duration {
	since := s.idleSince.Load()
	if since == 0 {
		return 0
	}
	return now.Sub(time.Unix(0, since))
}

// generation 返回槽位当前的连接池"代"。
func (s *transportSlot) generation() *slotTransport {
	return s.gen.Load()
}

// isCurrentActive 报告一代是否仍是槽位的当前代且尚未退役。调用方据此排除复核、
// 判活等异步结论被归因到已软退役的代；需要与失效动作一起原子判断时用 invalidateConnIf。
func (s *transportSlot) isCurrentActive(gen *slotTransport) bool {
	if gen == nil {
		return false
	}
	s.genMu.Lock()
	defer s.genMu.Unlock()
	return s.gen.Load() == gen && gen.state == genActive
}

// pool 返回当前一代的连接池；换代是整体替换，因此每次都要读，不能缓存。
func (s *transportSlot) pool() Pool {
	if gen := s.gen.Load(); gen != nil {
		return gen.pool
	}
	return nil
}

// connIdentity 返回当前一代的连接身份（无连接时为 nil）。
func (s *transportSlot) connIdentity() *Conn {
	if gen := s.gen.Load(); gen != nil {
		return gen.conn.Load()
	}
	return nil
}

// poolAlive 报告当前代缓存的连接存在信号；适配器登记或结束连接时经 Gen 更新它，调度器
// 与快照只读这份缓存，不在策略锁内取适配器锁。
func (s *transportSlot) poolAlive() bool {
	if gen := s.gen.Load(); gen != nil {
		return gen.poolAlive.Load()
	}
	return false
}

// hasConnSignal 在同一个代指针上判断当前代是否持有连接身份或适配器上报的存活信号。
func (s *transportSlot) hasConnSignal() bool {
	gen := s.gen.Load()
	return gen != nil && (gen.conn.Load() != nil || gen.poolAlive.Load())
}

// adoptLocked 把一代纳入槽位的所有权集合；genMu 必须已持有。
func (s *transportSlot) adoptLocked(gen *slotTransport) {
	if gen == nil || gen.state == genClosed {
		return
	}
	if s.gens == nil {
		s.gens = make(map[*slotTransport]struct{})
	}
	s.gens[gen] = struct{}{}
}

// acquireGeneration 返回当前代并登记一个流租约。租约保证这一代在流结束（或本次尝试
// 明确释放）之前不会被关闭；封存、退役中或正在关闭的代不再发租约。
func (s *transportSlot) acquireGeneration() *slotTransport {
	s.genMu.Lock()
	defer s.genMu.Unlock()
	gen := s.gen.Load()
	if !s.acquireLeaseLocked(gen) {
		return nil
	}
	return gen
}

// acquireGenerationLease 让已经持有某代的调用方（例如挂起复核）领取该代租约；
// 它只对仍是槽位当前活动代的代成功，已软退役的代不能再发起新的池请求。
func (s *transportSlot) acquireGenerationLease(gen *slotTransport) bool {
	s.genMu.Lock()
	defer s.genMu.Unlock()
	return s.acquireLeaseLocked(gen)
}

// acquireLeaseLocked 在 genMu 下校验并登记租约：封存、退役中或正在关闭的代不再发放。
func (s *transportSlot) acquireLeaseLocked(gen *slotTransport) bool {
	if s.sealed || gen == nil || s.gen.Load() != gen || gen.state != genActive {
		return false
	}
	s.adoptLocked(gen)
	gen.leases++
	return true
}

// closeIdleConnections 用当前活动代的临时租约执行空闲回收，避免健康/调度路径
// 直接操作可能同时被 owner 关闭的池。调用方仍负责先判断槽位是否适合回收。
func (s *transportSlot) closeIdleConnections() {
	gen := s.acquireGeneration()
	if gen == nil {
		return
	}
	defer s.releaseLease(gen)
	if gen.pool != nil {
		gen.pool.CloseIdleConnections()
	}
}

// closeIdleGen 对事件携带的精确代领取临时租约执行空闲回收：迟到的事件不会落到后继代，
// 已经开始关闭或已封存的代直接跳过；connSeq 非零时还要求同代内没有重拨。调用方不得
// 持有调度锁或 genMu。
func (s *transportSlot) closeIdleGen(gen *slotTransport, connSeq uint64) {
	if gen == nil || gen.pool == nil {
		return
	}
	s.genMu.Lock()
	if gen.slot != s || gen.state == genClosing || gen.state == genClosed || s.sealed {
		s.genMu.Unlock()
		return
	}
	if connSeq != 0 && (s.gen.Load() != gen || s.connSeq.Load() != connSeq) {
		s.genMu.Unlock()
		return
	}
	s.adoptLocked(gen)
	gen.leases++
	s.genMu.Unlock()
	defer s.releaseLease(gen)
	gen.pool.CloseIdleConnections()
}

// rotationSnapshot 在同一临界区读取获取序号与是否空闲：事后任何一次新的流/探针获取都
// 会改变序号，调度器据此判定轮换清理是否仍然可以完成。
func (s *transportSlot) rotationSnapshot() (seq uint64, idle bool) {
	s.idleMu.Lock()
	defer s.idleMu.Unlock()
	return s.acqSeq.Load(), s.active.Load() == 0 && s.probeActive.Load() == 0
}

// finishRotation 在精确代的空闲回收完成后清除轮换标记与预算。检查与清零必须在同一个
// genMu 临界区，并在 idleMu 下确认清理期间没有新流复用该槽位：换代与同代重拨都在
// genMu 下安装新连接并重设期限，中间解锁会让旧事件抹掉新连接的期限。
func (s *transportSlot) finishRotation(gen *slotTransport, connSeq, seq uint64) {
	if gen == nil {
		return
	}
	s.genMu.Lock()
	defer s.genMu.Unlock()
	if s.gen.Load() != gen || s.sealed || gen.state == genClosed || s.connSeq.Load() != connSeq || !s.expiring.Load() {
		return
	}
	s.idleMu.Lock()
	idle := s.active.Load() == 0 && s.probeActive.Load() == 0 && s.acqSeq.Load() == seq
	s.idleMu.Unlock()
	if !idle {
		return
	}
	s.expiring.Store(false)
	s.expireAt.Store(0)
	s.connBytes.Store(0)
}

// releaseLease 释放一个流租约；退役代归零后由这里认领关闭并交给 closeGen 执行。
func (s *transportSlot) releaseLease(gen *slotTransport) {
	if gen == nil {
		return
	}
	s.genMu.Lock()
	if gen.leases > 0 {
		gen.leases--
	}
	startClose := gen.leases == 0 && gen.state == genRetiring && !gen.finalizePending
	if startClose {
		gen.state = genClosing
		gen.closeDone = make(chan struct{})
	}
	s.genMu.Unlock()
	if startClose {
		go s.runClose(gen)
	}
}

// replaceCurrentLocked 把当前代换成新的空池并登记旧代为退役；genMu 必须已持有。
// 返回被换下的代，调用方必须在锁外完成退役与关闭。
func (s *transportSlot) replaceCurrentLocked(gen *slotTransport, reset bool) *slotTransport {
	if gen == nil || s.sealed || s.gen.Load() != gen || gen.state != genActive {
		return nil
	}
	if reset {
		s.resetRotation()
	}
	if s.newGen == nil {
		return nil
	}
	next := s.newGen()
	if next == nil {
		return nil
	}
	s.adoptLocked(gen)
	s.adoptLocked(next)
	gen.state = genRetiring
	gen.finalizePending = true
	s.gen.Store(next)
	return gen
}

// swapGeneration 在 genMu 内只完成换代：把旧代封为 retiring 并安装新代，返回待收尾的
// 旧代。旧代从此拿不到新租约；调用方须在调度锁外调用 finalizeRetiredGen 执行 Pool 调用。
func (s *transportSlot) swapGeneration(gen *slotTransport, reset bool) *slotTransport {
	s.genMu.Lock()
	old := s.replaceCurrentLocked(gen, reset)
	s.genMu.Unlock()
	return old
}

// finalizeRetiredGen 是换代 owner 的收尾入口：封住旧代的新拨号入口，按需领取临时租约
// 做空闲回收，最后清除 finalizePending 并允许租约归零时启动关闭；Pool 调用不在 genMu 内。
// 重复投递或非 owner 调用不会抢先关闭或重复执行 Pool 调用。
func (s *transportSlot) finalizeRetiredGen(gen *slotTransport, closeIdle bool) {
	if gen == nil {
		return
	}
	s.genMu.Lock()
	state, pending := gen.state, gen.finalizePending
	s.genMu.Unlock()
	if state == genClosing || state == genClosed || (state == genRetiring && !pending) {
		return
	}
	s.retireDials(gen)
	if closeIdle {
		s.closeIdleGen(gen, 0)
	}
	if state == genRetiring {
		s.finishRetireFinalize(gen)
		return
	}
	s.maybeStartClose(gen)
}

// finalizeRetired 批量收尾已换下的旧代，调用方不得持有调度锁。
func finalizeRetired(gens []*slotTransport) {
	for _, gen := range gens {
		gen.slot.finalizeRetiredGen(gen, false)
	}
}

// replaceGeneration 由槽位自己完成换代、封拨号入口和旧代回收；调用方不再接收或关闭
// 旧池。非调度路径（失效/挂起回收）通过它换代。
func (s *transportSlot) replaceGeneration(gen *slotTransport, reset bool) bool {
	old := s.swapGeneration(gen, reset)
	if old == nil {
		return false
	}
	s.finalizeRetiredGen(old, false)
	return true
}

// advanceGeneration 与 advanceGenerationReset 是 replaceGeneration 的语义化入口。
func (s *transportSlot) advanceGeneration(gen *slotTransport) bool {
	return s.replaceGeneration(gen, false)
}

// advanceGenerationReset 在换代的同时清掉连接作用域的状态，使新代不继承旧连接的
// 截止时间、字节预算与降级/到期标记。
func (s *transportSlot) advanceGenerationReset(gen *slotTransport) bool {
	return s.replaceGeneration(gen, true)
}

// sealAll 封存槽位并返回它拥有的全部未关闭代。封存后不再换代或发放租约；调用方
// 负责逐个 closeGen（关闭可以等待并发已开始的关闭）。
func (s *transportSlot) sealAll() []*slotTransport {
	s.genMu.Lock()
	s.sealed = true
	s.adoptLocked(s.gen.Load())
	out := make([]*slotTransport, 0, len(s.gens))
	for gen := range s.gens {
		out = append(out, gen)
	}
	s.genMu.Unlock()
	return out
}

// retireDials 对每一代只封一次新拨号入口；Pool 调用在 genMu 锁外执行。
func (s *transportSlot) retireDials(gen *slotTransport) {
	if gen == nil || gen.pool == nil {
		return
	}
	s.genMu.Lock()
	if gen.dialsRetired {
		s.genMu.Unlock()
		return
	}
	gen.dialsRetired = true
	s.genMu.Unlock()
	gen.pool.RetireNewDials()
}

// maybeStartClose 在退役代已由 owner 完成收尾且没有租约时认领关闭并异步执行。异步保证
// 适配器的连接关闭回调（可能位于 net/http 的锁内）不会同步重入 Pool.Close。
func (s *transportSlot) maybeStartClose(gen *slotTransport) {
	if gen == nil {
		return
	}
	s.genMu.Lock()
	if gen.state != genRetiring || gen.leases != 0 || gen.finalizePending {
		s.genMu.Unlock()
		return
	}
	gen.state = genClosing
	gen.closeDone = make(chan struct{})
	s.genMu.Unlock()
	go s.runClose(gen)
}

// finishRetireFinalize 只由完成收尾的 owner 调用：清除 finalizePending，并在租约归零时
// 认领关闭。非 owner 路径不得调用它。
func (s *transportSlot) finishRetireFinalize(gen *slotTransport) {
	if gen == nil {
		return
	}
	s.genMu.Lock()
	gen.finalizePending = false
	if gen.state != genRetiring || gen.leases != 0 {
		s.genMu.Unlock()
		return
	}
	gen.state = genClosing
	gen.closeDone = make(chan struct{})
	s.genMu.Unlock()
	go s.runClose(gen)
}

// closeGen 是关闭一代的唯一入口。已有关闭进行中时等待其完成；否则由调用方认领并
// 同步执行（Transport.Close 需要等待全部资源释放）。
func (s *transportSlot) closeGen(gen *slotTransport) error {
	if gen == nil {
		return nil
	}
	s.genMu.Lock()
	switch gen.state {
	case genClosed:
		err := gen.closeErr
		s.genMu.Unlock()
		return err
	case genClosing:
		done := gen.closeDone
		s.genMu.Unlock()
		if done != nil {
			<-done
		}
		s.genMu.Lock()
		err := gen.closeErr
		s.genMu.Unlock()
		return err
	default:
		gen.state = genClosing
		gen.closeDone = make(chan struct{})
	}
	s.genMu.Unlock()
	s.runClose(gen)
	s.genMu.Lock()
	err := gen.closeErr
	s.genMu.Unlock()
	return err
}

// runClose 执行一代的物理关闭并发布完成状态；每代只会有一个 runClose 在运行。
func (s *transportSlot) runClose(gen *slotTransport) {
	s.retireDials(gen)
	var err error
	if gen.pool != nil {
		err = gen.pool.Close()
	}
	s.genMu.Lock()
	gen.conn.Store(nil)
	gen.poolAlive.Store(false)
	gen.closeErr = err
	gen.state = genClosed
	done := gen.closeDone
	delete(s.gens, gen)
	s.genMu.Unlock()
	if done != nil {
		close(done)
	}
	if err != nil {
		log.Debug("[TRANSPORT] pool close failed", "err", err)
	}
}

// takeConnLocked 认领一代的连接身份：赢下 CAS 之后只有赢家有权关闭它。genMu 必须已持有。
func (s *transportSlot) takeConnLocked(gen *slotTransport, expect *Conn) *Conn {
	if gen == nil || gen.state >= genClosing {
		return nil
	}
	if expect == nil {
		expect = gen.conn.Load()
		if expect == nil {
			return nil
		}
	}
	if !gen.conn.CompareAndSwap(expect, nil) {
		return nil
	}
	gen.poolAlive.Store(false)
	s.connSeq.Add(1)
	return expect
}

// retireDegradedGeneration 在 genMu 下同时校验目标代、连接版本与降级结论仍成立后，
// 换下这一代。同代重拨、连接摘除或 degradation 恢复都会让旧决策失效并返回 nil。
func (s *transportSlot) retireDegradedGeneration(gen *slotTransport, connSeq uint64) *slotTransport {
	s.genMu.Lock()
	defer s.genMu.Unlock()
	if s.sealed || gen == nil || s.gen.Load() != gen || gen.state != genActive ||
		!s.degraded.Load() || s.connSeq.Load() != connSeq {
		return nil
	}
	return s.replaceCurrentLocked(gen, true)
}

// retireGeneration 让一代作废：它的连接正在关闭（适配器回收时经 Gen.Retire 调用，换代先于
// 实际关闭，使 close_notify 阻塞期间迟到的拨号看不到旧身份）。只有赢得连接身份 CAS 的
// 调用者会执行，因此同一条连接不会作废两代。
func (s *transportSlot) retireGeneration(gen *slotTransport, conn *Conn) {
	if gen == nil {
		return
	}
	s.genMu.Lock()
	claimed := s.takeConnLocked(gen, conn)
	s.genMu.Unlock()
	if claimed != nil {
		s.retireClaimedGeneration(gen, false)
	}
}

// retireClaimedGeneration 在连接身份已被认领后把这一代交给所有者：当前代换成新代，
// 非当前代只做退役登记；最后一个租约释放时统一回收。closeIdle 只在非适配器回调路径
// 使用，回调里不能同步重入 net/http 的 CloseIdleConnections。
func (s *transportSlot) retireClaimedGeneration(gen *slotTransport, closeIdle bool) {
	if gen == nil {
		return
	}
	s.genMu.Lock()
	old, owner := s.retireClaimedLocked(gen)
	s.genMu.Unlock()
	s.finishClaimedRetire(gen, old, closeIdle, owner)
}

// retireClaimedLocked 必须在已持 genMu 且连接身份已认领后调用，返回被换下的代与本次
// 调用是否成为该代的收尾 owner。
func (s *transportSlot) retireClaimedLocked(gen *slotTransport) (*slotTransport, bool) {
	old := s.replaceCurrentLocked(gen, true)
	if old != nil {
		return old, true
	}
	s.adoptLocked(gen)
	if s.gen.Load() != gen && gen.state == genActive {
		gen.state = genRetiring
		gen.finalizePending = true
		return nil, true
	}
	return nil, false
}

// finishClaimedRetire 在锁外封住新拨号入口并按需启动租约归零后的关闭。
func (s *transportSlot) finishClaimedRetire(gen, old *slotTransport, closeIdle, owner bool) {
	if owner {
		s.finalizeRetiredGen(gen, old != nil && closeIdle)
		return
	}
	s.genMu.Lock()
	pending := gen.finalizePending
	s.genMu.Unlock()
	if pending {
		return
	}
	s.retireDials(gen)
	s.maybeStartClose(gen)
}

// retireConnForRetry 退役本流提交时所用的那一代但不硬关连接：仍是当前代就换成新代并
// 封住旧池的新拨号入口，旧连接由最后一个租约释放时统一关闭。返回 false 表示没有可退役
// 的代（流尚未提交、槽位已封存或没有新代可换）。
func (s *transportSlot) retireConnForRetry(gen *slotTransport) bool {
	if gen == nil || gen.pool == nil {
		return false
	}
	s.genMu.Lock()
	old := s.replaceCurrentLocked(gen, true)
	owner := old != nil
	if old == nil {
		s.adoptLocked(gen)
		if s.gen.Load() != gen && gen.state == genActive {
			gen.state = genRetiring
			gen.finalizePending = true
			owner = true
		}
	}
	retired := old != nil || gen.state == genRetiring || gen.state == genClosing || gen.state == genClosed || s.gen.Load() != gen
	pending := gen.finalizePending
	s.genMu.Unlock()
	if owner {
		s.finalizeRetiredGen(gen, false)
		return true
	}
	if retired && !pending {
		s.retireDials(gen)
		s.maybeStartClose(gen)
	}
	return retired
}

// invalidateConnIf 按连接身份失效：只对仍是槽位当前活动代的连接执行；expect 是当前身份时
// 先换代再关闭，已被同代重拨顶替时只关闭 expect 自身，绝不碰替代连接。已退役代返回 false，
// 同一令牌只由一个调用者认领。
func (s *transportSlot) invalidateConnIf(gen *slotTransport, expect *Conn, reason string) bool {
	if gen == nil || expect == nil {
		return false
	}
	s.genMu.Lock()
	// 软退役已经是旧代唯一的关闭路径：对退役代判死只能丢弃结论。身份认领与活动代校验
	// 必须在同一临界区完成，否则软退役可以在这两步之间把旧代换走。
	if s.gen.Load() != gen || gen.state != genActive || !expect.claimInvalidation() {
		s.genMu.Unlock()
		return false
	}
	sc := s.takeConnLocked(gen, expect)
	if sc == nil {
		s.genMu.Unlock()
		_ = expect.Close()
	} else {
		old, owner := s.retireClaimedLocked(gen)
		s.genMu.Unlock()
		s.finishClaimedRetire(gen, old, true, owner)
		_ = sc.Close()
	}
	log.Info("[TRANSPORT] connection invalidated",
		"slot", s.idx,
		"active_streams", s.active.Load(),
		"reason", reason)
	return true
}

// invalidatePool 是缺少连接身份时的兜底：换代并封住这一代的拨号入口；旧代保留到
// 最后一个租约释放，由所有者关闭，不能硬关同代其他连接正在承载的流。
func (s *transportSlot) invalidatePool(gen *slotTransport, reason string) bool {
	// 池里没有活连接时失效没有对象：既清不掉也可能把一个正在起重拨的代换掉。
	if gen == nil || gen.pool == nil || s.gen.Load() != gen || !gen.pool.ConnAlive() {
		return false
	}
	s.genMu.Lock()
	old := s.replaceCurrentLocked(gen, true)
	s.genMu.Unlock()
	if old == nil {
		return false
	}
	s.finalizeRetiredGen(old, false)
	log.Info("[TRANSPORT] connection invalidated",
		"slot", s.idx,
		"active_streams", s.active.Load(),
		"reason", reason)
	return true
}

// retireIdleConn 退役一条已不可能再被复用的空闲连接：只做摘身份与换代的状态变更，返回
// 需要在锁外收尾的退役代事件。旧池由所有者在租约归零后关闭。
func (s *transportSlot) retireIdleConn(gen *slotTransport) (retireGenEvent, bool) {
	if gen == nil || gen.slot != s {
		return retireGenEvent{}, false
	}
	s.genMu.Lock()
	sc := s.takeConnLocked(gen, nil)
	if sc == nil {
		s.genMu.Unlock()
		return retireGenEvent{}, false
	}
	old, owner := s.retireClaimedLocked(gen)
	s.genMu.Unlock()
	if !owner {
		s.maybeStartClose(gen)
		return retireGenEvent{}, false
	}
	return retireGenEvent{gen: gen, closeIdle: old != nil}, true
}
