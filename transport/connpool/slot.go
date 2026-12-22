package connpool

import (
	"io"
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
	// 连接轮换基准时长，供迟到的拨号判断是否该重置轮换状态。
	connLifetime time.Duration

	// inflight 是仍绑定在这一代上的池流数：流提交 RoundTrip 前绑定，流结束或入口拒绝
	// 改投新一代时解绑。退役代归零后回收旧池；Close 时兜底关闭尚未排空的退役代。
	inflight atomic.Int64
	// retired 表示本代已被换下、不再接收新流；由槽位的回收路径设置。
	retired atomic.Bool
	// drainedClosed 让"最后一个流离开"与退役方并发触发的排空回收只关闭一次旧池。
	drainedClosed atomic.Bool
}

// transportSlot 承载一条连接，以及调度与连接生命周期所作用的状态。
type transportSlot struct {
	// 预分配数组中的稳定索引，仅用于统计上报。
	idx int

	// 当前一代连接池，读取一律走 generation()/pool()。
	gen atomic.Pointer[slotTransport]
	// 按构造参数重建一代，供 advanceGeneration 使用；为零表示没有池可换。
	newGen func() *slotTransport
	// genMu 串行化换代与 Close 的封存：封存后 advanceGeneration 不再造新池，
	// 并发的 RegisterConn 也不会再重置槽位的连接状态。
	genMu  sync.Mutex
	sealed bool

	// retiredMu 保护 retiredPools：已被换下但仍可能有流引用或等待排空的代。调度器不再
	// 持有它们，必须由槽位记着，否则旧池（尤其 h2）会脱离生命周期、等到空闲超时才回收。
	retiredMu    sync.Mutex
	retiredPools map[*slotTransport]struct{}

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

// RegisterConn 实现 Gen：登记这一代当前的连接身份，并按代重置轮换状态。
func (g *slotTransport) RegisterConn(c io.Closer) *Conn {
	if g == nil {
		return nil
	}
	tok := NewConn(c)
	// 用 Swap 而非 Store：归还非 nil 说明这一代已登记过连接——连接满流时 net/http 会
	// 丢掉 persistConn 再拨一条，MaxConnsPerHost=1 挡不住。
	if g.conn.Swap(tok) != nil && (g.pool == nil || !g.pool.SameGenerationRedial()) {
		stats.RecordSecondConnInGeneration()
		log.Warn("[TRANSPORT] second connection dialed in one generation",
			"slot", g.slot.idx,
			"active_streams", g.slot.active.Load())
	}
	// 只有仍是当前一代时才重置轮换状态：新一代的轮换状态不能被迟到的拨号抹掉。
	if !g.slot.resetConnIfCurrent(g, g.connLifetime) {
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

// Pool 实现 Gen。
func (g *slotTransport) Pool() Pool {
	if g == nil {
		return nil
	}
	return g.pool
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
}

// resetConnIfCurrent 与换代串行：迟到的拨号不能把旧连接的状态写进新代。
func (s *transportSlot) resetConnIfCurrent(gen *slotTransport, connLifetime time.Duration) bool {
	s.genMu.Lock()
	defer s.genMu.Unlock()
	if s.sealed || s.gen.Load() != gen {
		return false
	}
	s.resetConn(connLifetime)
	return true
}

func (s *transportSlot) acquireStream() {
	s.idleMu.Lock()
	s.active.Add(1)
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

// poolAlive 报告这一代是否还有可用连接。尚未登记身份或适配器无法回报身份时，降级判定与
// 复核必须退到池粒度信号上。
func (s *transportSlot) poolAlive() bool {
	p := s.pool()
	return p != nil && p.ConnAlive()
}

// advanceGeneration 把当前一代换成全新的空池，使下一条 Open 只能拨号。判死只关得掉底层
// 连接，池何时把连接移出取决于标准库内部调度。
func (s *transportSlot) advanceGeneration(gen *slotTransport) bool {
	return s.advanceGenerationLocked(gen, false)
}

// advanceGenerationReset 在换代的同时清掉连接作用域的状态：调用方用它保证新代不继承
// 旧连接的截止时间、字节预算与降级/到期标记，且重置与换代对 RegisterConn 是原子的。
func (s *transportSlot) advanceGenerationReset(gen *slotTransport) bool {
	return s.advanceGenerationLocked(gen, true)
}

func (s *transportSlot) advanceGenerationLocked(gen *slotTransport, reset bool) bool {
	if gen == nil {
		return false
	}
	s.genMu.Lock()
	defer s.genMu.Unlock()
	if s.sealed || s.gen.Load() != gen {
		return false
	}
	if reset {
		s.resetRotation()
	}
	if s.newGen == nil {
		return false
	}
	s.gen.Store(s.newGen())
	return true
}

// seal 封存槽位并返回当前一代：之后不再换代或接受新流提交，调用方负责在锁外关闭返回的池。
func (s *transportSlot) seal() *slotTransport {
	s.genMu.Lock()
	defer s.genMu.Unlock()
	s.sealed = true
	return s.gen.Load()
}

// sendableGeneration 返回可提交新流的一代；槽位已随 Close 封存时返回 nil。
func (s *transportSlot) sendableGeneration() *slotTransport {
	s.genMu.Lock()
	defer s.genMu.Unlock()
	if s.sealed {
		return nil
	}
	return s.gen.Load()
}

// takeConn 认领一代的连接身份：赢下 CAS 之后只有赢家有权关闭它。expect 为 nil 时认领该代
// 当前连接；返回 nil 表示这一代已无连接。
func (s *transportSlot) takeConn(gen *slotTransport, expect *Conn) *Conn {
	if gen == nil {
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
	return expect
}

// retireGeneration 让一代作废：它的连接正在关闭（适配器回收时经 Gen.Retire 调用，换代先于
// 实际关闭，使 close_notify 阻塞期间迟到的拨号看不到旧身份）。只有赢得连接身份 CAS 的
// 调用者会执行，因此同一条连接不会作废两代。
func (s *transportSlot) retireGeneration(gen *slotTransport, conn *Conn) {
	if s.takeConn(gen, conn) != nil {
		s.retireClaimedGeneration(gen, false)
	}
}

// retireClaimedGeneration 在连接身份已被认领后推进槽位代并永久关闭旧池的拨号入口。
// closeIdle 只给不来自适配器关闭回调的路径使用：net/http 的连接关闭可能正位于
// CloseIdleConnections 的锁内，在那里重入会死锁。
func (s *transportSlot) retireClaimedGeneration(gen *slotTransport, closeIdle bool) {
	if gen == nil {
		return
	}
	if s.gen.Load() == gen && s.advanceGenerationReset(gen) {
		if gen.pool != nil {
			gen.pool.RetireNewDials()
			// closeIdle=false 来自适配器的连接关闭回调，不能在这里同步回收旧池（会重入
			// net/http 的锁）；这种代已经没有可复用的连接，不需要登记排空回收。
			if closeIdle {
				gen.pool.CloseIdleConnections()
				s.markGenRetired(gen)
			}
		}
		return
	}
	// 槽位已经提前换代或封存，但这条连接所在的旧池仍须停止接受新拨号。
	if gen.pool != nil {
		gen.pool.RetireNewDials()
	}
}

// invalidateConnIf 按连接身份失效：expect 仍是当前身份时先换代再关闭；已被同代重拨顶替或
// 属于旧代时只关闭 expect 自身，绝不碰当前代的新连接。同一令牌只由一个调用者认领。
func (s *transportSlot) invalidateConnIf(gen *slotTransport, expect *Conn, reason string) bool {
	if gen == nil || expect == nil || !expect.claimInvalidation() {
		return false
	}
	sc, ok := s.retireConn(gen, expect)
	if !ok {
		sc = expect
	}
	_ = sc.Close()
	log.Info("[TRANSPORT] connection invalidated",
		"slot", s.idx,
		"active_streams", s.active.Load(),
		"reason", reason)
	return true
}

// retireConnForRetry 把本流提交的那一代退役给重试用：若它仍是当前代就换到新一代并
// 封住旧池的拨号入口，让下一次 Open 不会再用它；绝不关闭底层连接，旧连接上仍在飞的
// 流继续运行，各自结束后由连接层排空（h3）或旧池空闲超时（h2）回收。
func (s *transportSlot) retireConnForRetry(gen *slotTransport) bool {
	if gen == nil || gen.pool == nil {
		return false
	}
	// 先换代再封旧池入口，与硬失效同序：代已换掉后滑入的 RoundTrip 会在入口被拒并
	// 改投新一代，不会落到旧连接上。
	advanced := s.advanceGenerationReset(gen)
	gen.pool.RetireNewDials()
	if advanced || gen.retired.Load() {
		s.markGenRetired(gen)
	}
	// 换代成功，或这一代此前已经被换掉：下一次 Open 都不会再用到它。
	return advanced || s.gen.Load() != gen
}

// markGenRetired 把一代登记为已退役：记入槽位的退役代集合（供仍持有该代的流排空后
// 回收，也供 Transport.Close 兜底），并在已无流时立刻回收旧池。
func (s *transportSlot) markGenRetired(gen *slotTransport) {
	if gen == nil || gen.pool == nil || gen.drainedClosed.Load() {
		return
	}
	s.retiredMu.Lock()
	if gen.drainedClosed.Load() {
		s.retiredMu.Unlock()
		return
	}
	if s.retiredPools == nil {
		s.retiredPools = make(map[*slotTransport]struct{})
	}
	s.retiredPools[gen] = struct{}{}
	s.retiredMu.Unlock()
	gen.retired.Store(true)
	gen.closeRetiredIfDrained()
}

func (s *transportSlot) forgetRetired(gen *slotTransport) {
	s.retiredMu.Lock()
	delete(s.retiredPools, gen)
	s.retiredMu.Unlock()
}

// takeRetired 取出全部尚未回收的退役代并清空登记：Transport.Close 用它在关闭传输时
// 一并关闭仍被流引用的旧池。仍在飞流的退役代之后由最后一个流的 finish 再调用池的
// Close；Pool.Close 必须幂等。
func (s *transportSlot) takeRetired() []*slotTransport {
	s.retiredMu.Lock()
	defer s.retiredMu.Unlock()
	if len(s.retiredPools) == 0 {
		return nil
	}
	out := make([]*slotTransport, 0, len(s.retiredPools))
	for gen := range s.retiredPools {
		out = append(out, gen)
	}
	s.retiredPools = nil
	return out
}

// closeRetiredIfDrained 在退役代已无绑定流时回收旧池：h2 通过 CloseIdleConnections 收掉
// 已空闲的旧连接，h3 则释放其 QUIC transport/socket。与换代方、最后一个流并发调用时由
// drainedClosed 保证只执行一次。不在适配器关闭回调内同步调用（见 retireClaimedGeneration）。
func (g *slotTransport) closeRetiredIfDrained() {
	if g == nil || g.pool == nil || !g.retired.Load() || g.inflight.Load() != 0 {
		return
	}
	if !g.drainedClosed.CompareAndSwap(false, true) {
		return
	}
	if err := g.pool.Close(); err != nil {
		log.Debug("[TRANSPORT] retired pool close failed", "err", err)
	}
	if g.slot != nil {
		g.slot.forgetRetired(g)
	}
}

// invalidatePool 是缺少连接身份时的兜底：只换代并封住这一代的拨号入口，旧池里的连接
// 按各自的在飞流排空回收。不能硬关整代——同代可能并存多条连接（h3 重拨），关整池会
// 打断其它流正在使用的健康连接。
func (s *transportSlot) invalidatePool(gen *slotTransport, reason string) bool {
	// 池里没有活连接时失效没有对象：既清不掉也可能把一个正在起重拨的代换掉。
	if gen == nil || s.gen.Load() != gen || !gen.pool.ConnAlive() {
		return false
	}
	if !s.advanceGenerationReset(gen) {
		return false
	}
	gen.pool.RetireNewDials()
	s.markGenRetired(gen)
	log.Info("[TRANSPORT] connection invalidated",
		"slot", s.idx,
		"active_streams", s.active.Load(),
		"reason", reason)
	return true
}

// retireIdleConn 退役一条已不可能再被复用的空闲连接：摘身份、换代，但不硬关底层连接。
// 扫掠与 Open 的 active+1 之间没有互斥，硬关会打断一条刚起步、尚未在池里登记的流；
// CloseIdleConnections 只关真正空闲的连接，其余的由池在自己的空闲超时后关闭。
func (s *transportSlot) retireIdleConn(gen *slotTransport, reason string) bool {
	if _, ok := s.retireConn(gen, nil); !ok {
		return false
	}
	log.Info("[TRANSPORT] idle connection retired",
		"slot", s.idx,
		"active_streams", s.active.Load(),
		"reason", reason)
	return true
}

// retireConn 认领这一代的连接身份并换到新一代，返回赢得 CAS 的连接。expect 非 nil 时只在
// 身份仍是它时才认领。只关池里的空闲连接：是否硬关底层连接由调用方按判死结论决定。
func (s *transportSlot) retireConn(gen *slotTransport, expect *Conn) (*Conn, bool) {
	sc := s.takeConn(gen, expect)
	if sc == nil {
		return nil, false
	}
	// 只有这一代仍是当前一代时才清状态并换代；旧池无论换代是否成功都不能再接受新拨号。
	s.retireClaimedGeneration(gen, true)
	return sc, true
}
