package connpool

import (
	"sync"
	"time"

	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/stats"
)

// h3 的连接形状固定：一个池、常态一个槽位、至多两个。第二个槽位只在两种情况下出现——
// 到期的槽位需要一个替身才能排空，或单条连接的在飞流吃满基准。h3 不区分 priority/bulk：
// QUIC 的多路复用让同一连接承载所有流量，用第二条连接只为换掉旧连接或扩并发。
const h3MaxSlots = 2

type h3Scheduler struct {
	mu      sync.Mutex
	slots   []*transportSlot
	live    int
	rot     rotator
	crowdAt int32
	// canReverify 表示引擎配置了探测令牌；没有复核手段时不得按嫌疑标记槽位。
	canReverify bool
	// onGrow 把调度器内部的生长事件回传给引擎记账；nil 表示不记账。
	onGrow func(live int, reason string)
}

func newH3Scheduler(slots []*transportSlot, crowdAt int32, rot rotator, canReverify bool) *h3Scheduler {
	if len(slots) == 0 {
		panic("connpool: h3 scheduler needs at least one slot")
	}
	// 轮换时钟与字节 epoch 共用同一个起算点，时间预算不能缺席：Timeouts.Normalize 已经
	// 保证 ConnLifetime 为正，这里只把契约钉在构造器上。
	if rot.connLifetime <= 0 {
		panic("connpool: h3 rotation needs a positive conn lifetime")
	}
	slots = slots[:min(len(slots), h3MaxSlots)]
	for i, s := range slots {
		s.idx = i
	}
	return &h3Scheduler{slots: slots, live: 1, rot: rot, crowdAt: crowdAt, canReverify: canReverify}
}

// Acquire 实现 Scheduler：所有未到期槽位都吃满基准时才为容量再拨一条。
func (s *h3Scheduler) Acquire(_ bool) *transportSlot {
	s.mu.Lock()
	if s.crowdedLocked() {
		s.growLocked("crowding")
	}
	slot := s.pickLocked()
	slot.acquireStream()
	s.mu.Unlock()
	return slot
}

// AcquireProbe 实现 Scheduler：探针只占槽位，不触发拥挤生长，也不计业务调度统计。
func (s *h3Scheduler) AcquireProbe(_ bool) *transportSlot {
	s.mu.Lock()
	slot := s.pickLocked()
	slot.acquireProbe()
	s.mu.Unlock()
	return slot
}

// Grow 实现 Scheduler：h3 的形状变化都在 Acquire/Tick 内部完成。
func (s *h3Scheduler) Grow(bool) (string, int32) { return "", 0 }

// CloseIdle 实现 Scheduler。
func (s *h3Scheduler) CloseIdle() []*slotTransport {
	s.mu.Lock()
	idle := make([]*transportSlot, 0, s.live)
	for i := range s.live {
		if !s.slots[i].inUse() {
			idle = append(idle, s.slots[i])
		}
	}
	s.mu.Unlock()

	// 关连接不能持锁：Pool.CloseIdleConnections 会等传输层收尾。
	for _, sl := range idle {
		if p := sl.pool(); p != nil {
			p.CloseIdleConnections()
		}
	}

	s.mu.Lock()
	retired := s.drainLocked()
	retired = append(retired, s.shrinkIdleLocked()...)
	s.mu.Unlock()
	return retired
}

// Tick 实现 Scheduler：只做排空与时间轮换，没有健康评估。
func (s *h3Scheduler) Tick(now time.Time, _ time.Duration) {
	s.mu.Lock()
	retired := s.drainLocked()
	s.armDeadlinesLocked(now)
	s.rotateLocked(now)
	s.mu.Unlock()
	closePools(retired)
}

// armDeadlinesLocked 给"已经拨通、还没起算轮换时钟"的槽位盖上截止时间。h3 观测不到连接
// 身份（适配器不登记身份、GotConn 只回一个假连接），时钟只能按池的存活信号起算，这也是
// h3 轮换唯一的触发器。
func (s *h3Scheduler) armDeadlinesLocked(now time.Time) {
	for i := range s.live {
		sl := s.slots[i]
		if !sl.poolAlive() {
			// 连接不在了（还没拨通，或被空闲回收/静默断开）：轮换时钟随之作废，重拨出来的
			// 新连接重新起算，不会继承旧连接的截止时间与字节预算。
			sl.expireAt.Store(0)
			sl.connBytes.Store(0)
			continue
		}
		if sl.expireAt.Load() != 0 {
			continue
		}
		// 两个预算共用同一个 epoch：跟随时钟一起清空这一代的字节数，同代内重拨换掉底层
		// 连接后，旧连接累计的字节不能算到新连接头上。
		sl.connBytes.Store(0)
		sl.expireAt.Store(now.Add(rotationLifetime(s.rot.connLifetime)).UnixNano())
	}
}

// OnSuspend 实现 Scheduler：h3 只标记待复核，不退役连接。
func (s *h3Scheduler) OnSuspend(_ time.Time) (armed, retired int) {
	return armSuspects(s.LiveSlots(), s.canReverify), 0
}

// Stats 实现 Scheduler。h3 不区分池：全部数字填 priority，bulk 留零。
func (s *h3Scheduler) Stats() SchedStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	live := make([]*transportSlot, s.live)
	copy(live, s.slots[:s.live])
	st := PoolStats{Live: s.live, Status: slotStatusString(live)}
	for _, sl := range live {
		if sl.poolAlive() {
			st.Conns++
		}
		st.Active += int(sl.active.Load())
	}
	return SchedStats{Priority: st}
}

// LiveSlots 实现 Scheduler。
func (s *h3Scheduler) LiveSlots() []LiveSlot {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]LiveSlot, 0, s.live)
	for _, sl := range s.slots[:s.live] {
		out = append(out, LiveSlot{Pool: "h3", Slot: sl})
	}
	return out
}

// Slots 实现 Scheduler。
func (s *h3Scheduler) Slots() []*transportSlot {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*transportSlot, len(s.slots))
	copy(out, s.slots)
	return out
}

// crowdedLocked 报告是否值得为容量再拨一条连接：没有到期槽位，且每条在跑的都吃满基准。
func (s *h3Scheduler) crowdedLocked() bool {
	if s.live >= len(s.slots) {
		return false
	}
	for i := range s.live {
		sl := s.slots[i]
		if sl.expiring.Load() || sl.active.Load() < s.crowdAt {
			return false
		}
	}
	return true
}

// pickLocked 选未到期且最清闲的槽位；替身还没建好时退回在飞最少的一个，开流永不失败。
func (s *h3Scheduler) pickLocked() *transportSlot {
	var best *transportSlot
	var bestActive int32
	for i := range s.live {
		sl := s.slots[i]
		if sl.expiring.Load() {
			continue
		}
		if a := sl.active.Load(); best == nil || a < bestActive {
			best, bestActive = sl, a
		}
	}
	if best != nil {
		return best
	}
	for i := range s.live {
		sl := s.slots[i]
		if a := sl.active.Load(); best == nil || a < bestActive {
			best, bestActive = sl, a
		}
	}
	return best
}

// rotateLocked 按时间到期：标记 expiring 让新流绕开，再给它一个替身，使老连接能在
// 没有在飞流时被排空。至多一个槽位处于 expiring，否则排空会失去承接方。
func (s *h3Scheduler) rotateLocked(now time.Time) {
	for i := range s.live {
		if s.slots[i].expiring.Load() {
			return // 已有到期槽位在排空：本轮推迟
		}
	}
	for i := range s.live {
		sl := s.slots[i]
		if !sl.poolAlive() {
			continue
		}
		if !s.rot.due(sl, now) {
			continue
		}
		sl.expiring.Store(true)
		log.Info("[TRANSPORT] h3 slot expiring",
			"slot", sl.idx,
			"active_streams", sl.active.Load())
		if s.live < len(s.slots) {
			s.growLocked("rotation")
		}
		return
	}
}

func (s *h3Scheduler) growLocked(reason string) {
	if s.live >= len(s.slots) {
		return
	}
	sl := s.slots[s.live]
	sl.resetRotation()
	s.live++
	stats.RecordSlotGrownH3()
	if s.onGrow != nil {
		s.onGrow(s.live, reason)
	}
	log.Info("[TRANSPORT] h3 slot grown", "reason", reason, "slot", sl.idx, "live", s.live)
}

// drainLocked 移除已排空的到期槽位，返回被换下的代。最后一个槽位不能移除——开流必须
// 永远有落点，它原地换代。
func (s *h3Scheduler) drainLocked() []*slotTransport {
	var retired []*slotTransport
	i := 0
	for i < s.live {
		sl := s.slots[i]
		if !sl.expiring.Load() || sl.inUse() {
			i++
			continue
		}
		if s.live == 1 {
			retired = append(retired, s.rotateInPlaceLocked(sl)...)
			i++
			continue
		}
		retired = append(retired, s.dropLocked(i)...)
	}
	return retired
}

// shrinkIdleLocked 移除空闲的非到期槽位：容量回落后不该留着第二条连接。有槽位在排空时
// 一个也不收回——另一个是它唯一的承接方。
func (s *h3Scheduler) shrinkIdleLocked() []*slotTransport {
	var retired []*slotTransport
	for s.live > 1 && !s.expiringLocked() {
		dropped := false
		for i := range s.live {
			sl := s.slots[i]
			if sl.expiring.Load() || sl.inUse() {
				continue
			}
			retired = append(retired, s.dropLocked(i)...)
			dropped = true
			break
		}
		if !dropped {
			break
		}
	}
	return retired
}

func (s *h3Scheduler) expiringLocked() bool {
	for i := range s.live {
		if s.slots[i].expiring.Load() {
			return true
		}
	}
	return false
}

// rotateInPlaceLocked 换代并复位连接作用域状态：位置不变，等于原地换一条新连接。
func (s *h3Scheduler) rotateInPlaceLocked(sl *transportSlot) []*slotTransport {
	retiring := sl.expiring.Load()
	var retired []*slotTransport
	if gen := sl.generation(); gen != nil && sl.advanceGeneration(gen) {
		retired = append(retired, gen)
	}
	sl.resetRotation()
	if retiring {
		stats.RecordConnRotated()
	}
	return retired
}

// dropLocked 把位置 i 的槽位移出活跃区间，槽位对象留在数组里等下次生长。调用方必须保证
// 该槽位已无在飞流，且移除后仍有其它存活槽位。
func (s *h3Scheduler) dropLocked(i int) []*slotTransport {
	sl := s.slots[i]
	retired := s.rotateInPlaceLocked(sl)
	last := s.live - 1
	if i != last {
		s.slots[i], s.slots[last] = s.slots[last], s.slots[i]
	}
	s.live--
	log.Info("[TRANSPORT] h3 slot dropped", "slot", sl.idx, "live", s.live)
	return retired
}
