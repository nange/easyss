package connpool

import (
	"sync"
	"time"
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

// Acquire 实现 scheduler：所有未到期槽位都吃满基准时才为容量再拨一条。
func (s *h3Scheduler) Acquire(req acquireRequest) (*transportSlot, []schedEvent) {
	s.mu.Lock()
	var events []schedEvent
	if !req.probe && s.crowdedLocked() {
		events = append(events, s.growLocked("crowding")...)
	}
	slot := s.pickLocked()
	if req.probe {
		slot.acquireProbe()
	} else {
		slot.acquireStream()
	}
	s.mu.Unlock()
	return slot, events
}

// CloseIdle 实现 scheduler：排空、缩容以及最后剩余的空闲槽位都通过原地换代完成。
// 旧代被换下后无法再接新流，由 owner 在锁外关闭，不再调用 void CloseIdleConnections。
func (s *h3Scheduler) CloseIdle() []schedEvent {
	s.mu.Lock()
	var idle []idleSlot
	for i := range s.live {
		if sl := s.slots[i]; !sl.inUse() {
			idle = append(idle, idleSlot{slot: sl, gen: sl.generation()})
		}
	}
	events := s.drainLocked()
	events = append(events, s.shrinkIdleLocked()...)
	retired := make(map[*slotTransport]struct{}, len(events))
	for _, ev := range events {
		if re, ok := ev.(retireGenEvent); ok && re.gen != nil {
			retired[re.gen] = struct{}{}
		}
	}
	for _, entry := range idle {
		if entry.gen == nil {
			continue
		}
		if _, ok := retired[entry.gen]; ok {
			continue
		}
		if entry.slot.generation() != entry.gen || entry.slot.inUse() {
			continue // 已被排空/缩容换下，或快照后又有流进入
		}
		if old, rotated := s.rotateInPlaceLocked(entry.slot); old != nil {
			retired[old] = struct{}{}
			events = append(events, retireGenEvent{gen: old, rotated: rotated})
		}
	}
	s.mu.Unlock()
	return events
}

// Cutover 原地换下所有槽位的当前代，不改变 live 区间。在飞流留在旧代，新流只落到
// 新代；旧代由 owner 在租约归零后关闭。
func (s *h3Scheduler) Cutover() []schedEvent {
	s.mu.Lock()
	var events []schedEvent
	for _, sl := range s.slots {
		if old, rotated := s.rotateInPlaceLocked(sl); old != nil {
			events = append(events, retireGenEvent{gen: old, rotated: rotated})
		}
	}
	s.mu.Unlock()
	return events
}

// Tick 实现 scheduler：只做排空、时间轮换与到期计算，没有健康评估。
func (s *h3Scheduler) Tick(now time.Time, _ time.Duration) []schedEvent {
	s.mu.Lock()
	events := s.drainLocked()
	s.armDeadlinesLocked(now)
	events = append(events, s.rotateLocked(now)...)
	s.mu.Unlock()
	return events
}

// armDeadlinesLocked 给尚无连接身份、还没起算轮换时钟的槽位按池存活信号兜底盖上截止时间；
// 正常连接已在 RegisterConn 时按真实登记时间起算。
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

// OnSuspend 实现 scheduler：h3 只标记待复核，不退役连接。
func (s *h3Scheduler) OnSuspend(_ time.Time) []schedEvent {
	s.mu.Lock()
	live := make([]*transportSlot, s.live)
	copy(live, s.slots[:s.live])
	s.mu.Unlock()
	slots := make([]LiveSlot, 0, len(live))
	for _, sl := range live {
		slots = append(slots, LiveSlot{Pool: "h3", Slot: sl})
	}
	return []schedEvent{suspendEvent{armed: armSuspects(slots, s.canReverify)}}
}

// Snapshot 实现 scheduler：h3 不区分池，返回一个中性的 primary 池视图。
func (s *h3Scheduler) Snapshot() schedSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	live := make([]*transportSlot, s.live)
	copy(live, s.slots[:s.live])
	st := PoolSnapshot{Name: "primary", Live: s.live, Status: slotStatusString(live)}
	for _, sl := range live {
		if sl.hasConnSignal() {
			st.Conns++
		}
		st.Active += int(sl.active.Load())
	}
	return schedSnapshot{Pools: []PoolSnapshot{st}}
}

// Slots 实现 scheduler。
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
func (s *h3Scheduler) rotateLocked(now time.Time) []schedEvent {
	for i := range s.live {
		if s.slots[i].expiring.Load() {
			return nil // 已有到期槽位在排空：本轮推迟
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
		events := []schedEvent{schedLogEvent{
			level: schedLogInfo,
			msg:   "[TRANSPORT] h3 slot expiring",
			args:  []any{"slot", sl.idx, "active_streams", sl.active.Load()},
		}}
		if s.live < len(s.slots) {
			events = append(events, s.growLocked("rotation")...)
		}
		return events
	}
	return nil
}

func (s *h3Scheduler) growLocked(reason string) []schedEvent {
	if s.live >= len(s.slots) {
		return nil
	}
	sl := s.slots[s.live]
	sl.resetRotation()
	s.live++
	return []schedEvent{growEvent{slotIdx: sl.idx, live: s.live, reason: reason}}
}

// drainLocked 移除已排空的到期槽位，返回锁外待收尾的事件。最后一个槽位不能移除——
// 开流必须永远有落点，它原地换代。
func (s *h3Scheduler) drainLocked() []schedEvent {
	var events []schedEvent
	i := 0
	for i < s.live {
		sl := s.slots[i]
		if !sl.expiring.Load() || sl.inUse() {
			i++
			continue
		}
		if s.live == 1 {
			if old, rotated := s.rotateInPlaceLocked(sl); old != nil {
				events = append(events, retireGenEvent{gen: old, rotated: rotated})
			}
			i++
			continue
		}
		events = s.dropLocked(i, events)
	}
	return events
}

// shrinkIdleLocked 移除空闲的非到期槽位：容量回落后不该留着第二条连接。有槽位在排空时
// 一个也不收回——另一个是它唯一的承接方。
func (s *h3Scheduler) shrinkIdleLocked() []schedEvent {
	var events []schedEvent
	for s.live > 1 && !s.expiringLocked() {
		dropped := false
		for i := range s.live {
			sl := s.slots[i]
			if sl.expiring.Load() || sl.inUse() {
				continue
			}
			events = s.dropLocked(i, events)
			dropped = true
			break
		}
		if !dropped {
			break
		}
	}
	return events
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
func (s *h3Scheduler) rotateInPlaceLocked(sl *transportSlot) (*slotTransport, bool) {
	retiring := sl.expiring.Load()
	var old *slotTransport
	if gen := sl.generation(); gen != nil {
		old = sl.swapGeneration(gen, false)
	}
	sl.resetRotation()
	return old, retiring
}

// dropLocked 把位置 i 的槽位移出活跃区间，槽位对象留在数组里等下次生长。调用方必须保证
// 该槽位已无在飞流，且移除后仍有其它存活槽位。
func (s *h3Scheduler) dropLocked(i int, events []schedEvent) []schedEvent {
	sl := s.slots[i]
	old, rotated := s.rotateInPlaceLocked(sl)
	if old != nil {
		events = append(events, retireGenEvent{gen: old, rotated: rotated})
	}
	last := s.live - 1
	if i != last {
		s.slots[i], s.slots[last] = s.slots[last], s.slots[i]
	}
	s.live--
	events = append(events, schedLogEvent{
		level: schedLogInfo,
		msg:   "[TRANSPORT] h3 slot dropped",
		args:  []any{"slot", sl.idx, "live", s.live},
	})
	return events
}

var _ scheduler = (*h3Scheduler)(nil)
