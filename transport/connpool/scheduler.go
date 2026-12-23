package connpool

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// scheduler 是包内的槽位策略接口：只做状态判定，把增长记账、关闭与退役收尾作为事件
// 交给引擎在策略锁外执行。调用者只有 poolTransport。
type scheduler interface {
	// Acquire 选槽位并把业务流 active 加一，或只占探针位；扩容判定也在实现内部完成并
	// 以事件返回，选择与计数必须在同一临界区内。
	Acquire(acquireRequest) (*transportSlot, []schedEvent)
	// Tick 是一个健康周期（config.HealthCheckInterval）。
	Tick(now time.Time, interval time.Duration) []schedEvent
	// CloseIdle 回收空闲连接、收缩空闲槽位，返回锁外待执行的收尾事件。
	CloseIdle() []schedEvent
	// OnSuspend 在识别到系统挂起后调用，返回挂起事件与需要收尾的退役代。
	OnSuspend(now time.Time) []schedEvent
	// Snapshot 返回中性池视图；只读槽位缓存信号，不调用适配器。
	Snapshot() schedSnapshot
	// Slots 返回全部预分配槽位的快照：实现必须在自己的锁内拷贝，调用方会与其他调度
	// 操作（收缩/生长/移除）并发。
	Slots() []*transportSlot
}

type acquireRequest struct {
	priority bool
	probe    bool
}

// schedEvent 是调度策略交给引擎在锁外执行的副作用。策略状态在产生事件前已落定。
type schedEvent interface{ isSchedEvent() }

// growEvent 是一次槽位增长。attributed 表示由当前请求触发（h2）；h3 的内部增长带 reason，
// 归因到触发它的策略原因而不是某条请求。
type growEvent struct {
	pool       string // h2: priority/bulk；h3 留空，由引擎按协议标签记账
	slotIdx    int
	live       int
	reason     string
	attributed bool
}

// closeIdleEvent 对决策时捕获的精确代执行一次空闲连接回收（经临时租约）；迟到事件不会
// 作用到后继代。
type closeIdleEvent struct {
	slot *transportSlot
	gen  *slotTransport
	// connSeq 非零时还要求执行时的连接版本未变；健康轮换用它在同代重拨后丢弃旧事件。
	connSeq uint64
}

// retireGenEvent 携带换代时换下的精确旧代；closeIdle 表示退役前还要做一次空闲回收，
// rotated 表示这次退役来自轮换（用于记 ConnRotated）。
type retireGenEvent struct {
	gen       *slotTransport
	closeIdle bool
	rotated   bool
}

type schedStatKind uint8

const (
	statConnRotated schedStatKind = iota
	statSlotRetiredDegraded
	statPriorityFallback
	statBulkFallback
	statTierExpiring
	statTierHeavy
	statTierDegraded
	statTierRetiringSkipped
)

type schedStatEvent struct {
	kind schedStatKind
}

type schedLogLevel uint8

const (
	schedLogDebug schedLogLevel = iota
	schedLogInfo
)

type schedLogEvent struct {
	level schedLogLevel
	msg   string
	args  []any
}

// healthProbeEvent 是一次槽位健康探测：Tick 只判定该探测哪个槽位，探测的网络往返与
// 结论落盘由引擎在锁外执行，避免调度方法阻塞在 Pool.RoundTrip 上。
type healthProbeEvent struct {
	health *h2Health
	idx    int
	slot   *transportSlot
	now    time.Time
}

// finishRotationEvent 在精确代的空闲回收完成后清除轮换标记与预算，使槽位恢复可选。
type finishRotationEvent struct {
	slot *transportSlot
	gen  *slotTransport
	// connSeq 是判定轮换时的连接版本；同代重拨后旧轮换完成事件必须失效。
	connSeq uint64
	// seq 是判定轮换空闲时的流获取序号；有新流在清理期间获取槽位时，完成事件不得清掉
	// 轮换标记与截止时间，否则时间轮换会被永久吞掉。
	seq uint64
}

// suspendEvent 是 OnSuspend 的计数摘要，供引擎记录同一条挂起日志。
type suspendEvent struct {
	armed   int
	retired int
}

func (growEvent) isSchedEvent()           {}
func (closeIdleEvent) isSchedEvent()      {}
func (retireGenEvent) isSchedEvent()      {}
func (schedStatEvent) isSchedEvent()      {}
func (schedLogEvent) isSchedEvent()       {}
func (healthProbeEvent) isSchedEvent()    {}
func (finishRotationEvent) isSchedEvent() {}
func (suspendEvent) isSchedEvent()        {}

// PoolSnapshot 是一个调度池的中性视图。Name 由协议决定（h2: priority/bulk；h3: primary）；
// Live 是活跃槽位数，Conns 只数当前代持有连接信号的槽位，Status 列出全部 Live 槽位
// （含尚无连接的 idle 槽），两者不能互推。
type PoolSnapshot struct {
	Name   string
	Live   int
	Conns  int
	Active int
	Status string
}

type schedSnapshot struct {
	Pools []PoolSnapshot
}

// LiveSlot 是快照里的一个存活槽位及其所属池名。
type LiveSlot struct {
	Pool string
	Slot *transportSlot
}

// armSuspects 把所有仍有连接信号的槽位标记为待复核。canReverify 为假时不标记：没有
// 复核手段却留下嫌疑，等于按嫌疑判死。
func armSuspects(live []LiveSlot, canReverify bool) (armed int) {
	if !canReverify {
		return 0
	}
	for _, ls := range live {
		s := ls.Slot
		if s.hasConnSignal() && !s.reverify.Swap(true) {
			armed++
		}
	}
	return armed
}

func slotStatus(s *transportSlot, active int) string {
	var parts []string
	if s.heavy.Load() > 0 {
		parts = append(parts, "heavy")
	}
	if s.degraded.Load() {
		parts = append(parts, "degraded")
	}
	if s.expiring.Load() {
		parts = append(parts, "expiring")
	}
	if len(parts) == 0 {
		if active == 0 {
			return "idle"
		}
		return "active"
	}
	return strings.Join(parts, "+")
}

// slotStatusString 渲染 "[0:3:degraded, 1:2:expiring]"；slots 必须来自调度器锁下的存活
// 槽位快照，条目数才与 Live 一致。状态串列出全部存活槽位（含尚无连接的 idle 槽），
// Conns 只是其中有连接信号的子集。
func slotStatusString(slots []*transportSlot) string {
	if len(slots) == 0 {
		return "[]"
	}
	type entry struct {
		idx    int
		active int
		status string
	}
	entries := make([]entry, 0, len(slots))
	for _, s := range slots {
		a := int(s.active.Load())
		entries = append(entries, entry{idx: s.idx, active: a, status: slotStatus(s, a)})
	}
	// retire 的交换删除会打乱活跃顺序，按稳定索引排序后重新编号。
	slices.SortFunc(entries, func(a, b entry) int { return a.idx - b.idx })

	var b strings.Builder
	b.WriteByte('[')
	for i, e := range entries {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(strconv.Itoa(i))
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(e.active))
		b.WriteByte(':')
		b.WriteString(e.status)
	}
	b.WriteByte(']')
	return b.String()
}
