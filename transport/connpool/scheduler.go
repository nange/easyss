package connpool

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nange/easyss/v3/log"
)

// Scheduler 决定"哪条流落到哪个槽位"，以及连接形状与连接健康策略。
// 流的记账、代与连接身份的失效/回收是协议无关的，留在引擎里。
type Scheduler interface {
	// Acquire 选槽位并把 active 加一：选择与计数必须在实现内部的临界区完成，
	// 否则并发的收缩会把流放到正在被移除的槽位上。
	Acquire(highPriority bool) *transportSlot
	// AcquireProbe 选槽位并只占探针位：探针不是业务流，不计入 active 或调度统计，
	// 也不触发 Grow，但在释放前同样阻止槽位被回收或退役。
	AcquireProbe(highPriority bool) *transportSlot
	// Grow 判定饱和后扩容一个槽位，返回池名与扩容后的存活槽位数；未扩容返回 ""、0。
	Grow(highPriority bool) (pool string, live int32)
	// CloseIdle 回收空闲连接、收缩空闲槽位；返回被换下的代，调用方必须在锁外关闭它们。
	CloseIdle() (retired []*slotTransport)
	// Tick 是一个健康周期（config.HealthCheckInterval）。
	Tick(now time.Time, interval time.Duration)
	// OnSuspend 在识别到系统挂起后调用，返回被标记复核与被直接退役的槽位数。
	OnSuspend(now time.Time) (armed, retired int)
	// Stats 返回连接数与逐连接状态摘要。
	Stats() SchedStats
	// LiveSlots 返回存活槽位快照。
	LiveSlots() []LiveSlot
	// Slots 返回全部预分配槽位的快照：实现必须在自己的锁内拷贝，调用方会与其他调度
	// 操作（收缩/生长/移除）并发。
	Slots() []*transportSlot
}

// PoolStats 是一个调度池的视图：Live 是存活槽位数，Conns 是实际持有连接的槽位数。
type PoolStats struct {
	Live   int
	Conns  int
	Active int
	Status string
}

// SchedStats 是调度器快照；不区分池的协议把全部数字填进 Priority，Bulk 留零。
type SchedStats struct {
	Priority PoolStats
	Bulk     PoolStats
}

// LiveSlot 是快照里的一个存活槽位及其所属池名。
type LiveSlot struct {
	Pool string
	Slot *transportSlot
}

// closePools 关闭被换下的代：必须在调度锁外调用，Pool.Close 会等 socket 关闭。
func closePools(retired []*slotTransport) {
	for _, gen := range retired {
		if err := gen.pool.Close(); err != nil {
			log.Debug("[TRANSPORT] pool close failed", "err", err)
		}
	}
}

// armSuspects 把所有仍有连接信号的槽位标记为待复核。canReverify 为假时不标记：没有
// 复核手段却留下嫌疑，等于按嫌疑判死。
func armSuspects(live []LiveSlot, canReverify bool) (armed int) {
	if !canReverify {
		return 0
	}
	for _, ls := range live {
		s := ls.Slot
		if (s.connIdentity() != nil || s.poolAlive()) && !s.reverify.Swap(true) {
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
// 槽位快照，条目数才与连接数一致。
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
