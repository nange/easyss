package connpool

import (
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/diag"
	"github.com/stretchr/testify/require"
)

// TestStatsSlotStatusMatchesLiveUnderShrink 用 shrinker 与 stats 读取两个 goroutine
// 压调度器：槽位状态摘要须列出当前全部 Live 槽位（含空槽），索引从 0 连续递增；
// Conns 只数持有连接的子集，不能拿摘要条目数与之比较。
func TestStatsSlotStatusMatchesLiveUnderShrink(t *testing.T) {
	slots := make([]*transportSlot, 6)
	for i := range slots {
		slots[i] = &transportSlot{idx: i}
	}
	sch := newH2Scheduler(6, slots, 2, 1)
	sch.priority.liveCount.Store(1)
	sch.bulk.liveCount.Store(5)

	var over atomic.Int64
	var badIdx atomic.Int64
	var reads atomic.Int64
	var wg sync.WaitGroup
	wg.Add(2)

	// 固定迭代次数而非按墙钟跑：两个 goroutine 仍同时压调度器与渲染路径。
	const iterations = 50_000
	go func() {
		defer wg.Done()
		for range iterations {
			sch.mu.Lock()
			retired := sch.shrinkIdleLocked()
			sch.mu.Unlock()
			finalizeRetired(retired)
			// 像新流到达那样重新生长。
			sch.grow(false)
		}
	}()

	go func() {
		defer wg.Done()
		for range iterations {
			// 在调度器读锁下渲染，与生产 Stats() 快照完全一致：
			// shrink/grow 在写锁下交换删除槽位，不加锁的渲染会与
			// 数组交换产生竞争。
			snap := sch.Snapshot()
			p, b := snap.Pools[0], snap.Pools[1]
			pLive, pStr := p.Live, p.Status
			bLive, bStr := b.Live, b.Status
			pIdxs := parseIndices(pStr)
			bIdxs := parseIndices(bStr)
			if len(pIdxs) > pLive {
				over.Add(int64(len(pIdxs) - pLive))
			}
			if len(bIdxs) > bLive {
				over.Add(int64(len(bIdxs) - bLive))
			}
			for k, id := range pIdxs {
				if id != k {
					badIdx.Add(1)
					break
				}
			}
			for k, id := range bIdxs {
				if id != k {
					badIdx.Add(1)
					break
				}
			}
			reads.Add(1)
		}
	}()

	wg.Wait()
	require.Equal(t, int64(iterations), reads.Load(), "stats reader did not complete every iteration")
	t.Logf("reads=%d over_by_total=%d bad_idx_total=%d", reads.Load(), over.Load(), badIdx.Load())
	require.LessOrEqual(t, over.Load(), int64(0), "slot status rendered more entries than Live: over=%d", over.Load())
	require.LessOrEqual(t, badIdx.Load(), int64(0), "slot status indices are not consecutive from 0: bad=%d", badIdx.Load())
}

// parseIndices 提取每条目的前导 "<index>:"，同时验证数组形状。
func parseIndices(s string) []int {
	if s == "[]" {
		return nil
	}
	body := strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	parts := strings.Split(body, ", ")
	idxs := make([]int, 0, len(parts))
	for _, p := range parts {
		colon := strings.IndexByte(p, ':')
		n, err := strconv.Atoi(p[:colon])
		if err != nil {
			panic("malformed entry: " + p)
		}
		idxs = append(idxs, n)
	}
	return idxs
}

func TestH2StatsConnsCountConnectedSlots(t *testing.T) {
	slots := []*transportSlot{{idx: 0}, {idx: 1}, {idx: 2}, {idx: 3}}
	slots[0].gen.Store(&slotTransport{})
	slots[0].gen.Load().conn.Store(NewConn(nil))
	sch := newH2Scheduler(4, slots, 2, 2)
	sch.priority.liveCount.Store(2)
	sch.bulk.liveCount.Store(2)

	snap := sch.Snapshot()
	require.Equal(t, PoolSnapshot{Name: "priority", Live: 2, Conns: 1, Status: "[0:0:idle, 1:0:idle]"}, snap.Pools[0])
	require.Equal(t, PoolSnapshot{Name: "bulk", Live: 2, Status: "[0:0:idle, 1:0:idle]"}, snap.Pools[1])
}

// TestGrowEventRingOrderAndCap 验证增长事件环形缓冲：最新在前、
// 上限为 transport.MaxGrowEvents、携带触发请求的 endpoint 与 target。
func TestGrowEventRingOrderAndCap(t *testing.T) {
	slots := make([]*transportSlot, 4)
	for i := range slots {
		slots[i] = &transportSlot{idx: i}
	}
	tr := &poolTransport{sched: newH2Scheduler(4, slots, 4, 2)}

	for i := range transport.MaxGrowEvents + 4 {
		tr.recordGrowEvent("bulk", int32(i), transport.OpenRequest{
			Endpoint: config.EndpointUDP,
			Target:   "8.8.8.8:53",
		})
	}

	evs := tr.Stats().GrowEvents
	require.Len(t, evs, transport.MaxGrowEvents, "GrowEvents = %d, want %d (ring bound)", len(evs), transport.MaxGrowEvents)
	// 最新在前：最后记录的事件（live = transport.MaxGrowEvents+3）位于快照头部，
	// 存留最久的（live = 4）位于尾部。
	require.Equal(t, transport.MaxGrowEvents+3, evs[0].Live, "head event live = %d, want %d (newest first)", evs[0].Live, transport.MaxGrowEvents+3)
	require.False(t, evs[0].Pool != "bulk" || evs[0].Endpoint != config.EndpointUDP || evs[0].Target != "8.8.8.8:53", "head event fields wrong: %+v", evs[0])
	require.Equal(t, 4, evs[len(evs)-1].Live, "tail event live = %d, want 4 (oldest surviving)", evs[len(evs)-1].Live)
}

// 存储层保留原时区，Stats() 导出的 recent_grow_events[].time 必须统一为中国标准时间。
func TestGrowEventTimesUseChinaTimezone(t *testing.T) {
	slots := []*transportSlot{{idx: 0}}
	tr := &poolTransport{sched: newH2Scheduler(1, slots, 1, 1)}
	want := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	tr.growMu.Lock()
	tr.growEvents = append(tr.growEvents, diag.GrowEvent{Pool: "bulk", Live: 1, Time: want})
	tr.growMu.Unlock()

	evs := tr.Stats().GrowEvents
	require.Len(t, evs, 1, "GrowEvents = %d, want 1", len(evs))
	require.True(t, evs[0].Time.Equal(want), "GrowEvent.Time = %v, want same instant %v", evs[0].Time, want)
	{
		_, offset := evs[0].Time.Zone()
		require.Equal(t, 8*60*60, offset, "GrowEvent.Time offset = %d, want +08:00", offset)
	}
	raw, err := json.Marshal(evs[0])
	require.NoError(t, err, "marshal grow event")
	var decoded struct {
		Time string `json:"time"`
	}
	{
		err := json.Unmarshal(raw, &decoded)
		require.NoError(t, err, "unmarshal grow event")
	}
	{
		wantText := "2026-12-18T20:00:00+08:00"
		require.Equal(t, wantText, decoded.Time, "grow event time = %q, want %q", decoded.Time, wantText)
	}

	tr.growMu.Lock()
	stored := tr.growEvents[0].Time
	tr.growMu.Unlock()
	require.Same(t, time.UTC, stored.Location(), "stored grow event time was mutated to %v", stored.Location())
}

// TestGrowEventRingConcurrent 压力测试增长事件环形缓冲：一个生产者
// goroutine 记录事件，同时一个读取 goroutine 快照 Stats()——
// 必须无竞争，且绝不超过环形缓冲上限。
func TestGrowEventRingConcurrent(t *testing.T) {
	slots := make([]*transportSlot, 4)
	for i := range slots {
		slots[i] = &transportSlot{idx: i}
	}
	tr := &poolTransport{sched: newH2Scheduler(4, slots, 4, 2)}

	var wg sync.WaitGroup
	wg.Add(2)
	// 固定迭代次数而非按墙钟跑：生产者与快照读取仍并发执行。
	const iterations = 50_000
	go func() {
		defer wg.Done()
		for range iterations {
			tr.recordGrowEvent("bulk", 3, transport.OpenRequest{
				Endpoint: config.EndpointTCP,
				Target:   "1.2.3.4:53",
			})
		}
	}()
	go func() {
		defer wg.Done()
		for range iterations {
			_ = tr.Stats()
		}
	}()

	wg.Wait()

	{
		got := len(tr.Stats().GrowEvents)
		require.LessOrEqual(t, got, transport.MaxGrowEvents, "GrowEvents = %d, want <= %d", got, transport.MaxGrowEvents)
	}
}
