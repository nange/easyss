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
)

// TestStatsConnsStatusConsistencyUnderShrink 用 shrinker 与 stats 读取两个 goroutine
// 压调度器：渲染出的 conns_status 条目数不得超过并发报告的每池 Conns 值，索引须从 0 连续递增。
func TestStatsConnsStatusConsistencyUnderShrink(t *testing.T) {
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
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			sch.mu.Lock()
			retired := sch.shrinkIdleLocked()
			sch.mu.Unlock()
			// 契约：返回的池必须在锁外关闭（生产路径是 Pool.Close，这里只有占位槽位）。
			for _, gen := range retired {
				_ = gen.pool.Close()
			}
			// 像新流到达那样重新生长。
			sch.grow(false)
		}
	}()

	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			// 在调度器读锁下渲染，与生产 Stats() 快照完全一致：
			// shrink/grow 在写锁下交换删除槽位，不加锁的渲染会与
			// 数组交换产生竞争。
			st := sch.Stats()
			pLive, pStr := st.Priority.Live, st.Priority.Status
			bLive, bStr := st.Bulk.Live, st.Bulk.Status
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

	time.Sleep(200 * time.Millisecond)
	close(done)
	wg.Wait()
	t.Logf("reads=%d over_by_total=%d bad_idx_total=%d", reads.Load(), over.Load(), badIdx.Load())
	if over.Load() > 0 {
		t.Fatalf("conns_status rendered more entries than Conns: over=%d", over.Load())
	}
	if badIdx.Load() > 0 {
		t.Fatalf("conns_status indices are not consecutive from 0: bad=%d", badIdx.Load())
	}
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

// TestGrowEventRingOrderAndCap 验证增长事件环形缓冲：最新在前、
// 上限为 maxGrowEvents、携带触发请求的 endpoint 与 target。
func TestGrowEventRingOrderAndCap(t *testing.T) {
	slots := make([]*transportSlot, 4)
	for i := range slots {
		slots[i] = &transportSlot{idx: i}
	}
	tr := &poolTransport{sched: newH2Scheduler(4, slots, 4, 2)}

	for i := range maxGrowEvents + 4 {
		tr.recordGrowEvent("bulk", int32(i), transport.OpenRequest{
			Endpoint: config.EndpointUDP,
			Target:   "8.8.8.8:53",
		})
	}

	evs := tr.Stats().GrowEvents
	if len(evs) != maxGrowEvents {
		t.Fatalf("GrowEvents = %d, want %d (ring bound)", len(evs), maxGrowEvents)
	}
	// 最新在前：最后记录的事件（live = maxGrowEvents+3）位于快照头部，
	// 存留最久的（live = 4）位于尾部。
	if evs[0].Live != maxGrowEvents+3 {
		t.Fatalf("head event live = %d, want %d (newest first)", evs[0].Live, maxGrowEvents+3)
	}
	if evs[0].Pool != "bulk" || evs[0].Endpoint != config.EndpointUDP || evs[0].Target != "8.8.8.8:53" {
		t.Fatalf("head event fields wrong: %+v", evs[0])
	}
	if evs[len(evs)-1].Live != 4 {
		t.Fatalf("tail event live = %d, want 4 (oldest surviving)", evs[len(evs)-1].Live)
	}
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
	if len(evs) != 1 {
		t.Fatalf("GrowEvents = %d, want 1", len(evs))
	}
	if !evs[0].Time.Equal(want) {
		t.Fatalf("GrowEvent.Time = %v, want same instant %v", evs[0].Time, want)
	}
	if _, offset := evs[0].Time.Zone(); offset != 8*60*60 {
		t.Fatalf("GrowEvent.Time offset = %d, want +08:00", offset)
	}
	raw, err := json.Marshal(evs[0])
	if err != nil {
		t.Fatalf("marshal grow event: %v", err)
	}
	var decoded struct {
		Time string `json:"time"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal grow event: %v", err)
	}
	if wantJSON := "2026-12-18T20:00:00+08:00"; decoded.Time != wantJSON {
		t.Fatalf("grow event time = %q, want %q", decoded.Time, wantJSON)
	}

	tr.growMu.Lock()
	stored := tr.growEvents[0].Time
	tr.growMu.Unlock()
	if stored.Location() != time.UTC {
		t.Fatalf("stored grow event time was mutated to %v", stored.Location())
	}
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

	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			tr.recordGrowEvent("bulk", 3, transport.OpenRequest{
				Endpoint: config.EndpointTCP,
				Target:   "1.2.3.4:53",
			})
		}
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			_ = tr.Stats()
		}
	}()

	time.Sleep(200 * time.Millisecond)
	close(done)
	wg.Wait()

	if got := len(tr.Stats().GrowEvents); got > maxGrowEvents {
		t.Fatalf("GrowEvents = %d, want <= %d", got, maxGrowEvents)
	}
}
