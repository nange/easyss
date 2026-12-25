package stats

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/transport/diag"
	"github.com/stretchr/testify/require"
)

func TestResetStartTime(t *testing.T) {
	ClearStartTime()
	before := time.Now()
	ResetStartTime()
	after := time.Now()

	snap := Collect()
	require.False(t, snap.StartTime.IsZero(), "StartTime should not be zero after ResetStartTime")
	require.False(t, snap.StartTime.Before(before) || snap.StartTime.After(after), "StartTime %v out of range [%v, %v]", snap.StartTime, before, after)
	// 只有序列化时才转时区；内存中的起点必须保留单调时钟读数。
	require.Contains(t, snap.StartTime.String(), " m=", "StartTime lost its monotonic clock reading: %v", snap.StartTime)
	require.GreaterOrEqual(t, snap.UptimeSeconds, float64(0), "UptimeSeconds should be >= 0, got %v", snap.UptimeSeconds)
	// Uptime() 使用单调时钟重新计算 time.Since(StartTime)：它不可能为负，
	// 也不可能小于快照中的运行时间（断言在 Collect 之后执行）。
	// 粗粒度时钟可能得到 0，因此不要求严格为正。
	{
		u := snap.Uptime()
		require.False(t, u < 0 || u.Seconds() < snap.UptimeSeconds, "Uptime() %v inconsistent with UptimeSeconds %v", u, snap.UptimeSeconds)
	}
}

func TestClearStartTime(t *testing.T) {
	ResetStartTime()
	ClearStartTime()

	snap := Collect()
	require.True(t, snap.StartTime.IsZero(), "StartTime should be zero after ClearStartTime, got %v", snap.StartTime)
	require.Zero(t, snap.UptimeSeconds, "UptimeSeconds should be 0 after ClearStartTime, got %v", snap.UptimeSeconds)
	require.Zero(t, snap.Uptime(), "Uptime() should be 0 after ClearStartTime, got %v", snap.Uptime())
}

// 以 UTC 起始时间模拟 Android 等 time.Local 为 UTC 的平台：内存中的 StartTime 保持原时区
// 与单调读数，只有 JSON 序列化边界才转为中国标准时间。
func TestSnapshotStartTimeUsesChinaTimezone(t *testing.T) {
	prev := g.startTime.Load()
	start := time.Date(2026, 12, 18, 12, 0, 0, 123, time.UTC)
	g.startTime.Store(&start)
	t.Cleanup(func() { g.startTime.Store(prev) })

	snap := Collect()
	require.True(t, snap.StartTime.Equal(start), "StartTime = %v, want same instant %v", snap.StartTime, start)
	require.Same(t, time.UTC, snap.StartTime.Location(), "StartTime location = %v, want original UTC preserved for Uptime", snap.StartTime.Location())

	raw, err := json.Marshal(snap)
	require.NoError(t, err, "marshal snapshot")
	var decoded struct {
		StartTime string `json:"start_time"`
	}
	{
		err := json.Unmarshal(raw, &decoded)
		require.NoError(t, err, "unmarshal snapshot")
	}
	{
		want := "2026-12-18T20:00:00.000000123+08:00"
		require.Equal(t, want, decoded.StartTime, "start_time = %q, want %q", decoded.StartTime, want)
	}
}

// TestCounterTableCoversEveryAtomicField 守住"一个计数器 = 表里一行"：stats 里新增
// atomic.Int64 却没登记，Reset/Collect 都会静默漏掉它，因此这里让构建失败。
func TestCounterTableCoversEveryAtomicField(t *testing.T) {
	registered := make(map[uintptr]string, len(counters)+2)
	for i, c := range counters {
		addr := reflect.ValueOf(c.ptr).Pointer()
		{
			prev, dup := registered[addr]
			require.False(t, dup, "counters[%d] repeats the counter registered by %s", i, prev)
		}
		registered[addr] = "counters"
	}
	for _, c := range derivedCounters {
		addr := reflect.ValueOf(c.ptr).Pointer()
		{
			prev, dup := registered[addr]
			require.False(t, dup, "derived counter repeats the counter registered by %s", prev)
		}
		registered[addr] = "derivedCounters"
	}

	rv := reflect.ValueOf(g).Elem()
	atomicFields := 0
	for i := range rv.NumField() {
		f := rv.Field(i)
		if f.Type() != reflect.TypeFor[atomic.Int64]() {
			continue
		}
		atomicFields++
		name := rv.Type().Field(i).Name
		addr := f.Addr().Pointer()
		{
			_, ok := registered[addr]
			require.True(t, ok, "atomic counter %s is missing from counters", name)
		}
		delete(registered, addr)
	}
	require.Empty(t, registered, "%d registered counters do not belong to stats", len(registered))
	{
		want := len(counters) + len(derivedCounters)
		require.Equal(t, want, atomicFields, "stats has %d atomic counters, tables register %d", atomicFields, want)
	}
}

// TestCounterTableTargetsEverySnapshotField 守住映射的另一端：每个 int64 快照字段都要有
// 且只有一个来源，否则 Collect 会留下恒为 0 的字段或让两个计数器互相覆盖。
func TestCounterTableTargetsEverySnapshotField(t *testing.T) {
	var snap Snapshot
	targets := make(map[uintptr]int, len(counters))
	for i, c := range counters {
		addr := reflect.ValueOf(c.dst(&snap)).Pointer()
		{
			prev, dup := targets[addr]
			require.False(t, dup, "counters[%d] and counters[%d] write the same snapshot field", prev, i)
		}
		targets[addr] = i
	}

	var uncovered []string
	walkInt64Fields(reflect.ValueOf(&snap).Elem(), "", func(name string, addr uintptr) {
		if _, ok := targets[addr]; !ok {
			uncovered = append(uncovered, name)
		}
	})
	// RTTEWMA 由 RecordRTT 在 mutex 下维护，不是原子计数器。
	require.False(t, len(uncovered) != 1 || uncovered[0] != "RTTStats.RTTEWMA", "snapshot int64 fields without a counter: %v", uncovered)
}

func walkInt64Fields(v reflect.Value, prefix string, fn func(string, uintptr)) {
	if v.Kind() != reflect.Struct {
		return
	}
	for i := range v.NumField() {
		f := v.Field(i)
		name := prefix + v.Type().Field(i).Name
		switch {
		case f.Type() == reflect.TypeFor[time.Time]():
		case f.Kind() == reflect.Struct:
			walkInt64Fields(f, name+".", fn)
		case f.Type() == reflect.TypeFor[int64]():
			fn(name, f.Addr().Pointer())
		}
	}
}

// TestCountersRoundTrip 让每个计数器经过 Collect 与 Reset 各一次：表里的 dst 指错字段
// （与另一个计数器互换）会在这里表现为重复或遗漏，而 Reset 漏项同样会被抓到。
func TestCountersRoundTrip(t *testing.T) {
	t.Cleanup(ResetCounters)
	ResetCounters()
	RecordRTT(100 * time.Millisecond)

	for i, c := range counters {
		c.ptr.Store(int64(i + 1))
	}
	g.peakUploadSpeed.Store(1 << 20)
	g.peakDownloadSpeed.Store(2 << 20)

	snap := Collect()
	for i, c := range counters {
		{
			got := *c.dst(&snap)
			require.Equal(t, int64(i+1), got, "counters[%d]: snapshot value = %d, want %d", i, got, i+1)
		}
	}
	require.False(t, snap.PeakUploadSpeedHuman != "1.0 MB/s" || snap.PeakDownloadSpeedHuman != "2.0 MB/s", "peak speed human strings = %q, %q", snap.PeakUploadSpeedHuman, snap.PeakDownloadSpeedHuman)
	{
		want := int64(100 * time.Millisecond)
		require.Equal(t, want, snap.RTTEWMA, "RTTEWMA = %d, want %d", snap.RTTEWMA, want)
	}

	ResetCounters()
	snap = Collect()
	for i, c := range counters {
		{
			got := *c.dst(&snap)
			require.Zero(t, got, "counters[%d] not reset: %d", i, got)
		}
	}
	require.Zero(t, snap.RTTEWMA, "RTTEWMA not reset: %d", snap.RTTEWMA)
	require.False(t, snap.PeakUploadSpeedHuman != "0 B/s" || snap.PeakDownloadSpeedHuman != "0 B/s", "peak speed not reset: %q, %q", snap.PeakUploadSpeedHuman, snap.PeakDownloadSpeedHuman)
}

func TestSlotProbeCountersSplitByMethod(t *testing.T) {
	t.Cleanup(ResetCounters)
	ResetCounters()

	RecordSlotProbeGet()
	RecordSlotProbeGet()
	RecordSlotProbeHead()

	snap := Collect()
	require.False(t, snap.SlotProbes != 3 || snap.SlotProbeGet != 2 || snap.SlotProbeHead != 1, "slot probes total/get/head = %d/%d/%d, want 3/2/1", snap.SlotProbes, snap.SlotProbeGet, snap.SlotProbeHead)
}

// TestSnapshotJSONKeys 锁住 /stats 的对外键集合：分段只是代码组织方式，任何键名增删改
// 都必须在这里显式更新，否则内部字段改名不会留下任何失败。
func TestSnapshotJSONKeys(t *testing.T) {
	t.Cleanup(ResetCounters)
	ResetCounters()

	// 填满带 omitempty 的段，键集合才完整。
	RecordServerTCPStream()
	RecordServerUDPStream()
	RecordServerICMPStream()
	RecordServerHandshakeError()
	RecordServerStreamCancel()
	RecordServerFallbackPage()
	RecordServerProbe()

	snap := Collect()
	snap.Conns = 1
	snap.PriorityConnsStatus = "0:1:active"
	snap.BulkConnsStatus = "0:0:idle"
	snap.H3ConnsStatus = "[0:2:active, 1:0:idle]"
	snap.GrowEvents = []diag.GrowEvent{{Pool: "bulk", Live: 1, Endpoint: "bulk", Target: "example.com:443"}}

	raw, err := json.Marshal(snap)
	require.NoError(t, err, "marshal snapshot")
	var decoded map[string]json.RawMessage
	{
		err := json.Unmarshal(raw, &decoded)
		require.NoError(t, err, "unmarshal snapshot")
	}

	got := slices.Sorted(maps.Keys(decoded))
	want := []string{
		"active_streams",
		"avg_rtt_ms",
		"bulk_active_streams",
		"bulk_conns",
		"bulk_conns_status",
		"bulk_fallback",
		"bulk_streams_opened",
		"bytes_recv",
		"bytes_sent",
		"conn_rotated",
		"conns",
		"dns_cache_hits",
		"dns_cache_misses",
		"dns_direct_queries",
		"dns_proxy_queries",
		"download_speed",
		"download_speed_human",
		"h3_conns_status",
		"padding_bytes",
		"peak_download_speed_human",
		"peak_upload_speed_human",
		"priority_active_streams",
		"priority_conns",
		"priority_conns_status",
		"priority_fallback",
		"priority_streams_opened",
		"raw_bytes_recv",
		"raw_bytes_sent",
		"records_written",
		"recent_grow_events",
		"rtt_count",
		"rtt_ewma_ns",
		"second_conn_in_generation",
		"server_fallback_pages",
		"server_handshake_errors",
		"server_icmp_streams",
		"server_probes",
		"server_stream_cancels",
		"server_tcp_streams",
		"server_udp_streams",
		"slot_degraded",
		"slot_grown_bulk",
		"slot_grown_h3",
		"slot_grown_priority",
		"slot_probe_get",
		"slot_probe_head",
		"slot_probe_slow",
		"slot_probe_unsupported",
		"slot_probes",
		"slot_retired_degraded",
		"start_time",
		"streams_drained",
		"stream_verdict_timeouts",
		"suspend_detected",
		"suspend_reverify_alive",
		"suspend_reverify_replaced",
		"tcp_connections",
		"tier_degraded_scheduled",
		"tier_expiring_scheduled",
		"tier_heavy_scheduled",
		"tier_retiring_skipped",
		"total_streams_closed",
		"total_streams_opened",
		"udp_associations",
		"upload_speed",
		"upload_speed_human",
		"uptime_seconds",
	}
	slices.Sort(want)

	require.True(t, slices.Equal(got, want), "snapshot JSON keys changed:\n got: %v\nwant: %v", got, want)
}

// TestCollectConcurrentWithReset 让 Collect 与并发的会话重置一起运行；
// 在 -race 下有意义。
func TestCollectConcurrentWithReset(t *testing.T) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 1000 {
			ResetStartTime()
			ResetCounters()
			ClearStartTime()
		}
	}()
	for range 1000 {
		Collect()
	}
	<-done
}

// TestStreamMeterStartsLoopLazily 固定"未越过停顿阈值就不起观察 goroutine"
// 这一内存/调度契约：停顿判定要求 total ≥ stallThreshold，在那之前观测没有
// 任何意义，而每条流都无条件带一个 goroutine 加一个 5s ticker 的代价太大。
func TestStreamMeterStartsLoopLazily(t *testing.T) {
	m := NewStreamMeter("test", "example.com:80")
	defer m.Close()
	require.False(t, m.loopStarted.Load(), "构造时不应启动观察 goroutine")

	// 累计到阈值以下：仍然不应启动。
	m.Add(int(stallThreshold)-1, "read_target")
	require.False(t, m.loopStarted.Load(), "未越过阈值 (%d) 就不应启动观察 goroutine", stallThreshold)

	// 越过阈值：此时才启动。
	m.Add(1, "read_target")
	require.True(t, m.loopStarted.Load(), "越过阈值后应启动观察 goroutine")
}

// TestStreamMeterCloseBeforeThreshold 守住从未启动观察 goroutine 时 Close 不能阻塞：
// loopFinished 只在 loop 退出时关闭，Close 必须先用 loopStarted 区分两种情形。
func TestStreamMeterCloseBeforeThreshold(t *testing.T) {
	m := NewStreamMeter("test", "example.com:80")
	m.Add(1024, "read_target")

	done := make(chan struct{})
	go func() {
		m.Close()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		require.Fail(t, "未启动观察 goroutine 时 Close 不应阻塞")
	}
}

// TestStreamMeterCloseIsIdempotent 固定 Close 幂等：TCP handler 与各中继路径
// 都可能在 defer 之外再关一次，而关闭已关闭的 channel 会 panic。
func TestStreamMeterCloseIsIdempotent(t *testing.T) {
	m := NewStreamMeter("test", "example.com:80")
	m.Add(int(stallThreshold), "read_target") // 让观察 goroutine 真的起来
	m.Close()
	m.Close()
}

// TestStreamMeterBytesCountsAllAdds 固定计数语义不因惰性化而改变。
func TestStreamMeterBytesCountsAllAdds(t *testing.T) {
	m := NewStreamMeter("test", "example.com:80")
	defer m.Close()

	m.Add(100, "read_target")
	m.Add(0, "read_target")
	m.Add(-5, "read_target")
	{
		got := m.Bytes()
		require.Equal(t, int64(100), got, "Bytes() = %d, want 100（只累计正数）", got)
	}
}
