package connpool

import (
	"context"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/stats"
	"github.com/stretchr/testify/require"
)

func TestEvaluateSlotHealth(t *testing.T) {
	interval := config.HealthCheckInterval
	// 传统模式（probeUnsupported）：被动采样器直接标记 degraded，
	// 与探测功能出现之前的行为一致。
	lc := &h2Health{probeUnsupported: true}

	newHeavySlot := func() *transportSlot {
		s := slotWithPool()
		s.heavy.Store(1)
		return s
	}
	// lowThroughput 模拟一个健康周期内只传输 10KB
	// （2KB/s，远低于 degraded 吞吐阈值）。
	lowThroughput := func(s *transportSlot) {
		s.bytesRecv.Add(10 * 1024)
		lc.evaluateSlotHealth(0, s, interval, true)
	}
	highThroughput := func(s *transportSlot) {
		s.bytesRecv.Add(2 * 1024 * 1024) // 5 秒内 2MB = 400KB/s
		lc.evaluateSlotHealth(0, s, interval, true)
	}

	t.Run("marks degraded after consecutive slow intervals", func(t *testing.T) {
		s := newHeavySlot()
		// heavy 0->1 后的首个周期只重置吞吐基线，被跳过。
		lowThroughput(s)
		for i := range config.DegradedPersistCycles - 1 {
			lowThroughput(s)
			require.False(t, s.degraded.Load(), "degraded too early at cycle %d", i+1)
		}
		lowThroughput(s)
		require.True(t, s.degraded.Load(), "expected degraded after persist cycles")
	})

	t.Run("healthy interval resets the slow counter", func(t *testing.T) {
		s := newHeavySlot()
		lowThroughput(s) // 基线重置
		lowThroughput(s)
		lowThroughput(s)
		highThroughput(s)
		lowThroughput(s)
		lowThroughput(s)
		require.False(t, s.degraded.Load(), "expected not degraded after a healthy interval")
	})

	t.Run("clears degraded after consecutive healthy intervals", func(t *testing.T) {
		s := newHeavySlot()
		lowThroughput(s) // 基线重置
		for range config.DegradedPersistCycles {
			lowThroughput(s)
		}
		require.True(t, s.degraded.Load(), "expected degraded")
		highThroughput(s)
		require.True(t, s.degraded.Load(), "cleared too early after a single healthy interval")
		highThroughput(s)
		require.False(t, s.degraded.Load(), "expected cleared after recover cycles")
	})

	t.Run("slots without heavy streams never degrade", func(t *testing.T) {
		s := slotWithPool()
		for range config.DegradedPersistCycles + 2 {
			lowThroughput(s)
		}
		require.False(t, s.degraded.Load(), "non-heavy slot must not degrade")
	})

	t.Run("congested link never degrades", func(t *testing.T) {
		s := newHeavySlot()
		// 基线重置发生在拥塞闸门之前。
		lc.evaluateSlotHealth(0, s, interval, false)
		for range config.DegradedPersistCycles + 2 {
			s.bytesRecv.Add(10 * 1024)
			lc.evaluateSlotHealth(0, s, interval, false)
		}
		require.False(t, s.degraded.Load(), "degraded while link congested")
	})

	t.Run("heavy 0->1 transition resets throughput baseline", func(t *testing.T) {
		s := newHeavySlot()
		s.bytesRecv.Add(50 * 1024) // 更早的小流留下的陈旧字节
		// 首个样本只重置基线。
		lc.evaluateSlotHealth(0, s, interval, true)
		require.Equal(t, 0, s.lowCycles, "lowCycles = %d after baseline reset, want 0", s.lowCycles)
		// 随后的慢周期从重置点开始计数。
		s.bytesRecv.Add(10 * 1024)
		lc.evaluateSlotHealth(0, s, interval, true)
		require.Equal(t, 1, s.lowCycles, "lowCycles = %d, want 1", s.lowCycles)
	})
}

// newTestLifecycle 在 n 个存活槽位上构建生命周期，并给定探测函数（nil 表示禁用探测）。
// 全部 n 个槽位都位于 priority 池（bulk 池保持为空），因此测试以 priority.slots[i] 访问它们。
// 槽位带占位连接身份（探测在这一代无连接时不拨号）；无连接的情形见 TestProbeSkippedWithoutConnection。
func newTestLifecycle(n int, probe func(context.Context, *transportSlot) (float64, probeVerdict)) (*h2Health, *h2Scheduler) {
	slots := make([]*transportSlot, n)
	for i := range slots {
		slots[i] = probeSlotWithPool()
	}
	sch := &h2Scheduler{
		priority: &slotPool{
			slots:    slots,
			maxSlots: n,
			base:     8,
		},
		bulk: &slotPool{
			slots:    []*transportSlot{probeSlotWithPool()},
			maxSlots: 1,
			base:     16,
		},
	}
	sch.priority.liveCount.Store(int32(n))
	lc := &h2Health{sched: sch, probeFunc: probe}
	return lc, sch
}

func TestSuspicionInsteadOfDirectMark(t *testing.T) {
	interval := config.HealthCheckInterval
	// 探测模式：配置了探测函数，因此被动低速只产生嫌疑；
	// degraded 标记由探测确认。（这里的假探测函数不会被调用——
	// 只有被动采样器在运行。）
	lc := &h2Health{probeFunc: func(context.Context, *transportSlot) (float64, probeVerdict) {
		return 0, probeInconclusive
	}}
	s := slotWithPool()
	s.heavy.Store(1)

	low := func() {
		s.bytesRecv.Add(10 * 1024)
		lc.evaluateSlotHealth(0, s, interval, true)
	}
	high := func() {
		s.bytesRecv.Add(2 * 1024 * 1024)
		lc.evaluateSlotHealth(0, s, interval, true)
	}

	low() // 基线重置
	for range config.DegradedPersistCycles {
		low()
	}
	require.False(t, s.degraded.Load(), "probe mode must not mark degraded directly")
	require.True(t, s.suspected, "expected suspicion after persistent low throughput")

	// 一个健康周期无需任何探测即可清除嫌疑。
	high()
	require.False(t, s.suspected, "expected suspicion cleared by healthy throughput")
}

func TestNoProbeFuncFallsBackToPassive(t *testing.T) {
	interval := config.HealthCheckInterval
	// 未配置探测函数（例如没有探测令牌）：被动采样器保持传统的直接标记。
	lc := &h2Health{}
	s := slotWithPool()
	s.heavy.Store(1)

	lc.evaluateSlotHealth(0, s, interval, true) // 基线重置
	for range config.DegradedPersistCycles {
		s.bytesRecv.Add(10 * 1024)
		lc.evaluateSlotHealth(0, s, interval, true)
	}
	require.True(t, s.degraded.Load(), "expected legacy degraded marking without a probe function")
	require.False(t, s.suspected, "legacy mode must not set suspicion")
}

func TestProbeConfirmDegraded(t *testing.T) {
	lc, sch := newTestLifecycle(2, func(context.Context, *transportSlot) (float64, probeVerdict) {
		return 10 * 1024, probeSlow // 10KB/s，远低于 64KB/s
	})
	s := sch.priority.slots[0]
	s.suspected = true

	evaluateProbesForTest(lc, true)
	require.False(t, s.degraded.Load(), "degraded after a single slow probe")
	require.Equal(t, 1, s.probeLowCycles, "probeLowCycles = %d, want 1", s.probeLowCycles)

	s.lastProbeAt = time.Time{} // 绕过冷却
	evaluateProbesForTest(lc, true)
	require.True(t, s.degraded.Load(), "expected degraded after ProbeConfirmCycles slow probes")
	require.False(t, s.suspected, "expected suspicion cleared once degraded")
}

func TestProbeFastClearsSuspicion(t *testing.T) {
	const fastSpeed = 10 * 1024 * 1024 // 10MB/s
	calls := 0
	lc, sch := newTestLifecycle(1, func(context.Context, *transportSlot) (float64, probeVerdict) {
		calls++
		return fastSpeed, probeFast
	})
	s := sch.priority.slots[0]
	s.suspected = true

	evaluateProbesForTest(lc, true)

	require.Equal(t, 1, calls, "probe calls = %d, want 1", calls)
	require.False(t, s.suspected, "fast probe must clear suspicion")
	require.False(t, s.degraded.Load(), "fast probe must not mark degraded")
}

func TestProbeSlotCountsGetProbe(t *testing.T) {
	stats.ResetCounters()
	t.Cleanup(stats.ResetCounters)

	lc, sch := newTestLifecycle(1, func(context.Context, *transportSlot) (float64, probeVerdict) {
		return 10 * 1024 * 1024, probeFast
	})
	s := sch.priority.slots[0]
	s.suspected = true

	evaluateProbesForTest(lc, true)

	snap := stats.Collect()
	require.False(t, snap.SlotProbes != 1 || snap.SlotProbeGet != 1 || snap.SlotProbeHead != 0, "slot probes total/get/head = %d/%d/%d, want 1/1/0", snap.SlotProbes, snap.SlotProbeGet, snap.SlotProbeHead)
}

// 探测进行中换代：结论属于旧连接，必须丢弃，不能把旧连接的快判决记到新连接头上。
func TestProbeResultDroppedWhenConnectionChangesDuringProbe(t *testing.T) {
	lc, sch := newTestLifecycle(1, nil)
	s := sch.priority.slots[0]
	lc.probeFunc = func(context.Context, *transportSlot) (float64, probeVerdict) {
		s.gen.Store(&slotTransport{slot: s, pool: stubPool{}})
		attachConn(s, &countingConn{})
		return 10 * 1024 * 1024, probeFast
	}
	s.suspected = true
	s.probeBackoff = 2

	evaluateProbesForTest(lc, true)

	require.False(t, s.suspected || s.probeBackoff != 0 || s.probeConn != nil ||
		!s.probeHoldUntil.IsZero() || !s.lastProbeAt.IsZero(), "verdict applied across a connection swap: suspected=%v backoff=%d hold=%v lastProbe=%v", s.suspected, s.probeBackoff, s.probeHoldUntil, s.lastProbeAt)
}

// 已知例外（服务端流上限时 net/http 在同一代再拨一条）同样只是换了连接身份：快判决不能记到
// 新连接头上，否则可能用新连接的快清掉旧连接的嫌疑。
func TestProbeResultDroppedWhenSecondConnDialedIntoGeneration(t *testing.T) {
	lc, sch := newTestLifecycle(1, nil)
	s := sch.priority.slots[0]
	lc.probeFunc = func(context.Context, *transportSlot) (float64, probeVerdict) {
		// 代不变，只把同一代的连接身份换成新拨的那条（ErrNoCachedConn 路径）。
		attachConn(s, &countingConn{})
		return 10 * 1024 * 1024, probeFast
	}
	s.suspected = true
	s.probeBackoff = 2

	evaluateProbesForTest(lc, true)

	require.False(t, s.suspected || s.probeBackoff != 0 || s.probeConn != nil ||
		!s.probeHoldUntil.IsZero() || !s.lastProbeAt.IsZero(), "verdict applied across a same-generation dial: suspected=%v backoff=%d hold=%v lastProbe=%v", s.suspected, s.probeBackoff, s.probeHoldUntil, s.lastProbeAt)
}

// 探测判定连接无责后，被动低速在静默期内不得再次起疑：慢源站会稳定复现，否则同一槽位会按
// ProbeCooldown 的节拍无限重探。
func TestProbeHoldOffResuspicion(t *testing.T) {
	interval := config.HealthCheckInterval
	lc, sch := newTestLifecycle(1, func(context.Context, *transportSlot) (float64, probeVerdict) {
		return 10 * 1024 * 1024, probeFast
	})
	s := sch.priority.slots[0]
	s.heavy.Store(1)

	low := func() {
		s.bytesRecv.Add(10 * 1024)
		lc.evaluateSlotHealth(0, s, interval, true)
	}

	low() // 基线重置
	for range config.DegradedPersistCycles {
		low()
	}
	require.True(t, s.suspected, "expected suspicion before the probe")

	evaluateProbesForTest(lc, true)
	require.False(t, s.suspected, "fast probe must clear suspicion")

	for range config.DegradedPersistCycles + 1 {
		low()
	}
	require.False(t, s.suspected, "slow throughput inside the hold must not re-arm suspicion")

	s.probeHoldUntil = time.Now().Add(-time.Second)
	for range config.DegradedPersistCycles {
		low()
	}
	require.True(t, s.suspected, "expected suspicion once the hold expired")
}

// 探测状态属于某一条连接：连接在两次健康周期之间被换掉并立刻重拨时，健康循环看不到
// "这一代无连接"的窗口，旧连接的嫌疑、退避与静默期都不得作用到新连接。
func TestProbeStateDroppedOnConnectionReplacement(t *testing.T) {
	interval := config.HealthCheckInterval
	calls := 0
	lc, sch := newTestLifecycle(1, func(context.Context, *transportSlot) (float64, probeVerdict) {
		calls++
		return 10 * 1024 * 1024, probeFast
	})
	s := sch.priority.slots[0]
	s.heavy.Store(1)
	s.suspected = true
	s.probeConn = s.connIdentity()
	s.probeBackoff = 6
	s.probeHoldUntil = time.Now().Add(config.ProbeHoldWindow)
	s.lastProbeAt = time.Now()

	// 旧连接被回收（换代），下一个开流立刻重拨。
	s.gen.Store(&slotTransport{slot: s, pool: stubPool{}})
	attachConn(s, &countingConn{})

	lc.evaluateSlotHealth(0, s, interval, true)
	evaluateProbesForTest(lc, true)
	require.False(t, s.suspected || s.probeBackoff != 0 || !s.probeHoldUntil.IsZero() || calls != 0, "stale probe state survived the replacement: suspected=%v backoff=%d hold=%v calls=%d", s.suspected, s.probeBackoff, s.probeHoldUntil, calls)

	// 新连接重新积累低速周期后必须从基础冷却开始，而不是继承旧连接的退避。
	low := func() {
		s.bytesRecv.Add(10 * 1024)
		lc.evaluateSlotHealth(0, s, interval, true)
	}
	for range config.DegradedPersistCycles {
		low()
	}
	require.True(t, s.suspected, "expected suspicion to re-arm on the replacement connection")
	evaluateProbesForTest(lc, true)
	require.Equal(t, 1, calls, "probe calls = %d, want 1: the replacement must not inherit the old cooldown", calls)
}

func TestProbeUnsupportedFallsBackToPassive(t *testing.T) {
	lc, sch := newTestLifecycle(1, func(context.Context, *transportSlot) (float64, probeVerdict) {
		return 0, probeUnsupported
	})
	s := sch.priority.slots[0]
	s.suspected = true

	evaluateProbesForTest(lc, true)
	require.False(t, lc.probeUnsupported, "unsupported too early after a single verdict")
	s.lastProbeAt = time.Time{}
	evaluateProbesForTest(lc, true)
	require.True(t, lc.probeUnsupported, "expected probeUnsupported after two verdicts")

	// 被动采样器现在直接标记 degraded（传统行为）。
	interval := config.HealthCheckInterval
	s.suspected = false
	s.heavy.Store(1)
	lc.evaluateSlotHealth(0, s, interval, true) // 基线重置
	for range config.DegradedPersistCycles {
		s.bytesRecv.Add(10 * 1024)
		lc.evaluateSlotHealth(0, s, interval, true)
	}
	require.True(t, s.degraded.Load(), "expected legacy degraded marking after fallback")
}

func TestProbeInconclusiveKeepsState(t *testing.T) {
	lc, sch := newTestLifecycle(1, func(context.Context, *transportSlot) (float64, probeVerdict) {
		return 0, probeInconclusive
	})
	s := sch.priority.slots[0]
	s.suspected = true

	evaluateProbesForTest(lc, true)

	require.True(t, s.suspected, "inconclusive probe must keep suspicion")
	require.Equal(t, 0, s.probeLowCycles, "probeLowCycles = %d, want 0", s.probeLowCycles)
	require.False(t, lc.probeUnsupported, "inconclusive must not count as unsupported")
}

func TestProbeCooldown(t *testing.T) {
	calls := 0
	lc, sch := newTestLifecycle(1, func(context.Context, *transportSlot) (float64, probeVerdict) {
		calls++
		return 10 * 1024, probeSlow
	})
	s := sch.priority.slots[0]
	s.suspected = true
	s.lastProbeAt = time.Now() // 刚才探测过

	evaluateProbesForTest(lc, true)

	require.Equal(t, 0, calls, "probe must be skipped within the cooldown")
}

// 得不出结论的探测按连续次数退避：只有 ProbeCooldown 的话同一槽位会无限重试。
func TestProbeInconclusiveBacksOff(t *testing.T) {
	lc, sch := newTestLifecycle(1, func(context.Context, *transportSlot) (float64, probeVerdict) {
		return 0, probeInconclusive
	})
	s := sch.priority.slots[0]
	s.suspected = true

	evaluateProbesForTest(lc, true)
	require.Equal(t, 1, s.probeBackoff, "probeBackoff = %d after one inconclusive probe, want 1", s.probeBackoff)
	require.True(t, s.suspected, "an inconclusive probe must keep suspicion")

	// 退避期内即使已过 ProbeCooldown 也不得重试。
	calls := 0
	lc.probeFunc = func(context.Context, *transportSlot) (float64, probeVerdict) {
		calls++
		return 0, probeInconclusive
	}
	s.lastProbeAt = time.Now().Add(-config.ProbeCooldown)
	evaluateProbesForTest(lc, true)
	require.Equal(t, 0, calls, "probe calls = %d inside the backoff, want 0", calls)

	// 退避到期后重试，退避继续翻倍。
	s.lastProbeAt = time.Now().Add(-2 * config.ProbeCooldown)
	evaluateProbesForTest(lc, true)
	require.False(t, calls != 1 || s.probeBackoff != 2, "calls = %d, probeBackoff = %d, want 1/2", calls, s.probeBackoff)

	// 结论性判决把退避清零。
	lc.probeFunc = func(context.Context, *transportSlot) (float64, probeVerdict) {
		return 10 * 1024 * 1024, probeFast
	}
	s.lastProbeAt = time.Time{}
	s.suspected = true
	evaluateProbesForTest(lc, true)
	require.Equal(t, 0, s.probeBackoff, "probeBackoff = %d after a conclusive verdict, want 0", s.probeBackoff)
}

// 空闲与恢复都不属于"连续 inconclusive"的判定序列：退避必须清零，否则零散的探测会把
// 冷却一路顶到 ProbeMaxBackoff。
func TestProbeProgressResetOnRecoveryAndIdle(t *testing.T) {
	interval := config.HealthCheckInterval
	lc, sch := newTestLifecycle(1, nil)
	s := sch.priority.slots[0]
	s.heavy.Store(1)
	s.suspected = true
	s.probeConn = s.connIdentity()
	s.probeBackoff = 6
	s.probeLowCycles = 1

	// 恢复：吞吐回到阈值以上。
	lc.evaluateSlotHealth(0, s, interval, true) // 基线
	s.bytesRecv.Add(int64(config.DegradedThroughputThreshold) * int64(interval/time.Second))
	lc.evaluateSlotHealth(0, s, interval, true)
	require.False(t, s.suspected || s.probeBackoff != 0 || s.probeLowCycles != 0, "after recovery: suspected=%v backoff=%d lowCycles=%d, want false/0/0", s.suspected, s.probeBackoff, s.probeLowCycles)

	// 空闲：重流结束。
	s.suspected = true
	s.probeBackoff = 6
	s.probeLowCycles = 1
	s.heavy.Store(0)
	lc.evaluateSlotHealth(0, s, interval, true)
	require.False(t, s.suspected || s.probeBackoff != 0 || s.probeLowCycles != 0, "after idle: suspected=%v backoff=%d lowCycles=%d, want false/0/0", s.suspected, s.probeBackoff, s.probeLowCycles)
}

func TestProbeCooldownBackoffCap(t *testing.T) {
	{
		got := probeCooldown(0)
		require.Equal(t, config.ProbeCooldown, got, "probeCooldown(0) = %v, want %v", got, config.ProbeCooldown)
	}
	{
		got := probeCooldown(1)
		require.Equal(t, 2*config.ProbeCooldown, got, "probeCooldown(1) = %v, want %v", got, 2*config.ProbeCooldown)
	}
	{
		got := probeCooldown(64)
		require.Equal(t, config.ProbeMaxBackoff, got, "probeCooldown(64) = %v, want the cap %v", got, config.ProbeMaxBackoff)
	}
}

func TestProbeMaxPerInterval(t *testing.T) {
	calls := 0
	lc, sch := newTestLifecycle(3, func(context.Context, *transportSlot) (float64, probeVerdict) {
		calls++
		return 10 * 1024, probeSlow
	})
	for i := range 3 {
		sch.priority.slots[i].suspected = true
	}

	evaluateProbesForTest(lc, true)

	require.Equal(t, config.ProbeMaxPerInterval, calls, "probe calls = %d, want %d", calls, config.ProbeMaxPerInterval)
	require.Equal(t, 0, sch.priority.slots[2].probeLowCycles, "the third suspect must wait for the next tick")
}

// 被怀疑的连接已不在这一代时不得探测：判据是连接作用域的，嫌疑随连接一起作废。
func TestProbeSkippedWithoutConnection(t *testing.T) {
	calls := 0
	lc, sch := newTestLifecycle(1, func(context.Context, *transportSlot) (float64, probeVerdict) {
		calls++
		return 10 * 1024 * 1024, probeFast
	})
	s := sch.priority.slots[0]
	s.generation().conn.Store(nil) // 这一代的连接已经不在了
	s.suspected = true
	s.probeLowCycles = 1

	evaluateProbesForTest(lc, true)

	require.Equal(t, 0, calls, "probe calls = %d without a connection, want 0", calls)
	require.False(t, s.suspected || s.probeLowCycles != 0, "stale suspicion must be dropped together with its connection")
}

// 观测不到连接身份的适配器（h3）只能按池粒度降级：池还活着时探测必须执行，否则这条槽位
// 永远不会被判成 degraded，半死的 QUIC 连接只能等轮换。
func TestProbeRunsForPoolLevelSlot(t *testing.T) {
	calls := 0
	lc, sch := newTestLifecycle(1, func(context.Context, *transportSlot) (float64, probeVerdict) {
		calls++
		return 10 * 1024, probeSlow
	})
	s := sch.priority.slots[0]
	// 这一代没有连接身份，只有"池里有活连接"：h3 适配器观测不到 httptrace 的身份。
	s.gen.Store(&slotTransport{slot: s, pool: stubPool{alive: true}})
	s.gen.Load().poolAlive.Store(true)
	s.suspected = true
	s.probeLowCycles = config.ProbeConfirmCycles - 1

	evaluateProbesForTest(lc, true)

	require.Equal(t, 1, calls, "probe calls = %d, want 1", calls)
	require.True(t, s.degraded.Load(), "a slow pool-level slot must be marked degraded")
}

// 池里也没有活连接时仍然不得探测：那时结论会属于一条不存在的连接。
func TestProbeStillSkippedWithoutPoolOrConn(t *testing.T) {
	calls := 0
	lc, sch := newTestLifecycle(1, func(context.Context, *transportSlot) (float64, probeVerdict) {
		calls++
		return 0, probeInconclusive
	})
	s := sch.priority.slots[0]
	s.gen.Store(&slotTransport{slot: s, pool: stubPool{alive: false}})
	s.suspected = true

	evaluateProbesForTest(lc, true)

	require.Equal(t, 0, calls, "probe calls = %d without a connection or a live pool, want 0", calls)
}

func TestProbesPausedOnCongestedLink(t *testing.T) {
	calls := 0
	lc, sch := newTestLifecycle(1, func(context.Context, *transportSlot) (float64, probeVerdict) {
		calls++
		return 10 * 1024, probeSlow
	})
	sch.priority.slots[0].suspected = true

	evaluateProbesForTest(lc, false)

	require.Equal(t, 0, calls, "no probes while the link is congested")
}

func TestProbesDisabledWithoutProbeFunc(t *testing.T) {
	lc, sch := newTestLifecycle(1, nil)
	sch.priority.slots[0].suspected = true

	evaluateProbesForTest(lc, true)

	require.Equal(t, 0, sch.priority.slots[0].probeLowCycles, "no probing without a probe function")
}

func TestRotationDue(t *testing.T) {
	now := time.Now()
	t.Run("lifetime exceeded", func(t *testing.T) {
		lc := &h2Health{connLifetime: time.Minute}
		s := &transportSlot{}
		s.expireAt.Store(now.Add(-2 * time.Minute).UnixNano())
		require.True(t, lc.rotationDue(s, now), "expected rotation due by age")
	})

	t.Run("bytes exceeded", func(t *testing.T) {
		lc := &h2Health{connLifetime: time.Hour, connMaxBytes: 1024}
		s := &transportSlot{}
		s.expireAt.Store(now.Add(time.Hour).UnixNano())
		s.connBytes.Store(2048)
		require.True(t, lc.rotationDue(s, now), "expected rotation due by bytes")
	})

	t.Run("fresh connection not due", func(t *testing.T) {
		lc := &h2Health{connLifetime: time.Minute, connMaxBytes: 1024}
		s := &transportSlot{}
		s.expireAt.Store(now.Add(time.Minute).UnixNano())
		s.connBytes.Store(512)
		require.False(t, lc.rotationDue(s, now), "fresh connection must not rotate")
	})

	t.Run("never dialed slot not due by age", func(t *testing.T) {
		lc := &h2Health{connLifetime: time.Minute}
		s := &transportSlot{}
		require.False(t, lc.rotationDue(s, now), "undialed slot must not rotate")
	})
}

func TestRotationLifetimeJitter(t *testing.T) {
	const base = 15 * time.Minute
	span := base * 3 / 10
	min, max := base-span, base+span
	for range 1000 {
		got := rotationLifetime(base)
		require.False(t, got < min || got > max, "rotationLifetime(%v) = %v, want within [%v, %v]", base, got, min, max)
	}
}

func TestEvaluateRotation(t *testing.T) {
	t.Run("marks expiring and completes rotation when idle", func(t *testing.T) {
		lc := &h2Health{connLifetime: time.Minute}
		s := slotWithGenFactory()
		oldGen := s.generation()
		s.expireAt.Store(time.Now().Add(-2 * time.Minute).UnixNano())
		s.connBytes.Store(1024)
		s.active.Store(1)
		// 第一轮：仍然忙碌，只标记 expiring。
		applySchedEventsForTest(lc.evaluateRotation(0, s))
		require.True(t, s.expiring.Load(), "expected expiring mark")
		// 第二轮：现在空闲，轮换完成并清除标记。
		// 截止时间与字节数也被清零，因此已完成的轮换不会
		// 在复用连接的状态上再次触发。
		s.active.Store(0)
		applySchedEventsForTest(lc.evaluateRotation(0, s))
		require.NotSame(t, oldGen, s.generation(), "idle rotation must install a successor generation")
		require.False(t, s.expiring.Load(), "expected expiring cleared after rotation")
		require.Zero(t, s.expireAt.Load(), "expireAt = %d, want 0 after rotation completed", s.expireAt.Load())
		require.Zero(t, s.connBytes.Load(), "connBytes = %d, want 0 after rotation completed", s.connBytes.Load())
		// 第三轮：槽位已无连接，因此每次 tick 都不得再次标记 expiring。
		applySchedEventsForTest(lc.evaluateRotation(0, s))
		require.False(t, s.expiring.Load(), "expected no expiring mark after rotation completed")
	})

	t.Run("fresh connection not expiring", func(t *testing.T) {
		lc := &h2Health{connLifetime: time.Hour}
		s := slotWithPool()
		s.expireAt.Store(time.Now().Add(time.Hour).UnixNano())
		applySchedEventsForTest(lc.evaluateRotation(0, s))
		require.False(t, s.expiring.Load(), "fresh connection must not expire")
	})
}

func TestResetRotationClearsMarks(t *testing.T) {
	s := &transportSlot{}
	// 槽位复用时会带着前一条连接的状态；resetRotation 必须恢复到"无连接"基线，
	// 否则 rotationDue 会在复用连接上触发。
	s.degraded.Store(true)
	s.expiring.Store(true)
	s.reverify.Store(true) // 挂起嫌疑同样是连接作用域的
	s.expireAt.Store(time.Now().Add(-time.Minute).UnixNano())
	s.connBytes.Store(1024)

	s.resetRotation()

	require.False(t, s.degraded.Load(), "expected degraded cleared")
	require.False(t, s.expiring.Load(), "expected expiring cleared")
	require.False(t, s.reverify.Load(), "expected the suspend suspicion cleared with the connection")
	require.Zero(t, s.connBytes.Load(), "connBytes = %d, want 0", s.connBytes.Load())
	require.Zero(t, s.expireAt.Load(), "expireAt = %d, want 0 (no connection yet)", s.expireAt.Load())
	// 没有连接的槽位绝不能被判为过期。
	lc := &h2Health{connLifetime: time.Minute}
	require.False(t, lc.rotationDue(s, time.Now()), "slot without a connection must not be due for rotation")
}

func TestResetConnClearsMarks(t *testing.T) {
	s := &transportSlot{}
	// 一个超过寿命、带字节数的 retiring 槽位（degraded+expiring）：
	// 建立新连接后，轮换状态重新开始，旧连接的 degraded 判定失效。
	s.degraded.Store(true)
	s.expiring.Store(true)
	s.reverify.Store(true) // 新连接天然没有挂起嫌疑
	s.expireAt.Store(time.Now().Add(-time.Minute).UnixNano())
	s.connBytes.Store(1024)

	s.resetConn(time.Hour)

	require.False(t, s.degraded.Load(), "expected degraded cleared on a fresh connection")
	require.False(t, s.expiring.Load(), "expected expiring cleared on a fresh connection")
	require.False(t, s.reverify.Load(), "expected the suspend suspicion cleared on a fresh connection")
	require.Zero(t, s.connBytes.Load(), "connBytes = %d, want 0", s.connBytes.Load())
	{
		expireAt := s.expireAt.Load()
		require.Greater(t, expireAt, time.Now().UnixNano(), "expireAt = %d, want a future deadline", expireAt)
	}
}
