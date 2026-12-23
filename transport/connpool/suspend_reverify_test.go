package connpool

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/require"
)

// TestSuspendSamplerDetectsSleep 守住判据：挂起只体现为墙钟推进减单调钟推进的离差，
// ticker 的实到间隔量不到它（定时器在自己的时间轴上并没有迟到）。
func TestSuspendSamplerDetectsSleep(t *testing.T) {
	var s suspendSampler
	// 任意的正起点；真实的 suspendOffset 是 1.7e18 量级（墙钟 UnixNano 减去进程内
	// 单调读数），零值留给"还没采样过"。
	const base = int64(100 * time.Second)

	{
		_, ok := s.sampleOffset(base)
		require.False(t, ok, "the first sample has no predecessor: ok must be false")
	}

	// 正常的一跳：墙钟与单调钟同步前进 ⇒ offset 不变，离差为 0。
	div, ok := s.sampleOffset(base)
	require.True(t, ok, "the second sample must produce a divergence")
	require.Zero(t, div, "divergence = %v on a normal tick, want 0", div)

	// 挂起 17 分钟：墙钟照走、单调钟冻结 ⇒ offset 恰好跳过睡眠时长。
	div, ok = s.sampleOffset(base + int64(17*time.Minute))
	require.True(t, ok, "the third sample must produce a divergence")
	{
		want := 17 * time.Minute
		require.Equal(t, want, div, "divergence = %v, want %v (the invisible sleep)", div, want)
	}
	require.GreaterOrEqual(t, div, config.SuspendDivergenceThreshold, "divergence %v below the threshold %v", div, config.SuspendDivergenceThreshold)

	// sample 要把当前时刻换算成这个标量。跑着的时钟上相邻两次采样的离差只有读数
	// 抖动的量级（墙钟与单调读数分别取自运行时，可能相差亚微秒，因此允许轻微为负），
	// 远低于挂起阈值。
	var s2 suspendSampler
	{
		_, ok := s2.sample(time.Now())
		require.False(t, ok, "the first sample must only establish the baseline")
	}
	{
		div, ok := s2.sample(time.Now())
		require.False(t, !ok || div > time.Millisecond || div < -time.Millisecond, "sample on a running clock = (%v, %v), want a sub-millisecond divergence", div, ok)
	}
}

// suspendIn 把采样器的基线放到"墙钟比单调钟早 d"的位置，模拟 d 之前睡了一觉：
// 下一次采样就会量到 d 的离差。真实挂起留下的正是这个形状。priming 自己不得产生
// 挂起判定（它把基线往回拨，离差是负的）。
func suspendIn(t *testing.T, s *suspendSampler, d time.Duration) {
	t.Helper()
	{
		div, ok := s.sampleOffset(suspendOffset(time.Now()) - int64(d))
		require.False(t, ok &&
			div >= config.SuspendDivergenceThreshold, "priming the baseline reported a suspension: %v", div)
	}
}

// suspendDriver 把挂起处理接到一个只有采样器与调度器的引擎上：测试用它注入挂起事件。
func suspendDriver(lc *h2Health) *poolTransport {
	lc.sched.health = lc
	return &poolTransport{sched: lc.sched}
}

// TestObserveSuspendCountsOncePerSuspension 固定"一次挂起恰好一次武装与记账"：迟到的
// 观测不会重复记账或重新武装槽位，并发采样只有 CAS 的赢家拿到离差。
func TestObserveSuspendCountsOncePerSuspension(t *testing.T) {
	probe := func(context.Context, *transportSlot) (float64, probeVerdict) { return 0, probeInconclusive }

	t.Run("sequential observers", func(t *testing.T) {
		lc, conns := suspectLifecycle(t, 2, probe)
		pt := suspendDriver(lc)
		stats.ResetCounters()

		suspendIn(t, &pt.suspend, 20*time.Minute)
		pt.observeSuspend(time.Now()) // 醒来后第一个开流

		{
			got := stats.Collect().SuspendDetected
			require.Equal(t, int64(1), got, "suspend_detected = %d, want 1", got)
		}
		for i, c := range conns {
			{
				got := c.closes.Load()
				require.Zero(t, got, "connection %d closed %d times on a suspicion, want 0", i, got)
			}
		}
		// 复核完成：标记被清掉——这正是旧实现被重复武装的前提。
		for _, s := range lc.sched.priority.slots {
			s.reverify.Store(false)
		}

		// 健康循环的第一个 tick（≤5s 后）观测同一次挂起。
		pt.observeSuspend(time.Now().Add(3 * time.Second))

		{
			got := stats.Collect().SuspendDetected
			require.Equal(t, int64(1), got, "suspend_detected = %d after a late observation, want 1", got)
		}
		for i, s := range lc.sched.priority.slots {
			require.False(t, s.reverify.Load(), "slot %d re-armed by a late observation of the same suspension", i)
		}
	})

	t.Run("concurrent observers", func(t *testing.T) {
		lc, _ := suspectLifecycle(t, 2, probe)
		pt := suspendDriver(lc)
		stats.ResetCounters()

		suspendIn(t, &pt.suspend, 20*time.Minute)
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() { pt.observeSuspend(time.Now()) })
		}
		wg.Wait()

		{
			got := stats.Collect().SuspendDetected
			require.Equal(t, int64(1), got, "suspend_detected = %d, want exactly 1 per suspension", got)
		}
	})

	t.Run("a second suspension is counted again", func(t *testing.T) {
		lc, _ := suspectLifecycle(t, 2, probe)
		pt := suspendDriver(lc)
		stats.ResetCounters()

		suspendIn(t, &pt.suspend, 20*time.Minute)
		pt.observeSuspend(time.Now())
		pt.observeSuspend(time.Now().Add(3 * time.Second)) // 同一次挂起的迟到观测

		suspendIn(t, &pt.suspend, 20*time.Minute) // 又睡了一觉
		pt.observeSuspend(time.Now())

		{
			got := stats.Collect().SuspendDetected
			require.Equal(t, int64(2), got, "suspend_detected = %d, want 2 (one per suspension)", got)
		}
	})
}

// 挂起跳变越过 h2 的空闲阈值后，空闲连接必须直接退役：net/http 会用墙钟判 tooIdle 并
// 拒绝复用，留到开流时只会在同一代里再拨一条（second_conn_in_generation）。
func TestSuspendRetiresIdleConnPastH2Timeout(t *testing.T) {
	probe := func(context.Context, *transportSlot) (float64, probeVerdict) { return 0, probeInconclusive }

	newIdleSlot := func(t *testing.T, idleFor time.Duration) (*h2Health, *transportSlot, *slotTransport, *countingConn) {
		t.Helper()
		lc, sch := newTestLifecycle(1, probe)
		s := sch.priority.slots[0]
		s.newGen = func() *slotTransport { return &slotTransport{slot: s, pool: stubPool{}} }
		gen := s.generation()
		conn := &countingConn{}
		attachConn(s, conn)
		lc.idleTimeout = time.Minute
		s.idleSince.Store(time.Now().Add(-idleFor).UnixNano())
		return lc, s, gen, conn
	}

	t.Run("idle past the threshold is retired", func(t *testing.T) {
		lc, s, gen, conn := newIdleSlot(t, 2*time.Minute)

		lc.onSuspend(time.Now())

		require.NotSame(t, gen, s.generation(), "an idle connection past the h2 idle timeout must be retired")
		require.Nil(t, gen.conn.Load(), "the retired generation must not keep a connection identity")
		{
			got := conn.closes.Load()
			require.Zero(t, got, "connection hard-closed %d times, want 0: a racing stream must not be broken", got)
		}
		require.False(t, s.reverify.Load(), "a retired slot must not be armed for reverify")
	})

	t.Run("stream that just started is not retired", func(t *testing.T) {
		lc, s, gen, conn := newIdleSlot(t, 2*time.Minute)
		s.active.Store(1)

		lc.onSuspend(time.Now())

		require.False(t, s.generation() != gen || conn.closes.Load() != 0, "a connection with an active stream must not be retired")
		require.True(t, s.reverify.Load(), "the suspect slot must be armed for reverify")
	})

	t.Run("recently idle connection stays for reverify", func(t *testing.T) {
		lc, s, gen, conn := newIdleSlot(t, time.Second)

		lc.onSuspend(time.Now())

		require.False(t, s.generation() != gen || conn.closes.Load() != 0, "a recently idle connection must not be retired")
		require.True(t, s.reverify.Load(), "the suspect slot must be armed for reverify")
	})

	t.Run("retires without a probe token", func(t *testing.T) {
		lc, s, gen, _ := newIdleSlot(t, 2*time.Minute)
		lc.probeFunc = nil

		lc.onSuspend(time.Now())

		require.NotSame(t, gen, s.generation(), "the idle sweep must not depend on a probe token")
	})
}

// idleSince 跟随流的开合：开流清零（连接在用），最后一个流结束记下墙钟时刻。
func TestSlotIdleSinceTracksStreams(t *testing.T) {
	srv, _ := newH2Server(t)
	tr := newRecoveryTransport(t, srv.URL, "")
	htr, ok := tr.(*poolTransport)
	require.True(t, ok, "transport type = %T, want *poolTransport", tr)
	slot := h2Sched(t, htr).priority.slots[0]

	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
		HighPriority: true,
	})
	require.NoError(t, err)
	{
		got := slot.idleSince.Load()
		require.Zero(t, got, "idleSince = %d while a stream is active, want 0", got)
	}
	{
		_, err := stream.Write([]byte("abcd"))
		require.NoError(t, err, "write bootstrap record")
	}
	awaitResponse(t, stream, 2*time.Second)
	{
		err := stream.Close()
		require.NoError(t, err, "close stream")
	}
	{
		got := slot.active.Load()
		require.Zero(t, got, "active streams = %d after close, want 0", got)
	}
	require.NotZero(t, slot.idleSince.Load(), "the connection must record when it became idle")
}

// suspectLifecycle 构建一个带连接的槽位集合：priority 池 n 个、bulk 池 1 个，
// 全部处于活跃状态且各有一条可观测关闭次数的连接。
func suspectLifecycle(t *testing.T, n int, probe func(context.Context, *transportSlot) (float64, probeVerdict)) (*h2Health, []*countingConn) {
	t.Helper()
	lc, sch := newTestLifecycle(n, probe)
	sch.bulk.liveCount.Store(1)

	var conns []*countingConn
	attach := func(s *transportSlot) {
		c := &countingConn{}
		attachConn(s, c)
		// 模拟"有活跃流、刚刚还在采样"的槽位：baseline 非零，且被标记过 heavy。
		s.lastHeavy = 1
		s.bytesRecv.Store(1024)
		conns = append(conns, c)
	}
	for _, s := range sch.priority.slots {
		attach(s)
	}
	attach(sch.bulk.slots[0])
	return lc, conns
}

// TestSuspendMarksSuspectsWithoutClosing 覆盖挂起处理的两条纪律：只标记嫌疑，
// 绝不关闭连接（判死权留给开流前的复核）；健康循环侧另有一次采样基线重置，
// 使挂起期间的"零吞吐"不会被喂给降级检测。
func TestSuspendMarksSuspectsWithoutClosing(t *testing.T) {
	lc, conns := suspectLifecycle(t, 2, func(context.Context, *transportSlot) (float64, probeVerdict) {
		return 0, probeInconclusive // 不会被调用：识别到挂起只做标记
	})

	pt := suspendDriver(lc)
	suspendIn(t, &pt.suspend, 20*time.Minute)
	pt.observeSuspend(time.Now())

	for i, s := range append([]*transportSlot{lc.sched.priority.slots[0], lc.sched.priority.slots[1]}, lc.sched.bulk.slots[0]) {
		require.True(t, s.reverify.Load(), "slot %d: expected a reverify mark", i)
		// 同一次处理里重置采样基线：挂起期间的"零吞吐"不会被喂给降级检测。
		require.Equal(t, 0, s.lastHeavy, "slot %d: lastHeavy = %d, want the sampling baseline reset", i, s.lastHeavy)
	}
	for i, c := range conns {
		{
			got := c.closes.Load()
			require.Zero(t, got, "connection %d closed %d times on a suspicion, want 0", i, got)
		}
	}
}

// TestSuspendWithoutProbeTokenDoesNotMark 固定"无法复核就不标记"：
// 未配置探测令牌时开流路径没有判活手段，把嫌疑留给它等于按嫌疑判死。
// 采样基线仍然要重置（挂起事件的递增与是否有判活手段无关）。
func TestSuspendWithoutProbeTokenDoesNotMark(t *testing.T) {
	lc, conns := suspectLifecycle(t, 1, nil)

	pt := suspendDriver(lc)
	suspendIn(t, &pt.suspend, 20*time.Minute)
	pt.observeSuspend(time.Now())

	for i, s := range lc.sched.priority.slots {
		require.False(t, s.reverify.Load(), "slot %d: marked without any way to reverify", i)
		// 采样基线仍然要重置：挂起记账与是否有判活手段无关。
		require.Equal(t, 0, s.lastHeavy, "slot %d: lastHeavy = %d, want the sampling baseline reset", i, s.lastHeavy)
	}
	for i, c := range conns {
		{
			got := c.closes.Load()
			require.Zero(t, got, "connection %d closed %d times, want 0", i, got)
		}
	}
}

// TestSlotInvalidateConnIdentity 覆盖复核失效所依赖的身份纪律：身份就是调用方
// 持有的那一代（见 slotTransport），只有它仍是当前一代、且仍持有那条连接时才
// 会被关闭；复核或判死慢了一步，也不会误杀之后新建的连接。
func TestSlotInvalidateConnIdentity(t *testing.T) {
	t.Run("matching identity is closed exactly once", func(t *testing.T) {
		conn := &countingConn{}
		slot, sc := newCountingSlot(conn)
		gen := slot.generation()
		slot.expiring.Store(true)

		require.True(t, slot.invalidateConnIf(gen, sc, "test"), "expected this call to be the closer")
		{
			got := conn.closes.Load()
			require.Equal(t, int32(1), got, "closes = %d, want 1", got)
		}
		require.Nil(t, slot.connIdentity(), "the generation's conn pointer must be cleared")
		require.False(t, slot.expiring.Load(), "connection-scoped marks must be cleared with the connection")
		require.False(t, slot.invalidateConnIf(gen, sc, "test"), "a second invalidation of the same identity must be a no-op")
		{
			got := conn.closes.Load()
			require.Equal(t, int32(1), got, "closes = %d after a repeated invalidation, want 1", got)
		}
	})

	t.Run("a retired generation never kills the newer connection", func(t *testing.T) {
		oldConn := &countingConn{}
		newConn := &countingConn{}

		slot := slotWithGenFactory()
		oldGen := slot.generation()
		oldID := attachConn(slot, oldConn)
		// 另一条流判死：旧连接被关掉，槽位换到新一代，新一代拨出了自己的连接。
		require.True(t, slot.invalidateConnIf(oldGen, oldID, "test"), "the first invalidation must win")
		newGen := slot.generation()
		newSC := attachConn(slot, newConn)

		// 复核/判死慢了一步：手里拿的还是旧一代（已换代）的身份。
		require.False(t, slot.invalidateConnIf(oldGen, oldID, "test"), "a retired identity must not win its CAS twice")
		{
			got := oldConn.closes.Load()
			require.Equal(t, int32(1), got, "old connection closed %d times, want 1 (the first invalidation only)", got)
		}
		{
			got := newConn.closes.Load()
			require.Zero(t, got, "new connection closed %d times, want 0", got)
		}
		require.Same(t, newGen, slot.generation(), "a retired generation must not replace the current pool")
		require.Same(t, newSC, newGen.conn.Load(), "the current generation must keep its own connection")
	})

	t.Run("a stale expected identity closes only itself and keeps the replacement", func(t *testing.T) {
		slot := slotWithGenFactory()
		gen := slot.generation()
		oldConn := &countingConn{}
		oldID := attachConn(slot, oldConn)
		// 探测期间 net/http 在同一代里重拨了一条：身份已被顶替，但调用方手里还是旧身份。
		replacementConn := &countingConn{}
		replacementID := attachConn(slot, replacementConn)

		require.True(t, slot.invalidateConnIf(gen, oldID, "test"), "a stale expected identity must still close its own connection")
		{
			got := oldConn.closes.Load()
			require.Equal(t, int32(1), got, "old connection closed %d times, want 1", got)
		}
		{
			got := replacementConn.closes.Load()
			require.Zero(t, got, "replacement connection closed %d times, want 0", got)
		}
		require.Same(t, gen, slot.generation(), "closing a replaced identity must keep the generation")
		require.Same(t, replacementID, gen.conn.Load(), "the replacement must stay the generation's connection identity")
	})

	t.Run("nil identity never claims the current one", func(t *testing.T) {
		conn := &countingConn{}
		slot, sc := newCountingSlot(conn)
		gen := slot.generation()

		require.False(t, slot.invalidateConnIf(gen, nil, "test"), "nil identity must not be reported as closed")
		{
			got := conn.closes.Load()
			require.Zero(t, got, "the current connection was closed %d times, want 0", got)
		}
		require.False(t, slot.generation() != gen || slot.connIdentity() != sc, "a nil identity must leave the generation and its connection untouched")
		require.False(t, slot.invalidateConnIf(nil, nil, "test"), "a nil generation must not be reported as closed")
	})
}

// TestReverifySlotDecisions 用可控的判活结论覆盖复核的三种结局。它是纯决策
// 测试（不经过 net/http）：只断言"谁被关、标记是否清掉"。
func TestReverifySlotDecisions(t *testing.T) {
	tests := []struct {
		name       string
		liveness   func(ctx context.Context, gen *slotTransport) (bool, bool)
		wantClosed int32
		wantCalls  int32
	}{
		{
			name:       "alive keeps the connection",
			liveness:   func(context.Context, *slotTransport) (bool, bool) { return true, true },
			wantClosed: 0,
			wantCalls:  1,
		},
		{
			name:       "unreachable replaces the connection",
			liveness:   func(context.Context, *slotTransport) (bool, bool) { return false, true },
			wantClosed: 1,
			wantCalls:  1,
		},
		{
			name:       "unknown verdict keeps the connection",
			liveness:   func(context.Context, *slotTransport) (bool, bool) { return false, false },
			wantClosed: 0,
			wantCalls:  1,
		},
		{
			name:       "no liveness probe keeps the connection",
			liveness:   nil,
			wantClosed: 0,
			wantCalls:  0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := &countingConn{}
			slot, _ := newCountingSlot(conn)
			slot.reverify.Store(true)

			var calls atomic.Int32
			tr := &poolTransport{}
			if tt.liveness != nil {
				tr.liveness = func(ctx context.Context, gen *slotTransport) (bool, bool) {
					calls.Add(1)
					return tt.liveness(ctx, gen)
				}
			}

			tr.reverifySlot(context.Background(), slot)

			{
				got := calls.Load()
				require.Equal(t, tt.wantCalls, got, "liveness calls = %d, want %d", got, tt.wantCalls)
			}
			{
				got := conn.closes.Load()
				require.Equal(t, tt.wantClosed, got, "closes = %d, want %d", got, tt.wantClosed)
			}
			require.False(t, slot.reverify.Load(), "the suspicion must be cleared once the verdict is in")
		})
	}
}

// TestReverifySlotKeepsConnectionReplacedDuringProbe 固定"复核期间 net/http 自己换了连接"的
// 结局：HEAD 的结论无法归因到开始时捕获的那条连接，此时既不硬关未被本次探测覆盖的旧连接
// （它可能仍在承载其他在飞流），也不能把换代继续推给已经自愈的替代连接。
func TestReverifySlotKeepsConnectionReplacedDuringProbe(t *testing.T) {
	oldConn := &countingConn{}
	slot, _ := newCountingSlot(oldConn)
	slot.reverify.Store(true)
	gen := slot.generation()

	replacement := &countingConn{}
	var replacementID *Conn
	tr := &poolTransport{liveness: func(_ context.Context, g *slotTransport) (bool, bool) {
		require.Same(t, gen, g, "liveness probed %p, want the generation reverifySlot captured", g)
		// 模拟 DialTLSContext 的 Swap：旧连接被判不可复用，新连接顶替了身份。
		replacementID = attachConn(slot, replacement)
		return false, true
	}}

	tr.reverifySlot(context.Background(), slot)

	{
		got := oldConn.closes.Load()
		require.Zero(t, got, "old connection closed %d times, want 0: the probe verdict cannot be attributed after replacement", got)
	}
	{
		got := replacement.closes.Load()
		require.Zero(t, got, "replacement connection closed %d times, want 0", got)
	}
	require.Same(t, gen, slot.generation(), "the slot must keep its generation: the replacement already made it usable")
	require.Same(t, replacementID, gen.conn.Load(), "the replacement must stay the generation's connection identity")
	require.False(t, slot.reverify.Load(), "the suspicion must be cleared")
}

// TestReverifySlotProbeTimeoutKeepsConnection 固定"探测自己的预算到期不是连接已死的证据"：
// 即使注入的判活函数忽略 ctx 并返回不可达，复核也不能据此关闭仍承载在飞流的连接。
func TestReverifySlotProbeTimeoutKeepsConnection(t *testing.T) {
	conn := &countingConn{}
	slot, _ := newCountingSlot(conn)
	slot.reverify.Store(true)

	tr := &poolTransport{
		liveness: func(ctx context.Context, _ *slotTransport) (bool, bool) {
			<-ctx.Done() // 探测直到自己的预算到期也没有结论
			return false, true
		},
	}

	tr.reverifySlot(context.Background(), slot)

	{
		got := conn.closes.Load()
		require.Zero(t, got, "closes = %d, want 0 when the probe budget expired", got)
	}
	require.NotNil(t, slot.connIdentity(), "an inconclusive probe must keep the connection identity")
	require.False(t, slot.reverify.Load(), "the suspicion must be cleared after this round")
}

// TestReverifySlotCanceledCallerKeepsSuspicion 固定"调用方取消不是连接的结论"：
// 本地连接刚被关掉就触发复核时，绝不能因此把一条健康连接判死；嫌疑保留给
// 下一次开流。
func TestReverifySlotCanceledCallerKeepsSuspicion(t *testing.T) {
	conn := &countingConn{}
	slot, _ := newCountingSlot(conn)
	slot.reverify.Store(true)

	var calls atomic.Int32
	tr := &poolTransport{
		liveness: func(context.Context, *slotTransport) (bool, bool) {
			calls.Add(1)
			return false, true // 若被调用就会判死
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tr.reverifySlot(ctx, slot)

	{
		got := calls.Load()
		require.Zero(t, got, "liveness calls = %d on a canceled caller, want 0", got)
	}
	{
		got := conn.closes.Load()
		require.Zero(t, got, "closes = %d on a canceled caller, want 0", got)
	}
	require.True(t, slot.reverify.Load(), "the suspicion must survive for the next open")
}

// TestReverifySlotDetachesProbeFromCallerCancellation 固定判活跑在剥掉调用方
// 取消的上下文上：请求方在复核期间被取消（浏览器关掉本地连接是常态）不能让
// 探测失败，进而把这条连接上其他在飞的流一起切断。
func TestReverifySlotDetachesProbeFromCallerCancellation(t *testing.T) {
	conn := &countingConn{}
	slot, _ := newCountingSlot(conn)
	slot.reverify.Store(true)

	probeStarted := make(chan struct{})
	verdict := make(chan bool, 1)
	tr := &poolTransport{
		liveness: func(ctx context.Context, _ *slotTransport) (bool, bool) {
			close(probeStarted)
			verdict <- ctx.Err() == nil // 探测自己看到的上下文
			return true, true
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-probeStarted
		cancel() // 复核进行中，调用方取消
	}()
	tr.reverifySlot(ctx, slot)
	cancel()

	require.True(t, <-verdict, "the probe context must not inherit the caller's cancellation")
	{
		got := conn.closes.Load()
		require.Zero(t, got, "closes = %d, want 0 (the connection answered)", got)
	}
	require.False(t, slot.reverify.Load(), "a completed verdict must clear the suspicion")
}

// TestMaybeSuspendArmsFromTheOpenPath 守住开流路径自己的挂起检测：待机回来的第一个
// 请求往往早于第一个健康周期，只靠定时器那条流仍会盲踩死连接。
func TestMaybeSuspendArmsFromTheOpenPath(t *testing.T) {
	srv, conns := newH2Server(t)
	tr := newRecoveryTransport(t, srv.URL, "dGVzdHRva2Vu")
	htr := tr.(*poolTransport)
	slot := h2Sched(t, htr).priority.slots[0]

	open := func() transport.Attempt {
		t.Helper()
		stream, err := tr.Open(context.Background(), transport.OpenRequest{
			Endpoint:     config.EndpointTCP,
			Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
			HighPriority: true,
		})
		require.NoError(t, err)
		return stream
	}

	// 挂起发生时槽位上仍有常驻流：先建立一条真实连接。
	first := open()
	{
		_, err := first.Write([]byte("abcd"))
		require.NoError(t, err, "write on the first stream")
	}
	awaitResponse(t, first, 2*time.Second)
	established := slot.connIdentity()
	require.NotNil(t, established, "the first stream must have established a connection")
	stats.ResetCounters()

	// 伪造挂起：把共享基线放到"墙钟比单调钟早 20 分钟"的位置——这正是挂起在采样器
	// 里留下的形状，下一次采样就会量到约 20 分钟的离差。
	suspendIn(t, &htr.suspend, 20*time.Minute)

	htr.observeSuspend(time.Now())
	require.True(t, slot.reverify.Load(), "the open path must arm the suspect slot by itself")
	{
		got := stats.Collect().SuspendDetected
		require.Equal(t, int64(1), got, "suspend_detected = %d, want 1", got)
	}

	// 采样基线已被推进：紧接着的第二次采样（健康循环的第一个 tick 也是这样）
	// 量到的是"两次采样之间"，不再重复记账。
	htr.observeSuspend(time.Now().Add(3 * time.Second))
	{
		got := stats.Collect().SuspendDetected
		require.Equal(t, int64(1), got, "suspend_detected = %d after a late observation, want 1", got)
	}
	require.True(t, slot.reverify.Load(), "the late observation must not touch the armed slot")

	// 标记接到了闸门上：下一条流先做一次往返复核，活连接被原样保留。
	second := open()
	defer second.Close() //nolint:errcheck
	{
		_, err := second.Write([]byte("abcd"))
		require.NoError(t, err, "write on the second stream")
	}
	awaitResponse(t, second, 2*time.Second)

	require.False(t, slot.reverify.Load(), "the verdict must clear the mark")
	{
		got := stats.Collect().SuspendReverifyAlive
		require.Equal(t, int64(1), got, "suspend_reverify_alive = %d, want 1", got)
	}
	require.Same(t, established, slot.connIdentity(), "the live connection must be kept")
	{
		got := conns.Load()
		require.Equal(t, int32(1), got, "server saw %d connections, want 1 (no extra dial)", got)
	}
	_ = first.Close()
}

// TestHTTP2Transport_ReverifyKeepsLiveConnection 是端到端的一半：一条健康的
// 连接被标记嫌疑后，开流前的复核必须原样放行（同一个底层连接、不额外拨号），
// 假阳性的代价只是一个 RTT 而不是切断这条连接。
func TestHTTP2Transport_ReverifyKeepsLiveConnection(t *testing.T) {
	srv, conns := newH2Server(t)
	tr := newRecoveryTransport(t, srv.URL, "dGVzdHRva2Vu")
	htr, ok := tr.(*poolTransport)
	require.True(t, ok, "transport type = %T, want *poolTransport", tr)
	require.NotNil(t, htr.liveness, "a probe token must wire the liveness probe")

	slot := h2Sched(t, htr).priority.slots[0]

	open := func() transport.Attempt {
		t.Helper()
		stream, err := tr.Open(context.Background(), transport.OpenRequest{
			Endpoint:     config.EndpointTCP,
			Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
			HighPriority: true,
		})
		require.NoError(t, err)
		return stream
	}

	first := open()
	{
		_, err := first.Write([]byte("abcd"))
		require.NoError(t, err, "write on the first stream")
	}
	awaitResponse(t, first, 2*time.Second)
	_ = first.Close()

	established := slot.connIdentity()
	require.NotNil(t, established, "the first stream must have established a connection")
	{
		got := conns.Load()
		require.Equal(t, int32(1), got, "server saw %d connections, want 1 before the suspicion", got)
	}

	slot.reverify.Store(true)

	second := open()
	defer second.Close() //nolint:errcheck
	{
		_, err := second.Write([]byte("abcd"))
		require.NoError(t, err, "write on the reverified stream")
	}
	awaitResponse(t, second, 2*time.Second)

	require.False(t, slot.reverify.Load(), "the reverify mark must be cleared after the verdict")
	require.Same(t, established, slot.connIdentity(), "a healthy connection must be kept, not replaced")
	{
		got := conns.Load()
		require.Equal(t, int32(1), got, "server saw %d connections, want 1 (no new dial on a false alarm)", got)
	}
}

// TestHTTP2Transport_ReverifyReplacesUnreachableConnection 守住复核判死的落地：连接按
// 身份关闭后，同一槽位的流改走新建连接（静默丢包无法在进程内构造，判活结论由桩给出）。
func TestHTTP2Transport_ReverifyReplacesUnreachableConnection(t *testing.T) {
	srv, conns := newH2Server(t)
	tr := newRecoveryTransport(t, srv.URL, "dGVzdHRva2Vu")
	htr := tr.(*poolTransport)

	var probes atomic.Int32
	htr.liveness = func(context.Context, *slotTransport) (bool, bool) {
		probes.Add(1)
		return false, true // 连接不再能往返
	}

	slot := h2Sched(t, htr).priority.slots[0]

	open := func() transport.Attempt {
		t.Helper()
		stream, err := tr.Open(context.Background(), transport.OpenRequest{
			Endpoint:     config.EndpointTCP,
			Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
			HighPriority: true,
		})
		require.NoError(t, err)
		return stream
	}

	first := open()
	{
		_, err := first.Write([]byte("abcd"))
		require.NoError(t, err, "write on the first stream")
	}
	awaitResponse(t, first, 2*time.Second)

	stale := slot.connIdentity()
	require.NotNil(t, stale, "the first stream must have established a connection")
	slot.reverify.Store(true)

	second := open()
	defer second.Close() //nolint:errcheck

	{
		got := probes.Load()
		require.Equal(t, int32(1), got, "liveness probes = %d, want exactly 1 per suspicion", got)
	}
	require.False(t, slot.reverify.Load(), "the reverify mark must be cleared after the verdict")
	require.NotSame(t, stale, slot.connIdentity(), "the unreachable connection must be dropped")

	// 失效之后由读循环异步回收：新连接在随后的流上建立（生产路径等这一步，
	// 见 client/proxy.settleDeadStream）。这里只要求最终有一条新连接可用。
	deadline := time.Now().Add(3 * time.Second)
	for conns.Load() < 2 && time.Now().Before(deadline) {
		s := open()
		_, _ = s.Write([]byte("abcd"))
		awaitResponse(t, s, 500*time.Millisecond)
		_ = s.Close()
	}
	{
		got := conns.Load()
		require.GreaterOrEqual(t, got, int32(2), "server saw %d connections, want a fresh one after the invalidation", got)
	}
	_ = first.Close()
}
