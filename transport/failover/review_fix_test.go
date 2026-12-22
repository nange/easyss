package failover

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/diag"
)

// bootstrap 首写期间错误链里的 DeadlineExceeded 若来自传输内部（例如 http2 的 dialCtx
// 预算到期）且调用方 ctx 仍存活，就是 h2 路径故障：必须判死并让重试落到 h3。
func TestBootstrapWriteInternalDeadlineMarksH2Down(t *testing.T) {
	primary := &fakeTransport{stream: &fakeStream{
		writeErr: fmt.Errorf("%w: %w", io.ErrClosedPipe, context.DeadlineExceeded),
	}}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
	t.Cleanup(func() { _ = tr.Close() })

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	_, err = stream.Write([]byte("bootstrap"))
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write error = %v, want both ErrClosedPipe (retryable) and DeadlineExceeded", err)
	}
	if !tr.h2Down.Load() {
		t.Fatal("an internal deadline while the caller ctx is alive must mark h2 down")
	}
	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err != nil {
		t.Fatalf("rescue Open: %v", err)
	}
	if secondary.opened.Load() != 1 {
		t.Fatalf("retry after the failed first write must land on h3: secondary opened %d", secondary.opened.Load())
	}
}

// 调用方 ctx 已结束（主动取消或 deadline 到期）时，首写期间错误链里的 context 错误是
// 调用方收尾，不是路径失败：不判死 h2，下一次请求仍走 h2。
func TestBootstrapWriteCallerContextDoneDoesNotMarkH2Down(t *testing.T) {
	for _, tc := range []struct {
		name string
		ctx  func() (context.Context, context.CancelFunc)
	}{
		{
			name: "canceled",
			ctx: func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return ctx, cancel
			},
		},
		{
			name: "deadline exceeded",
			ctx: func() (context.Context, context.CancelFunc) {
				return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primary := &fakeTransport{stream: &fakeStream{
				writeErr: fmt.Errorf("%w: %w", io.ErrClosedPipe, context.DeadlineExceeded),
			}}
			secondary := &fakeTransport{}
			tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
			t.Cleanup(func() { _ = tr.Close() })

			ctx, cancel := tc.ctx()
			defer cancel()
			stream, err := tr.Open(ctx, transport.OpenRequest{})
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if _, err := stream.Write([]byte("bootstrap")); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("write error = %v, want DeadlineExceeded preserved", err)
			}
			if tr.h2Down.Load() {
				t.Fatal("a caller-finished ctx during the first write must not mark h2 down")
			}
			before := primary.opened.Load()
			next, err := tr.Open(context.Background(), transport.OpenRequest{})
			if err != nil {
				t.Fatalf("Open after caller teardown: %v", err)
			}
			_ = next.Close()
			if primary.opened.Load() != before+1 || secondary.opened.Load() != 0 {
				t.Fatalf("next Open must stay on h2: primary=%d secondary=%d",
					primary.opened.Load(), secondary.opened.Load())
			}
		})
	}
}

// 内部拨号超时的来源标记不受调用方 ctx 何时到期影响：即使处理写错误时调用方也已结束，
// 仍必须判 h2 down，避免下一次请求重新撞上同一个已耗尽的内部拨号预算。
func TestBootstrapWriteInternalDeadlineSurvivesCallerContextExpiry(t *testing.T) {
	primary := &fakeTransport{stream: &fakeStream{
		writeErr: fmt.Errorf("%w: %w: %w", io.ErrClosedPipe, transport.ErrInternalDialTimeout, context.DeadlineExceeded),
	}}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
	t.Cleanup(func() { _ = tr.Close() })

	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	stream, err := tr.Open(ctx, transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := stream.Write([]byte("bootstrap")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("write error = %v, want DeadlineExceeded preserved", err)
	}
	if !tr.h2Down.Load() {
		t.Fatal("internal dial timeout must mark h2 down even if the caller ctx ended before handling")
	}
	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err != nil {
		t.Fatalf("rescue Open: %v", err)
	}
	if secondary.opened.Load() != 1 {
		t.Fatalf("secondary opened %d times, want rescue probe stream on h3", secondary.opened.Load())
	}
}

// 等待窗口超时后，ConnAlive 的 known 结果是这条流真正拿到首个路径结论的时机：
// alive=true 要能清掉旧失败（慢成功），alive=false 要计入救援失败并触发冷却。
func TestConnAliveReportsRescueResult(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	secondary := &fakeTransport{stream: &fakeStream{
		aliveSet: true, alive: false, aliveKnown: true,
	}}
	tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
	t.Cleanup(func() { _ = tr.Close() })

	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err == nil {
		t.Fatal("expected the h2 open error")
	}
	connAlive := func() (bool, bool) {
		t.Helper()
		stream, err := tr.Open(context.Background(), transport.OpenRequest{})
		if err != nil {
			t.Fatalf("rescue Open: %v", err)
		}
		return stream.ConnAlive(context.Background())
	}
	if alive, known := connAlive(); alive || !known {
		t.Fatalf("ConnAlive = (%v,%v), want (false,true)", alive, known)
	}
	if got := tr.h3Failures.Load(); got != 1 {
		t.Fatalf("h3Failures after ConnAlive(false) = %d, want 1", got)
	}
	// 第二次失败由代理在 InvalidateConn 成功后显式上报 PathDead 补报，合计达到阈值后进入救援冷却。
	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("rescue Open: %v", err)
	}
	if !proxyInvalidateConn(stream) {
		t.Fatal("fake inner invalidator should succeed")
	}
	if !tr.h3CoolingDown() {
		t.Fatal("two reported h3 failures must arm the rescue cooldown")
	}
	if got := tr.Stats().H3State; got != diag.H3StateCooling {
		t.Fatalf("H3State = %q, want cooling", got)
	}

	// 慢成功：alive=true 的 known 结果清掉此前失败状态。
	tr2 := newTestTransport(
		&fakeTransport{openErr: errors.New("tcp blocked")},
		&fakeTransport{stream: &fakeStream{aliveSet: true, alive: true, aliveKnown: true}},
		[]time.Duration{time.Hour},
	)
	t.Cleanup(func() { _ = tr2.Close() })
	if _, err := tr2.Open(context.Background(), transport.OpenRequest{}); err == nil {
		t.Fatal("expected the h2 open error")
	}
	first, err := tr2.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("rescue Open: %v", err)
	}
	if err := first.AwaitResponse(context.Background()); err != nil {
		t.Fatalf("first rescue AwaitResponse: %v", err)
	}
	tr2.h3Failures.Store(1)
	second, err := tr2.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("rescue Open: %v", err)
	}
	if alive, known := second.ConnAlive(context.Background()); !alive || !known {
		t.Fatalf("ConnAlive = (%v,%v), want (true,true)", alive, known)
	}
	if got := tr2.h3Failures.Load(); got != 0 {
		t.Fatalf("h3Failures after ConnAlive(true) = %d, want cleared to 0", got)
	}
}

// 升级/救援流的等待窗口超时后，若 ConnAlive 无法判定，最终由代理在 InvalidateConn 成功后
// 显式上报 PathDead 补报失败；slow-success 的 ConnAlive(true) 会清掉旧失败，且只上报一次结论。
func TestConnAliveAndInvalidateFeedUpgradeStreamState(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	h.secondary.stream = &fakeStream{awaitErr: context.DeadlineExceeded}
	failed, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := failed.AwaitResponse(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("AwaitResponse = %v, want DeadlineExceeded", err)
	}
	if got := h.tr.upgradeFailStreak; got != 1 {
		t.Fatalf("upgradeFailStreak = %d, want 1", got)
	}

	h.secondary.stream = &fakeStream{aliveSet: true, alive: true, aliveKnown: true, awaitErr: context.DeadlineExceeded}
	slow, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if alive, known := slow.ConnAlive(context.Background()); !alive || !known {
		t.Fatalf("ConnAlive = (%v,%v), want (true,true)", alive, known)
	}
	if got := h.tr.upgradeFailStreak; got != 0 {
		t.Fatalf("slow success must clear upgradeFailStreak, got %d", got)
	}
	// 已上报成功的同一条流，后续错误不能再次计为失败（one-shot）。
	_ = slow.AwaitResponse(context.Background())
	if got := h.tr.upgradeFailStreak; got != 0 {
		t.Fatalf("one-shot violated: upgradeFailStreak = %d, want 0", got)
	}

	// 未知的 ConnAlive 不下结论；随后代理在 InvalidateConn 成功后显式上报 PathDead 补报失败。
	h.secondary.stream = &fakeStream{aliveSet: true, aliveKnown: false}
	unknown, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if alive, known := unknown.ConnAlive(context.Background()); alive || known {
		t.Fatalf("ConnAlive = (%v,%v), want unknown", alive, known)
	}
	if got := h.tr.upgradeFailStreak; got != 0 {
		t.Fatalf("unknown ConnAlive must not report, got streak %d", got)
	}
	if !proxyInvalidateConn(unknown) {
		t.Fatal("fake inner invalidator should succeed")
	}
	if got := h.tr.upgradeFailStreak; got != 1 {
		t.Fatalf("PathDead after InvalidateConn success must report failure once, streak = %d", got)
	}
	if !proxyInvalidateConn(unknown) {
		t.Fatal("second invalidate should still be delegated")
	}
	if got := h.tr.upgradeFailStreak; got != 1 {
		t.Fatalf("path events must stay one-shot, streak = %d", got)
	}
}

// 升级流两次 InvalidateConn 成功并由代理显式上报 PathDead 达到阈值后必须请求 urgent 故障归因探针。
func TestInvalidateConnFailuresRequestUrgentProbe(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	epoch := h.tr.upgradeEpoch.Load()
	for range config.H3UpgradeStreamFailThreshold {
		h.secondary.stream = &fakeStream{}
		stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if !proxyInvalidateConn(stream) {
			t.Fatal("fake inner invalidator should succeed")
		}
	}
	h.tr.stateMu.Lock()
	pending, streak := h.tr.probeUrgentPending, h.tr.upgradeFailStreak
	h.tr.stateMu.Unlock()
	if !pending || streak != 0 {
		t.Fatalf("pending=%v streak=%d, want urgent probe requested after threshold", pending, streak)
	}
	_ = epoch
}

// 升级流的 bootstrap 等待窗口到期（等待 ctx 已超时）不能当作 h3 路径失败；但 awaiter 自己
// 返回的 DeadlineExceeded（等待 ctx 仍有效）仍是真实失败，用于救援/升级负反馈。
func TestBootstrapAwaitDeadlineDependsOnWaitContext(t *testing.T) {
	t.Run("upgraded", func(t *testing.T) {
		h := newUpgradeHarness(t)
		h.startUpgraded(t, time.Now())
		epoch := h.tr.upgradeEpoch.Load()
		h.secondary.stream = &fakeStream{awaitErr: context.DeadlineExceeded}
		stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		if err := stream.AwaitResponse(expired); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("AwaitResponse = %v, want DeadlineExceeded", err)
		}
		if got := h.tr.upgradeFailStreak; got != 0 {
			t.Fatalf("upgradeFailStreak after expired wait ctx = %d, want 0", got)
		}
		if err := stream.AwaitResponse(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("AwaitResponse = %v, want DeadlineExceeded", err)
		}
		if got := h.tr.upgradeFailStreak; got != 1 {
			t.Fatalf("upgradeFailStreak after live-ctx DeadlineExceeded = %d, want 1", got)
		}
		_ = epoch
		_ = stream.Close()
	})
	t.Run("rescue", func(t *testing.T) {
		primary := &fakeTransport{openErr: errors.New("tcp blocked")}
		secondary := &fakeTransport{stream: &fakeStream{awaitErr: context.DeadlineExceeded}}
		tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
		t.Cleanup(func() { _ = tr.Close() })
		if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err == nil {
			t.Fatal("expected the h2 open error")
		}
		stream, err := tr.Open(context.Background(), transport.OpenRequest{})
		if err != nil {
			t.Fatalf("rescue Open: %v", err)
		}
		expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		if err := stream.AwaitResponse(expired); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("AwaitResponse = %v, want DeadlineExceeded", err)
		}
		if got := tr.h3Failures.Load(); got != 0 {
			t.Fatalf("h3Failures after expired wait ctx = %d, want 0", got)
		}
		if tr.h3CoolingDown() {
			t.Fatal("expired wait ctx must not arm the rescue cooldown")
		}
		if err := stream.AwaitResponse(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("AwaitResponse = %v, want DeadlineExceeded", err)
		}
		if got := tr.h3Failures.Load(); got != 1 {
			t.Fatalf("h3Failures after live-ctx DeadlineExceeded = %d, want 1", got)
		}
	})
}

// h2 恢复后，恢复前打开的旧 watchStream 迟到的 PathDead 事件 / ErrConnRetired 不能再把
// 新代 h2 判死；新代流自己的失效信号仍然有效。
func TestStaleH2StreamSignalsIgnoredAfterRecovery(t *testing.T) {
	primary := &fakeTransport{}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
	t.Cleanup(func() { _ = tr.Close() })

	s1, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open s1: %v", err)
	}
	s2, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open s2: %v", err)
	}
	if !proxyInvalidateConn(s1) {
		t.Fatal("current-generation invalidation must succeed")
	}
	if !tr.h2Down.Load() {
		t.Fatal("current-generation PathDead must mark h2 down")
	}
	gen := tr.h2DownGen.Load()
	if !tr.finishH2Recovery(gen) {
		t.Fatal("finishH2Recovery failed")
	}
	if tr.h2Down.Load() {
		t.Fatal("h2 should be recovered")
	}

	// 旧代流 S2 的迟到失效：PathDead 与 ErrConnRetired 都不能重新判死。
	proxyInvalidateConn(s2)
	if tr.h2Down.Load() {
		t.Fatal("a pre-recovery watchStream must not re-mark recovered h2 down via PathDead")
	}
	primary.stream.readErr = transport.ErrConnRetired
	if _, err := s2.Read(make([]byte, 4)); !errors.Is(err, transport.ErrConnRetired) {
		t.Fatalf("old stream Read = %v, want ErrConnRetired", err)
	}
	if tr.h2Down.Load() {
		t.Fatal("a pre-recovery watchStream must not re-mark recovered h2 down via ErrConnRetired")
	}

	// 新代流（恢复后 Open）仍能触发判死。
	s3, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open s3: %v", err)
	}
	if _, err := s3.Read(make([]byte, 4)); !errors.Is(err, transport.ErrConnRetired) {
		t.Fatalf("new stream Read = %v, want ErrConnRetired", err)
	}
	if !tr.h2Down.Load() {
		t.Fatal("a current-generation stream signal must still mark h2 down")
	}
}

// probeInFlight 期间达到阈值的 upgradeFailStreak 在探针结束后必须重放请求，不能丢证据。
func TestRetainedStreamFailureEvidenceRetriedAfterProbeFinishes(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	epoch := h.tr.upgradeEpoch.Load()
	now := time.Now()
	h.tr.stateMu.Lock()
	h.tr.probeInFlight = true
	h.tr.nextProbeAt = now.Add(time.Hour)
	h.tr.lastProbeAt = now.Add(-config.H3UpgradeStreamProbeMinInterval - time.Second)
	h.tr.probeRound++
	round := h.tr.probeRound
	h.tr.stateMu.Unlock()

	for range config.H3UpgradeStreamFailThreshold {
		h.tr.observeUpgradeResult(epoch, false)
	}
	h.tr.stateMu.Lock()
	if got := h.tr.upgradeFailStreak; got != config.H3UpgradeStreamFailThreshold {
		t.Fatalf("retained streak = %d, want %d", got, config.H3UpgradeStreamFailThreshold)
	}
	launch := probeRoundLaunch{phase: upgradePhase(h.tr.upgrade.Load()), epoch: epoch}
	h.tr.stateMu.Unlock()
	if h.tr.probeUrgentPending {
		t.Fatal("urgent probe must stay pending=false while it was rejected in flight")
	}

	var calls atomic.Int32
	h.tr.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(1<<20, 60*time.Millisecond)
		}
		return outcomeOK(2<<20, 60*time.Millisecond)
	}
	h.tr.runProbeRound(round, false, true, launch)
	if got := calls.Load(); got != 2 {
		t.Fatalf("probe calls = %d, want 2", got)
	}
	h.tr.stateMu.Lock()
	pending, streak := h.tr.probeUrgentPending, h.tr.upgradeFailStreak
	h.tr.stateMu.Unlock()
	if !pending || streak != 0 {
		t.Fatalf("after probe finished: pending=%v streak=%d, want true/0", pending, streak)
	}
}

// 探针刚结束仍在 30s 节流窗内：保留证据并挂起 urgent，把短退避排到最早可发起时刻，
// 到期后无需新的真实流失败也能自动发起归因探针。
func TestRetainedStreamFailureEvidenceSchedulesDelayedUrgent(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	epoch := h.tr.upgradeEpoch.Load()
	now := time.Now()
	h.tr.stateMu.Lock()
	h.tr.probeInFlight = true
	h.tr.nextProbeAt = now.Add(time.Hour)
	h.tr.lastProbeAt = now
	h.tr.probeRound++
	round := h.tr.probeRound
	launch := probeRoundLaunch{phase: upgradePhase(h.tr.upgrade.Load()), epoch: epoch}
	h.tr.stateMu.Unlock()
	for range config.H3UpgradeStreamFailThreshold {
		h.tr.observeUpgradeResult(epoch, false)
	}
	var calls atomic.Int32
	h.tr.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(1<<20, 60*time.Millisecond)
		}
		return outcomeOK(2<<20, 60*time.Millisecond)
	}
	h.tr.runProbeRound(round, false, true, launch)
	h.tr.stateMu.Lock()
	pending := h.tr.probeUrgentPending
	streak := h.tr.upgradeFailStreak
	backoff := h.tr.probeUrgentBackoffUntil
	h.tr.stateMu.Unlock()
	if !pending || streak != config.H3UpgradeStreamFailThreshold {
		t.Fatalf("throttled completion: pending=%v streak=%d, want true/%d",
			pending, streak, config.H3UpgradeStreamFailThreshold)
	}
	if !backoff.After(time.Now()) || backoff.Sub(now) > config.H3UpgradeStreamProbeMinInterval+time.Second {
		t.Fatalf("probeUrgentBackoffUntil = %v (from %v), want the 30s min interval", backoff, now)
	}

	h.tr.stateMu.Lock()
	h.tr.probeUrgentBackoffUntil = time.Now().Add(-time.Second)
	h.tr.stateMu.Unlock()
	h.tr.upgradeTick(time.Now())
	h.waitProbeCalls(t, &calls, 4)
}

// 探针刚结束（不在飞）但仍在 30s 最小间隔内：达阈值的真实流失败必须立即挂起 urgent 并
// 把短退避排到最早可发起时刻，到期后无需新的失败或周期探针也能自动发起归因探针。
func TestStreamFailureEvidenceSchedulesUrgentAfterProbeFinished(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	epoch := h.tr.upgradeEpoch.Load()
	now := time.Now()
	h.tr.stateMu.Lock()
	h.tr.probeInFlight = false
	h.tr.nextProbeAt = now.Add(time.Hour)
	h.tr.lastProbeAt = now
	h.tr.stateMu.Unlock()
	for range config.H3UpgradeStreamFailThreshold {
		h.tr.observeUpgradeResult(epoch, false)
	}
	h.tr.stateMu.Lock()
	pending := h.tr.probeUrgentPending
	streak := h.tr.upgradeFailStreak
	backoff := h.tr.probeUrgentBackoffUntil
	h.tr.stateMu.Unlock()
	if !pending || streak != config.H3UpgradeStreamFailThreshold {
		t.Fatalf("after probe finished: pending=%v streak=%d, want true/%d",
			pending, streak, config.H3UpgradeStreamFailThreshold)
	}
	if !backoff.After(time.Now()) || backoff.Sub(now) > config.H3UpgradeStreamProbeMinInterval+time.Second {
		t.Fatalf("probeUrgentBackoffUntil = %v (from %v), want the 30s min interval", backoff, now)
	}

	var calls atomic.Int32
	h.tr.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(1<<20, 60*time.Millisecond)
		}
		return outcomeOK(2<<20, 60*time.Millisecond)
	}
	// 最小间隔内不发起。
	h.tr.upgradeTick(time.Now())
	if got := calls.Load(); got != 0 {
		t.Fatalf("urgent probe launched inside the min interval: calls=%d", got)
	}
	// 短退避到期后由判定周期自动发起，不依赖新的真实流失败。
	h.tr.stateMu.Lock()
	h.tr.probeUrgentBackoffUntil = time.Now().Add(-time.Second)
	h.tr.stateMu.Unlock()
	h.tr.upgradeTick(time.Now())
	h.waitProbeCalls(t, &calls, 2)
}

// h2 判死但 h3 池尚未建出时，Stats 必须显示 active，不能遮成 standby。
func TestStatsH2DownWithoutSecondaryPool(t *testing.T) {
	primary := &fakeTransport{}
	secondary := &fakeTransport{}
	tr := newTransport(Config{
		Primary:        primary,
		BuildSecondary: func() (transport.Transport, error) { return secondary, nil },
	}, time.Hour)
	t.Cleanup(func() { _ = tr.Close() })
	tr.h2Down.Store(true)
	if got := tr.Stats().H3State; got != "active" {
		t.Fatalf("H3State = %q, want active for h2Down without a built h3 pool", got)
	}
}

// failover 汇总必须把 secondary(h3) 的 GrowEvents 与 primary(h2) 合并，时间最新在前。
func TestStatsMergesSecondaryGrowEvents(t *testing.T) {
	older := time.Now().Add(-time.Minute)
	newer := time.Now()
	primary := &fakeTransport{stats: transport.TransportStats{GrowEvents: []diag.GrowEvent{
		{Time: older, Pool: "priority", Live: 1},
	}}}
	secondary := &fakeTransport{stats: transport.TransportStats{GrowEvents: []diag.GrowEvent{
		{Time: newer, Pool: "h3", Live: 2, Reason: "rotation"},
	}}}
	tr := newTestTransport(primary, secondary, nil)
	t.Cleanup(func() { _ = tr.Close() })
	if _, err := tr.secondaryTransport(); err != nil {
		t.Fatalf("build secondary: %v", err)
	}
	got := tr.Stats().GrowEvents
	if len(got) != 2 {
		t.Fatalf("GrowEvents = %d, want 2 merged", len(got))
	}
	if got[0].Pool != "h3" || !got[0].Time.Equal(newer) {
		t.Fatalf("GrowEvents[0] = %+v, want the newer h3 event first", got[0])
	}
	if got[1].Pool != "priority" || !got[1].Time.Equal(older) {
		t.Fatalf("GrowEvents[1] = %+v, want the older h2 event", got[1])
	}
	if len(primary.stats.GrowEvents) != 1 {
		t.Fatal("merging must not mutate the primary's slice")
	}
}

// 待办 urgent 探针的短退避必须反映在 NextProbeAt，而不是被周期探针的排期遮住。
func TestStatsNextProbeAtShowsPendingUrgentBackoff(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	now := time.Now()
	urgentAt := now.Add(20 * time.Second)
	h.tr.stateMu.Lock()
	h.tr.probeUrgentPending = true
	h.tr.probeUrgentBackoffUntil = urgentAt
	h.tr.nextProbeAt = now.Add(2 * time.Hour)
	h.tr.stateMu.Unlock()
	up := h.tr.Stats().H3Upgrade
	if up == nil || up.NextProbeAt == nil {
		t.Fatalf("NextProbeAt missing: %+v", up)
	}
	if !up.NextProbeAt.Equal(urgentAt) {
		t.Fatalf("NextProbeAt = %v, want pending urgent backoff %v", up.NextProbeAt, urgentAt)
	}
}

// urgent 探针也计入对外文档口径的 LastProbeAt / ProbeRound（含故障归因探针）。
func TestUrgentProbeUpdatesProbeStats(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	before := h.tr.Stats().H3Upgrade
	if before == nil {
		t.Fatal("missing upgrade stats")
	}
	roundBefore := before.ProbeRound
	h.tr.stateMu.Lock()
	h.tr.probeUrgentPending = true
	h.tr.nextProbeAt = time.Time{}
	h.tr.stateMu.Unlock()
	var calls atomic.Int32
	h.tr.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(20<<10, 60*time.Millisecond)
		}
		return outcomeOK(400<<10, 80*time.Millisecond)
	}
	start := time.Now()
	h.tr.upgradeTick(start)
	h.waitProbeCalls(t, &calls, 2)
	after := h.tr.Stats().H3Upgrade
	if after == nil || after.LastProbeAt == nil {
		t.Fatalf("urgent probe must update LastProbeAt: %+v", after)
	}
	if after.ProbeRound != roundBefore+1 {
		t.Fatalf("ProbeRound = %d, want %d after urgent probe", after.ProbeRound, roundBefore+1)
	}
	if after.LastProbeAt.Before(start) {
		t.Fatalf("LastProbeAt = %v, before urgent probe launch %v", after.LastProbeAt, start)
	}
}

// inner 只有默认失效实现时 InvalidateConn 没有真正失效任何连接，代理不会上报 PathDead，不能判死传输。
type plainOnlyStream struct {
	transport.StreamBase
}

func (s *plainOnlyStream) Read([]byte) (int, error)    { return 0, io.EOF }
func (s *plainOnlyStream) Write(p []byte) (int, error) { return len(p), nil }
func (s *plainOnlyStream) CloseWrite() error           { return nil }
func (s *plainOnlyStream) Close() error                { return nil }

type plainOnlyTransport struct{ stream *plainOnlyStream }

func (p *plainOnlyTransport) Open(context.Context, transport.OpenRequest) (transport.Stream, error) {
	return p.stream, nil
}
func (p *plainOnlyTransport) CloseIdle()                      {}
func (p *plainOnlyTransport) Stats() transport.TransportStats { return transport.TransportStats{} }
func (p *plainOnlyTransport) Close() error                    { return nil }

func TestInvalidateConnWithoutInnerSupportDoesNotMarkH2Down(t *testing.T) {
	tr := newTransport(Config{
		Primary:        &plainOnlyTransport{stream: &plainOnlyStream{}},
		BuildSecondary: func() (transport.Transport, error) { return &fakeTransport{}, nil },
	}, time.Hour)
	t.Cleanup(func() { _ = tr.Close() })
	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if proxyInvalidateConn(stream) {
		t.Fatal("proxy invalidate without inner support = true, want false")
	}
	if tr.h2Down.Load() {
		t.Fatal("InvalidateConn without inner support must not mark h2 down")
	}
}

// PathUnresponsive 同样把升级流计入一次负面结果，且与后续事件 one-shot。
func TestPathUnresponsiveFeedsUpgradeStreamState(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	h.secondary.stream = &fakeStream{}
	stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !proxyRetireConn(stream) {
		t.Fatal("fake inner retire should succeed")
	}
	if got := h.tr.upgradeFailStreak; got != 1 {
		t.Fatalf("PathUnresponsive after RetireConn success must report failure once, streak = %d", got)
	}
	if !proxyInvalidateConn(stream) {
		t.Fatal("second lifecycle action should still be delegated")
	}
	if got := h.tr.upgradeFailStreak; got != 1 {
		t.Fatalf("upgrade path events must stay one-shot, streak = %d", got)
	}
}

// ConnAlive 的探测 ctx 已结束（例如 ICMP 5s 预算在 4s bootstrap 窗口后只剩约 1s）时，
// 不能把 HEAD 被 ctx 打断当成已知失败上报：未知结果不得累加 h3Failures 或触发冷却。
func TestConnAliveExpiredContextDoesNotReportFailure(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	secondary := &fakeTransport{stream: &fakeStream{aliveSet: true, alive: false, aliveKnown: true}}
	tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
	t.Cleanup(func() { _ = tr.Close() })
	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err == nil {
		t.Fatal("expected the h2 open error")
	}
	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("rescue Open: %v", err)
	}
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	if alive, known := stream.ConnAlive(expired); alive || known {
		t.Fatalf("ConnAlive(expired) = (%v,%v), want unknown", alive, known)
	}
	if got := tr.h3Failures.Load(); got != 0 {
		t.Fatalf("expired ConnAlive counted as h3 failure: %d", got)
	}
	if tr.h3CoolingDown() {
		t.Fatal("expired ConnAlive must not arm the h3 rescue cooldown")
	}
}

// 连接池换代把未发出的请求拒之门外（入口拒绝 ErrPoolRetired / 拨号阶段 ErrDialRetired）
// 不是路径故障：未 bootstrap 的首写失败不得判死 h2，也不得上报救援/升级负反馈；错误仍保留
// io.ErrClosedPipe 供代理层换一条新流重试。
func TestBootstrapWritePoolRetiredDoesNotMarkH2Down(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"dial retired", fmt.Errorf("%w: %w: %w", io.ErrClosedPipe, transport.ErrDialRetired, io.ErrClosedPipe)},
		{"entry retired", fmt.Errorf("%w: %w", io.ErrClosedPipe, transport.ErrPoolRetired)},
		{"dial retired wrapped with conn retired", fmt.Errorf("%w: %w: %w", io.ErrClosedPipe, transport.ErrDialRetired, transport.ErrConnRetired)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primary := &fakeTransport{stream: &fakeStream{writeErr: tc.err}}
			secondary := &fakeTransport{}
			tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
			t.Cleanup(func() { _ = tr.Close() })

			stream, err := tr.Open(context.Background(), transport.OpenRequest{})
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if _, err := stream.Write([]byte("bootstrap")); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("write error = %v, want io.ErrClosedPipe preserved for proxy retry", err)
			}
			if tr.h2Down.Load() {
				t.Fatal("pool-generation retirement must not mark healthy h2 down")
			}
			before := primary.opened.Load()
			next, err := tr.Open(context.Background(), transport.OpenRequest{})
			if err != nil {
				t.Fatalf("Open after pool-retired teardown: %v", err)
			}
			_ = next.Close()
			if primary.opened.Load() != before+1 || secondary.opened.Load() != 0 {
				t.Fatalf("next Open must stay on h2: primary=%d secondary=%d",
					primary.opened.Load(), secondary.opened.Load())
			}
		})
	}
}

// 池换代拒绝的错误在 AwaitResponse 里同样不是路径结论：首写失败后代理层会按
// settleDeadStream 再次调用 AwaitResponse，此时不能把同一错误重新记入 h3 负反馈。
func TestAwaitResponsePoolRetiredDoesNotReportFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"dial retired", fmt.Errorf("%w: %w", io.ErrClosedPipe, transport.ErrDialRetired)},
		{"entry retired", fmt.Errorf("%w: %w", io.ErrClosedPipe, transport.ErrPoolRetired)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primary := &fakeTransport{openErr: errors.New("tcp blocked")}
			secondary := &fakeTransport{stream: &fakeStream{writeErr: tc.err, awaitErr: tc.err}}
			tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
			t.Cleanup(func() { _ = tr.Close() })
			if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err == nil {
				t.Fatal("expected the h2 open error")
			}
			stream, err := tr.Open(context.Background(), transport.OpenRequest{})
			if err != nil {
				t.Fatalf("rescue Open: %v", err)
			}
			if _, err := stream.Write([]byte("bootstrap")); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("write error = %v, want io.ErrClosedPipe preserved", err)
			}
			if got := tr.h3Failures.Load(); got != 0 {
				t.Fatalf("write must not report h3 failure, got %d", got)
			}
			settleCtx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := stream.AwaitResponse(settleCtx); !errors.Is(err, tc.err) {
				t.Fatalf("AwaitResponse = %v, want the pool-retired error preserved", err)
			}
			if got := tr.h3Failures.Load(); got != 0 {
				t.Fatalf("settle AwaitResponse must not count as h3 failure, got %d", got)
			}
			if tr.h3CoolingDown() {
				t.Fatal("pool-retired teardown must not arm the h3 rescue cooldown")
			}
		})
	}
}
