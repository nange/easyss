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
	"github.com/stretchr/testify/require"
)

// bootstrap 首写期间传输层已给出 ErrPathUnavailable 时，failover 必须判死 h2 并让重试落到 h3。
func TestBootstrapWritePathUnavailableMarksH2Down(t *testing.T) {
	primary := &fakeTransport{stream: &fakeStream{
		writeErr: fmt.Errorf("%w: %w", io.ErrClosedPipe, context.DeadlineExceeded),
	}}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
	t.Cleanup(func() { _ = tr.Close() })

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	_, err = stream.Write([]byte("bootstrap"))
	require.ErrorIs(t, err, io.ErrClosedPipe, "write error = %v, want both ErrClosedPipe (retryable) and DeadlineExceeded", err)
	require.ErrorIs(t, err, context.DeadlineExceeded, "write error = %v, want both ErrClosedPipe (retryable) and DeadlineExceeded", err)
	require.True(t, tr.ctl.stateSnapshot().h2Down, "an internal deadline while the caller ctx is alive must mark h2 down")
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "rescue Open")
	}
	require.EqualValues(t, 1, secondary.opened.Load(), "retry after the failed first write must land on h3: secondary opened %d", secondary.opened.Load())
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
			require.NoError(t, err, "Open")
			{
				_, err := stream.Write([]byte("bootstrap"))
				require.ErrorIs(t, err, context.DeadlineExceeded, "write error = %v, want DeadlineExceeded preserved", err)
			}
			require.False(t, tr.ctl.stateSnapshot().h2Down, "a caller-finished ctx during the first write must not mark h2 down")
			before := primary.opened.Load()
			next, err := tr.Open(context.Background(), transport.OpenRequest{})
			require.NoError(t, err, "Open after caller teardown")
			_ = next.Close()
			require.False(t, primary.opened.Load() != before+1 || secondary.opened.Load() != 0, "next Open must stay on h2: primary=%d secondary=%d", primary.opened.Load(), secondary.opened.Load())
		})
	}
}

// 内部拨号超时的来源标记不受调用方 ctx 何时到期影响：它不是调用方收尾；但 failover 仍只消费
// 探针确认后的 ErrPathUnavailable，不凭单个连接级错误直接判死 h2。
func TestBootstrapWriteInternalDeadlineWaitsForPathConfirmation(t *testing.T) {
	primary := &fakeTransport{stream: &fakeStream{
		rawWriteErr: true,
		writeErr:    fmt.Errorf("%w: %w: %w", io.ErrClosedPipe, transport.ErrInternalDialTimeout, context.DeadlineExceeded),
	}}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
	t.Cleanup(func() { _ = tr.Close() })

	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	stream, err := tr.Open(ctx, transport.OpenRequest{})
	require.NoError(t, err, "Open")
	{
		_, err := stream.Write([]byte("bootstrap"))
		require.ErrorIs(t, err, transport.ErrInternalDialTimeout, "write error = %v, want the internal timeout source preserved", err)
		require.ErrorIs(t, err, context.DeadlineExceeded, "write error = %v, want DeadlineExceeded preserved", err)
	}
	require.False(t, tr.ctl.stateSnapshot().h2Down, "without probe-confirmed ErrPathUnavailable the controller must keep h2")
	next, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open after internal timeout")
	_ = next.Close()
	require.Zero(t, secondary.opened.Load(), "the next Open must stay on h2 until the transport path probe confirms failure")

	primary.openErr = errors.New("probe confirmed path unavailable")
	next, err = tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "probe-confirmed h2 failure must fall back to h3 in the same Open")
	require.NotNil(t, next)
	_ = next.Close()
	require.True(t, tr.ctl.stateSnapshot().h2Down, "a probe-confirmed path failure must mark h2 down")
	require.EqualValues(t, 1, secondary.opened.Load(), "h3 opened %d times, want 1", secondary.opened.Load())
}

func TestInternalDialTimeoutIsNotCallerTeardown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	attempt := &watchAttempt{callerCtx: ctx}
	require.False(t, attempt.isTeardown(fmt.Errorf("%w: %w", io.ErrClosedPipe, transport.ErrInternalDialTimeout)))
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

	connAlive := func() (bool, bool) {
		t.Helper()
		stream, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "rescue Open")
		return stream.ConnAlive(context.Background())
	}
	{
		alive, known := connAlive()
		require.False(t, alive || !known, "ConnAlive = (%v,%v), want (false,true)", alive, known)
	}
	{
		got := tr.ctl.stateSnapshot().h3Failures
		require.Equal(t, 1, got, "h3Failures after ConnAlive(false) = %d, want 1", got)
	}
	// 第二次失败由代理在 InvalidateConn 成功后显式上报 PathDead 补报，合计达到阈值后进入救援冷却。
	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "rescue Open")
	require.True(t, abortDead(stream), "fake inner invalidator should succeed")
	require.True(t, tr.ctl.h3CoolingDown(), "two reported h3 failures must arm the rescue cooldown")
	{
		got := tr.Stats().H3State
		require.Equal(t, diag.H3StateCooling, got, "H3State = %q, want cooling", got)
	}

	// 慢成功：alive=true 的 known 结果清掉此前失败状态。
	tr2 := newTestTransport(
		&fakeTransport{openErr: errors.New("tcp blocked")},
		&fakeTransport{stream: &fakeStream{aliveSet: true, alive: true, aliveKnown: true}},
		[]time.Duration{time.Hour},
	)
	t.Cleanup(func() { _ = tr2.Close() })
	first, err := tr2.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "rescue Open")
	{
		err := first.AwaitResponse(context.Background())
		require.NoError(t, err, "first rescue AwaitResponse")
	}
	tr2.ctl.updateState(func(s *state) { s.h3Failures = 1 })
	second, err := tr2.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "rescue Open")
	{
		alive, known := second.ConnAlive(context.Background())
		require.False(t, !alive || !known, "ConnAlive = (%v,%v), want (true,true)", alive, known)
	}
	{
		got := tr2.ctl.stateSnapshot().h3Failures
		require.Equal(t, 0, got, "h3Failures after ConnAlive(true) = %d, want cleared to 0", got)
	}
}

// 升级/救援流的等待窗口超时后，若 ConnAlive 无法判定，最终由代理在 InvalidateConn 成功后
// 显式上报 PathDead 补报失败；slow-success 的 ConnAlive(true) 会清掉旧失败，且只上报一次结论。
func TestConnAliveAndInvalidateFeedUpgradeStreamState(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	h.secondary.stream = &fakeStream{awaitErr: context.DeadlineExceeded}
	failed, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	{
		err := failed.AwaitResponse(context.Background())
		require.ErrorIs(t, err, context.DeadlineExceeded, "AwaitResponse = %v, want DeadlineExceeded", err)
	}
	{
		got := h.tr.ctl.stateSnapshot().upgradeFailStreak
		require.Equal(t, 1, got, "upgradeFailStreak = %d, want 1", got)
	}

	h.secondary.stream = &fakeStream{aliveSet: true, alive: true, aliveKnown: true, awaitErr: context.DeadlineExceeded}
	slow, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	{
		alive, known := slow.ConnAlive(context.Background())
		require.False(t, !alive || !known, "ConnAlive = (%v,%v), want (true,true)", alive, known)
	}
	{
		got := h.tr.ctl.stateSnapshot().upgradeFailStreak
		require.Equal(t, 0, got, "slow success must clear upgradeFailStreak, got %d", got)
	}
	// 已上报成功的同一条流，后续错误不能再次计为失败（one-shot）。
	_ = slow.AwaitResponse(context.Background())
	{
		got := h.tr.ctl.stateSnapshot().upgradeFailStreak
		require.Equal(t, 0, got, "one-shot violated: upgradeFailStreak = %d, want 0", got)
	}

	// 未知的 ConnAlive 不下结论；随后代理在 InvalidateConn 成功后显式上报 PathDead 补报失败。
	h.secondary.stream = &fakeStream{aliveSet: true, aliveKnown: false}
	unknown, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	{
		alive, known := unknown.ConnAlive(context.Background())
		require.False(t, alive || known, "ConnAlive = (%v,%v), want unknown", alive, known)
	}
	{
		got := h.tr.ctl.stateSnapshot().upgradeFailStreak
		require.Equal(t, 0, got, "unknown ConnAlive must not report, got streak %d", got)
	}
	require.True(t, abortDead(unknown), "fake inner invalidator should succeed")
	{
		got := h.tr.ctl.stateSnapshot().upgradeFailStreak
		require.Equal(t, 1, got, "PathDead after InvalidateConn success must report failure once, streak = %d", got)
	}
	require.True(t, abortDead(unknown), "second invalidate should still be delegated")
	{
		got := h.tr.ctl.stateSnapshot().upgradeFailStreak
		require.Equal(t, 1, got, "path events must stay one-shot, streak = %d", got)
	}
}

// 升级流两次 InvalidateConn 成功并由代理显式上报 PathDead 达到阈值后必须请求 urgent 故障归因探针。
func TestInvalidateConnFailuresRequestUrgentProbe(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	epoch := h.tr.ctl.stateSnapshot().upgradeEpoch
	for range config.H3UpgradeStreamFailThreshold {
		h.secondary.stream = &fakeStream{}
		stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "Open")
		require.True(t, abortDead(stream), "fake inner invalidator should succeed")
	}
	h.tr.ctl.mu.Lock()
	pending, streak := h.tr.ctl.st.probeUrgentPending, h.tr.ctl.st.upgradeFailStreak
	h.tr.ctl.mu.Unlock()
	require.False(t, !pending || streak != 0, "pending=%v streak=%d, want urgent probe requested after threshold", pending, streak)
	_ = epoch
}

// 升级流的 bootstrap 等待窗口到期（等待 ctx 已超时）不能当作 h3 路径失败；但 awaiter 自己
// 返回的 DeadlineExceeded（等待 ctx 仍有效）仍是真实失败，用于救援/升级负反馈。
func TestBootstrapAwaitDeadlineDependsOnWaitContext(t *testing.T) {
	t.Run("upgraded", func(t *testing.T) {
		h := newUpgradeHarness(t)
		h.startUpgraded(t, time.Now())
		epoch := h.tr.ctl.stateSnapshot().upgradeEpoch
		h.secondary.stream = &fakeStream{awaitErr: context.DeadlineExceeded}
		stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "Open")
		expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		{
			err := stream.AwaitResponse(expired)
			require.ErrorIs(t, err, context.DeadlineExceeded, "AwaitResponse = %v, want DeadlineExceeded", err)
		}
		{
			got := h.tr.ctl.stateSnapshot().upgradeFailStreak
			require.Equal(t, 0, got, "upgradeFailStreak after expired wait ctx = %d, want 0", got)
		}
		{
			err := stream.AwaitResponse(context.Background())
			require.ErrorIs(t, err, context.DeadlineExceeded, "AwaitResponse = %v, want DeadlineExceeded", err)
		}
		{
			got := h.tr.ctl.stateSnapshot().upgradeFailStreak
			require.Equal(t, 1, got, "upgradeFailStreak after live-ctx DeadlineExceeded = %d, want 1", got)
		}
		_ = epoch
		_ = stream.Close()
	})
	t.Run("rescue", func(t *testing.T) {
		primary := &fakeTransport{openErr: errors.New("tcp blocked")}
		secondary := &fakeTransport{stream: &fakeStream{awaitErr: context.DeadlineExceeded}}
		tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
		t.Cleanup(func() { _ = tr.Close() })
		stream, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "rescue Open")
		expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		{
			err := stream.AwaitResponse(expired)
			require.ErrorIs(t, err, context.DeadlineExceeded, "AwaitResponse = %v, want DeadlineExceeded", err)
		}
		{
			got := tr.ctl.stateSnapshot().h3Failures
			require.Equal(t, 0, got, "h3Failures after expired wait ctx = %d, want 0", got)
		}
		require.False(t, tr.ctl.h3CoolingDown(), "expired wait ctx must not arm the rescue cooldown")
		{
			err := stream.AwaitResponse(context.Background())
			require.ErrorIs(t, err, context.DeadlineExceeded, "AwaitResponse = %v, want DeadlineExceeded", err)
		}
		{
			got := tr.ctl.stateSnapshot().h3Failures
			require.Equal(t, 1, got, "h3Failures after live-ctx DeadlineExceeded = %d, want 1", got)
		}
	})
}

// h2 恢复后，恢复前打开的旧 watchAttempt 迟到的 PathDead 事件 / 连接故障不能再把
// 新代 h2 判死；新代流自己的失效信号仍然有效。
func TestStaleH2StreamSignalsIgnoredAfterRecovery(t *testing.T) {
	primary := &fakeTransport{}
	secondary := &fakeTransport{}
	tr := newProbeTestTransport(primary, secondary, []time.Duration{time.Millisecond})
	t.Cleanup(func() { _ = tr.Close() })

	s1, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open s1")
	s2, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open s2")
	require.True(t, abortDead(s1), "current-generation invalidation must succeed")
	require.True(t, tr.ctl.stateSnapshot().h2Down, "current-generation PathDead must mark h2 down")
	require.Eventually(t, func() bool { return !tr.ctl.stateSnapshot().h2Down }, 3*time.Second, 2*time.Millisecond,
		"h2 recovery must publish after the real cleanup path")

	// 旧代流 S2 的迟到失效：PathDead 与连接故障都不能重新判死。
	abortDead(s2)
	require.False(t, tr.ctl.stateSnapshot().h2Down, "a pre-recovery watchAttempt must not re-mark recovered h2 down via PathDead")
	primary.stream.readErr = confirmedConnectionFailure(errors.New("connection closed"))
	{
		_, err := s2.Read(make([]byte, 4))
		require.True(t, transport.IsConnectionFailure(err), "old stream Read = %v, want connection failure", err)
	}
	require.False(t, tr.ctl.stateSnapshot().h2Down, "a pre-recovery watchAttempt must not re-mark recovered h2 down via connection failure")

	// 新代流（恢复后 Open）仍能触发判死。
	s3, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open s3")
	{
		_, err := s3.Read(make([]byte, 4))
		require.True(t, transport.IsConnectionFailure(err), "new stream Read = %v, want connection failure", err)
	}
	require.True(t, tr.ctl.stateSnapshot().h2Down, "a current-generation stream signal must still mark h2 down")
}

// probeInFlight 期间达到阈值的 upgradeFailStreak 在探针结束后必须重放请求，不能丢证据。
func TestRetainedStreamFailureEvidenceRetriedAfterProbeFinishes(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	epoch := h.tr.ctl.stateSnapshot().upgradeEpoch
	now := time.Now()
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.probeInFlight = true
	h.tr.ctl.st.nextProbeAt = now.Add(time.Hour)
	h.tr.ctl.st.lastProbeAt = now.Add(-config.H3UpgradeStreamProbeMinInterval - time.Second)
	h.tr.ctl.st.probeRound++
	round := h.tr.ctl.st.probeRound
	h.tr.ctl.mu.Unlock()

	for range config.H3UpgradeStreamFailThreshold {
		h.tr.ctl.observeUpgradeResult(epoch, false)
	}
	h.tr.ctl.mu.Lock()
	{
		got := h.tr.ctl.st.upgradeFailStreak
		require.Equal(t, config.H3UpgradeStreamFailThreshold, got, "retained streak = %d, want %d", got, config.H3UpgradeStreamFailThreshold)
	}
	launch := probeRoundLaunch{phase: upgradePhase(h.tr.ctl.st.upgrade), epoch: epoch}
	h.tr.ctl.mu.Unlock()
	require.False(t, h.tr.ctl.stateSnapshot().probeUrgentPending, "urgent probe must stay pending=false while it was rejected in flight")

	var calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(1<<20, 60*time.Millisecond)
		}
		return outcomeOK(2<<20, 60*time.Millisecond)
	}
	h.tr.ctl.runProbeRound(round, false, true, launch)
	{
		got := calls.Load()
		require.EqualValues(t, 2, got, "probe calls = %d, want 2", got)
	}
	h.tr.ctl.mu.Lock()
	pending, streak := h.tr.ctl.st.probeUrgentPending, h.tr.ctl.st.upgradeFailStreak
	h.tr.ctl.mu.Unlock()
	require.False(t, !pending || streak != 0, "after probe finished: pending=%v streak=%d, want true/0", pending, streak)
}

// 探针刚结束仍在 30s 节流窗内：保留证据并挂起 urgent，把短退避排到最早可发起时刻，
// 到期后无需新的真实流失败也能自动发起归因探针。
func TestRetainedStreamFailureEvidenceSchedulesDelayedUrgent(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	epoch := h.tr.ctl.stateSnapshot().upgradeEpoch
	now := time.Now()
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.probeInFlight = true
	h.tr.ctl.st.nextProbeAt = now.Add(time.Hour)
	h.tr.ctl.st.lastProbeAt = now
	h.tr.ctl.st.probeRound++
	round := h.tr.ctl.st.probeRound
	launch := probeRoundLaunch{phase: upgradePhase(h.tr.ctl.st.upgrade), epoch: epoch}
	h.tr.ctl.mu.Unlock()
	for range config.H3UpgradeStreamFailThreshold {
		h.tr.ctl.observeUpgradeResult(epoch, false)
	}
	var calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(1<<20, 60*time.Millisecond)
		}
		return outcomeOK(2<<20, 60*time.Millisecond)
	}
	h.tr.ctl.runProbeRound(round, false, true, launch)
	h.tr.ctl.mu.Lock()
	pending := h.tr.ctl.st.probeUrgentPending
	streak := h.tr.ctl.st.upgradeFailStreak
	backoff := h.tr.ctl.st.probeUrgentBackoffUntil
	h.tr.ctl.mu.Unlock()
	require.False(t, !pending || streak != config.H3UpgradeStreamFailThreshold, "throttled completion: pending=%v streak=%d, want true/%d", pending, streak, config.H3UpgradeStreamFailThreshold)
	require.False(t, !backoff.After(time.Now()) || backoff.Sub(now) > config.H3UpgradeStreamProbeMinInterval+time.Second, "probeUrgentBackoffUntil = %v (from %v), want the 30s min interval", backoff, now)

	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.probeUrgentBackoffUntil = time.Now().Add(-time.Second)
	h.tr.ctl.mu.Unlock()
	h.tr.ctl.upgradeTick(time.Now())
	h.waitProbeCalls(t, &calls, 4)
}

// 探针刚结束（不在飞）但仍在 30s 最小间隔内：达阈值的真实流失败必须立即挂起 urgent 并
// 把短退避排到最早可发起时刻，到期后无需新的失败或周期探针也能自动发起归因探针。
func TestStreamFailureEvidenceSchedulesUrgentAfterProbeFinished(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	epoch := h.tr.ctl.stateSnapshot().upgradeEpoch
	now := time.Now()
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.probeInFlight = false
	h.tr.ctl.st.nextProbeAt = now.Add(time.Hour)
	h.tr.ctl.st.lastProbeAt = now
	h.tr.ctl.mu.Unlock()
	for range config.H3UpgradeStreamFailThreshold {
		h.tr.ctl.observeUpgradeResult(epoch, false)
	}
	h.tr.ctl.mu.Lock()
	pending := h.tr.ctl.st.probeUrgentPending
	streak := h.tr.ctl.st.upgradeFailStreak
	backoff := h.tr.ctl.st.probeUrgentBackoffUntil
	h.tr.ctl.mu.Unlock()
	require.False(t, !pending || streak != config.H3UpgradeStreamFailThreshold, "after probe finished: pending=%v streak=%d, want true/%d", pending, streak, config.H3UpgradeStreamFailThreshold)
	require.False(t, !backoff.After(time.Now()) || backoff.Sub(now) > config.H3UpgradeStreamProbeMinInterval+time.Second, "probeUrgentBackoffUntil = %v (from %v), want the 30s min interval", backoff, now)

	var calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(1<<20, 60*time.Millisecond)
		}
		return outcomeOK(2<<20, 60*time.Millisecond)
	}
	// 最小间隔内不发起。
	h.tr.ctl.upgradeTick(time.Now())
	{
		got := calls.Load()
		require.EqualValues(t, 0, got, "urgent probe launched inside the min interval: calls=%d", got)
	}
	// 短退避到期后由判定周期自动发起，不依赖新的真实流失败。
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.probeUrgentBackoffUntil = time.Now().Add(-time.Second)
	h.tr.ctl.mu.Unlock()
	h.tr.ctl.upgradeTick(time.Now())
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
	tr.ctl.updateState(func(s *state) { s.h2Down = true })
	{
		got := tr.Stats().H3State
		require.Equal(t, diag.H3StateActive, got, "H3State = %q, want active for h2Down without a built h3 pool", got)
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
	{
		_, err := tr.secondaryTransport()
		require.NoError(t, err, "build secondary")
	}
	got := tr.Stats().GrowEvents
	require.Len(t, got, 2, "GrowEvents = %d, want 2 merged", len(got))
	require.False(t, got[0].Pool != "h3" || !got[0].Time.Equal(newer), "GrowEvents[0] = %+v, want the newer h3 event first", got[0])
	require.False(t, got[1].Pool != "priority" || !got[1].Time.Equal(older), "GrowEvents[1] = %+v, want the older h2 event", got[1])
	require.Len(t, primary.stats.GrowEvents, 1, "merging must not mutate the primary's slice")
}

// h2/h3 各自保留上限内的完整历史，汇总后仍只能返回全局最新 MaxGrowEvents 条。
func TestStatsMergesSecondaryGrowEventsCapsGlobally(t *testing.T) {
	base := time.Now()
	primaryEvents := make([]diag.GrowEvent, 0, transport.MaxGrowEvents)
	secondaryEvents := make([]diag.GrowEvent, 0, transport.MaxGrowEvents)
	for i := range transport.MaxGrowEvents {
		primaryEvents = append(primaryEvents, diag.GrowEvent{
			Time: base.Add(time.Duration(2*i) * time.Second),
			Pool: "priority",
			Live: i,
		})
		secondaryEvents = append(secondaryEvents, diag.GrowEvent{
			Time: base.Add(time.Duration(2*i+1) * time.Second),
			Pool: "h3",
			Live: i,
		})
	}
	primary := &fakeTransport{stats: transport.TransportStats{GrowEvents: primaryEvents}}
	secondary := &fakeTransport{stats: transport.TransportStats{GrowEvents: secondaryEvents}}
	tr := newTestTransport(primary, secondary, nil)
	t.Cleanup(func() { _ = tr.Close() })
	{
		_, err := tr.secondaryTransport()
		require.NoError(t, err, "build secondary")
	}

	got := tr.Stats().GrowEvents
	require.Len(t, got, transport.MaxGrowEvents, "GrowEvents = %d, want global cap %d", len(got), transport.MaxGrowEvents)
	for i := range transport.MaxGrowEvents {
		want := base.Add(time.Duration(2*transport.MaxGrowEvents-1-i) * time.Second)
		require.True(t, got[i].Time.Equal(want), "GrowEvents[%d].Time = %v, want %v", i, got[i].Time, want)
	}
	require.Equal(t, "h3", got[0].Pool, "newest event = %+v, want h3", got[0])
	require.Equal(t, "priority", got[len(got)-1].Pool, "oldest retained event = %+v, want h2", got[len(got)-1])
}

// 待办 urgent 探针的短退避必须反映在 NextProbeAt，而不是被周期探针的排期遮住。
func TestStatsNextProbeAtShowsPendingUrgentBackoff(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	now := time.Now()
	urgentAt := now.Add(20 * time.Second)
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.probeUrgentPending = true
	h.tr.ctl.st.probeUrgentBackoffUntil = urgentAt
	h.tr.ctl.st.nextProbeAt = now.Add(2 * time.Hour)
	h.tr.ctl.mu.Unlock()
	up := h.tr.Stats().H3Upgrade
	require.False(t, up == nil || up.NextProbeAt == nil, "NextProbeAt missing: %+v", up)
	require.True(t, up.NextProbeAt.Equal(urgentAt), "NextProbeAt = %v, want pending urgent backoff %v", up.NextProbeAt, urgentAt)
}

// urgent 探针也计入对外文档口径的 LastProbeAt / ProbeRound（含故障归因探针）。
func TestUrgentProbeUpdatesProbeStats(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	before := h.tr.Stats().H3Upgrade
	require.NotNil(t, before, "missing upgrade stats")
	roundBefore := before.ProbeRound
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.probeUrgentPending = true
	h.tr.ctl.st.nextProbeAt = time.Time{}
	h.tr.ctl.mu.Unlock()
	var calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(20<<10, 60*time.Millisecond)
		}
		return outcomeOK(400<<10, 80*time.Millisecond)
	}
	start := time.Now()
	h.tr.ctl.upgradeTick(start)
	h.waitProbeCalls(t, &calls, 2)
	after := h.tr.Stats().H3Upgrade
	require.False(t, after == nil || after.LastProbeAt == nil, "urgent probe must update LastProbeAt: %+v", after)
	require.Equal(t, roundBefore+1, after.ProbeRound, "ProbeRound = %d, want %d after urgent probe", after.ProbeRound, roundBefore+1)
	require.False(t, after.LastProbeAt.Before(start), "LastProbeAt = %v, before urgent probe launch %v", after.LastProbeAt, start)
}

// plainOnlyStream 的治理动作报告未处理：底层没有真正失效任何连接，包装层不得据此判死传输。
type plainOnlyStream struct{}

func (s *plainOnlyStream) Read([]byte) (int, error)    { return 0, io.EOF }
func (s *plainOnlyStream) Write(p []byte) (int, error) { return len(p), nil }
func (s *plainOnlyStream) CloseWrite() error           { return nil }
func (s *plainOnlyStream) Close() error                { return nil }
func (s *plainOnlyStream) AwaitResponse(context.Context) error {
	return nil
}
func (s *plainOnlyStream) ConnAlive(context.Context) (bool, bool) {
	return false, false
}
func (s *plainOnlyStream) MarkBootstrapSent()                    {}
func (s *plainOnlyStream) Draining() bool                        { return false }
func (s *plainOnlyStream) Abort(transport.AbortDisposition) bool { return false }

type plainOnlyTransport struct{ stream *plainOnlyStream }

func (p *plainOnlyTransport) Open(context.Context, transport.OpenRequest) (transport.Attempt, error) {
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
	require.NoError(t, err, "Open")
	require.False(t, abortDead(stream), "proxy invalidate without inner support = true, want false")
	require.False(t, tr.ctl.stateSnapshot().h2Down, "InvalidateConn without inner support must not mark h2 down")
}

// PathUnresponsive 同样把升级流计入一次负面结果，且与后续事件 one-shot。
func TestPathUnresponsiveFeedsUpgradeStreamState(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	h.secondary.stream = &fakeStream{}
	stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	require.True(t, abortUnresponsive(stream), "fake inner retire should succeed")
	{
		got := h.tr.ctl.stateSnapshot().upgradeFailStreak
		require.Equal(t, 1, got, "PathUnresponsive after RetireConn success must report failure once, streak = %d", got)
	}
	require.True(t, abortDead(stream), "second lifecycle action should still be delegated")
	{
		got := h.tr.ctl.stateSnapshot().upgradeFailStreak
		require.Equal(t, 1, got, "upgrade path events must stay one-shot, streak = %d", got)
	}
}

// ConnAlive 的探测 ctx 已结束（例如 ICMP 5s 预算在 4s bootstrap 窗口后只剩约 1s）时，
// 不能把 HEAD 被 ctx 打断当成已知失败上报：未知结果不得累加 h3Failures 或触发冷却。
func TestConnAliveExpiredContextDoesNotReportFailure(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	secondary := &fakeTransport{stream: &fakeStream{aliveSet: true, alive: false, aliveKnown: true}}
	tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
	t.Cleanup(func() { _ = tr.Close() })
	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "rescue Open")
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	{
		alive, known := stream.ConnAlive(expired)
		require.False(t, alive || known, "ConnAlive(expired) = (%v,%v), want unknown", alive, known)
	}
	{
		got := tr.ctl.stateSnapshot().h3Failures
		require.Equal(t, 0, got, "expired ConnAlive counted as h3 failure: %d", got)
	}
	require.False(t, tr.ctl.h3CoolingDown(), "expired ConnAlive must not arm the h3 rescue cooldown")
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
		{"dial retired wrapped with connection failure", fmt.Errorf("%w: %w", io.ErrClosedPipe, &transport.ConnectionFailureError{Cause: transport.ErrDialRetired})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primary := &fakeTransport{stream: &fakeStream{writeErr: tc.err}}
			secondary := &fakeTransport{}
			tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
			t.Cleanup(func() { _ = tr.Close() })

			stream, err := tr.Open(context.Background(), transport.OpenRequest{})
			require.NoError(t, err, "Open")
			{
				_, err := stream.Write([]byte("bootstrap"))
				require.ErrorIs(t, err, io.ErrClosedPipe, "write error = %v, want io.ErrClosedPipe preserved for proxy retry", err)
			}
			require.False(t, tr.ctl.stateSnapshot().h2Down, "pool-generation retirement must not mark healthy h2 down")
			before := primary.opened.Load()
			next, err := tr.Open(context.Background(), transport.OpenRequest{})
			require.NoError(t, err, "Open after pool-retired teardown")
			_ = next.Close()
			require.False(t, primary.opened.Load() != before+1 || secondary.opened.Load() != 0, "next Open must stay on h2: primary=%d secondary=%d", primary.opened.Load(), secondary.opened.Load())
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
			stream, err := tr.Open(context.Background(), transport.OpenRequest{})
			require.NoError(t, err, "rescue Open")
			{
				_, err := stream.Write([]byte("bootstrap"))
				require.ErrorIs(t, err, io.ErrClosedPipe, "write error = %v, want io.ErrClosedPipe preserved", err)
			}
			{
				got := tr.ctl.stateSnapshot().h3Failures
				require.Equal(t, 0, got, "write must not report h3 failure, got %d", got)
			}
			settleCtx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			{
				err := stream.AwaitResponse(settleCtx)
				require.ErrorIs(t, err, tc.err, "AwaitResponse = %v, want the pool-retired error preserved", err)
			}
			{
				got := tr.ctl.stateSnapshot().h3Failures
				require.Equal(t, 0, got, "settle AwaitResponse must not count as h3 failure, got %d", got)
			}
			require.False(t, tr.ctl.h3CoolingDown(), "pool-retired teardown must not arm the h3 rescue cooldown")
		})
	}
}
