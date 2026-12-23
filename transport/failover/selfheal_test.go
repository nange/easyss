package failover

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/require"
)

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	waitForWithin(t, 3*time.Second, what, cond)
}

func waitForWithin(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	require.Eventually(t, cond, timeout, 2*time.Millisecond, "timed out waiting for %s", what)
}

// h2 恢复意味着共享网络或对端已经可用：清掉救援/质量探针的软冷却，并强制发起一轮
// 绕过空闲门控的复核探针，不能把旧的网络故障归因继续带入新连接。
func TestH2RecoveryClearsNetworkSoftStateAndRevalidates(t *testing.T) {
	block := make(chan struct{})
	primary := &fakeTransport{stream: &fakeStream{blockAwait: block}}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, []time.Duration{10 * time.Millisecond})
	t.Cleanup(func() { _ = tr.Close() })
	var wrongOrder atomic.Bool
	primary.onCloseIdle = func() {
		if !tr.h2Down.Load() {
			wrongOrder.Store(true)
		}
	}
	tr.cfg.ProbeEndpoint = "/v3/probe"
	tr.cfg.ProbeToken = "token"

	tr.markH2Down(errors.New("network switch"))
	waitFor(t, "h2 recovery probe", func() bool { return primary.opened.Load() >= 1 })
	tr.stateMu.Lock()
	tr.h3CooldownUntil.Store(time.Now().Add(time.Hour).UnixNano())
	tr.h3ProbeCooldownUntil.Store(time.Now().Add(time.Hour).UnixNano())
	tr.h3Failures.Store(1)
	tr.h3RescueBackoff = config.HTTP3RescueCooldownBase
	tr.h3ProbeFailStreak = 1
	tr.cooldownUntil = time.Now().Add(time.Hour)
	tr.retryProbePending = true
	tr.pathDown.Store(true)
	tr.stateMu.Unlock()
	close(block)

	waitFor(t, "h2 recovery", func() bool { return !tr.h2Down.Load() })
	waitFor(t, "idle h2 connections recycled", func() bool { return primary.idleClosed.Load() > 0 })
	tr.stateMu.Lock()
	backoff := tr.h3RescueBackoff
	healPending := tr.healProbePending
	cooldown := tr.cooldownUntil
	nextProbe := tr.nextProbeAt
	tr.stateMu.Unlock()
	require.False(t, backoff != 0 || tr.h3CoolingDown() || tr.h3ProbeCoolingDown(time.Now()), "h3 soft cooldown leaked across h2 recovery: backoff=%v rescue_cooling=%v probe_cooling=%v", backoff, tr.h3CoolingDown(), tr.h3ProbeCoolingDown(time.Now()))
	require.False(t, tr.h3Failures.Load() != 0 || !cooldown.IsZero() || !nextProbe.IsZero(), "stale h3 failure state survived recovery: failures=%d cooldown=%v next_probe=%v", tr.h3Failures.Load(), cooldown, nextProbe)
	require.True(t, healPending, "h2 recovery must request one probe bypassing the idle gate")
	require.False(t, tr.pathDown.Load(), "h2 recovery must clear the shared path-down state")
	require.False(t, wrongOrder.Load(), "h2 recovery published the recovered state before recycling idle connections")
}

// 旧一代的 h2 恢复结果不能清掉新判死代次里刚 arm 的 h3 冷却。
func TestH2RecoveryRejectsStaleGeneration(t *testing.T) {
	block := make(chan struct{})
	primary := &switchingTransport{
		first: &fakeStream{blockAwait: block},
		rest:  &fakeStream{awaitErr: context.DeadlineExceeded},
	}
	tr := newTransport(Config{
		Primary:        primary,
		BuildSecondary: func() (transport.Transport, error) { return &fakeTransport{}, nil },
		ProbeEndpoint:  "/v3/probe",
		ProbeToken:     "token",
		ProbeBackoff:   []time.Duration{10 * time.Millisecond},
		RescueTimeout:  200 * time.Millisecond,
	}, time.Hour)
	t.Cleanup(func() { _ = tr.Close() })

	tr.markH2Down(errors.New("first outage"))
	waitFor(t, "stale h2 recovery probe", func() bool { return primary.opens.Load() >= 1 })
	tr.h2DownMu.Lock()
	tr.h2Down.Store(false)
	tr.h2DownMu.Unlock()
	tr.markH2Down(errors.New("second outage"))
	tr.stateMu.Lock()
	tr.h3RescueBackoff = 2 * time.Second
	_ = tr.armH3RescueCooldownLocked(time.Now())
	wantUntil := tr.h3CooldownUntil.Load()
	wantBackoff := tr.h3RescueBackoff
	tr.stateMu.Unlock()
	close(block)

	waitFor(t, "stale h2 recovery rejection and new probe", func() bool {
		return primary.opens.Load() >= 2
	})
	tr.stateMu.Lock()
	gotUntil := tr.h3CooldownUntil.Load()
	gotBackoff := tr.h3RescueBackoff
	tr.stateMu.Unlock()
	require.False(t, gotUntil != wantUntil || gotBackoff != wantBackoff || !tr.h3CoolingDown(), "stale h2 recovery cleared the new h3 cooldown: until=%d (want %d), backoff=%v (want %v), cooling=%v", gotUntil, wantUntil, gotBackoff, wantBackoff, tr.h3CoolingDown())
}

type switchingTransport struct {
	fakeTransport
	first, rest *fakeStream
	opens       atomic.Int32
}

func (s *switchingTransport) Open(context.Context, transport.OpenRequest) (transport.Attempt, error) {
	if s.opens.Add(1) == 1 {
		return s.first, nil
	}
	return s.rest, nil
}

// h3 救援冷却按连续失败逐次翻倍，成功一次立即清空；否则一次网络抖动会把 h3
// 维持在长时间暂停，而成功流又无法打破它。
func TestH3RescueCooldownEscalatesAndSuccessResets(t *testing.T) {
	primary := &fakeTransport{}
	secondary := &fakeTransport{stream: &fakeStream{awaitErr: context.DeadlineExceeded}}
	tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
	t.Cleanup(func() { _ = tr.Close() })

	tr.markH2Down(errors.New("network switch"))
	gen := tr.h2DownGen.Load()
	for range config.HTTP3RescueFailThreshold {
		tr.observeRescue(gen, false)
	}
	tr.stateMu.Lock()
	first := tr.h3RescueBackoff
	firstUntil := tr.h3CooldownUntil.Load()
	tr.stateMu.Unlock()
	require.Equal(t, config.HTTP3RescueCooldownBase, first, "first rescue cooldown = %v, want %v", first, config.HTTP3RescueCooldownBase)
	require.Greater(t, firstUntil, time.Now().UnixNano(), "the first rescue failure must arm a future cooldown")

	for range config.HTTP3RescueFailThreshold {
		tr.observeRescue(gen, false)
	}
	tr.stateMu.Lock()
	second := tr.h3RescueBackoff
	tr.stateMu.Unlock()
	{
		want := min(first*2, config.HTTP3RescueCooldown)
		require.Equal(t, want, second, "second rescue cooldown = %v, want %v", second, want)
	}

	tr.observeRescue(gen, true)
	tr.stateMu.Lock()
	reset := tr.h3RescueBackoff
	tr.stateMu.Unlock()
	require.False(t, reset != 0 || tr.h3CoolingDown() || tr.h3Failures.Load() != 0, "rescue success must clear the cooldown: backoff=%v cooling=%v failures=%d", reset, tr.h3CoolingDown(), tr.h3Failures.Load())
}

// h3 处于救援冷却且 h2 仍不可用时，轻量存活探测成功要能提前解除冷却，
// 不必让所有请求一直等到冷却结束或 h2 恢复。
func TestH3RescueLivenessClearsCooldown(t *testing.T) {
	primary := &fakeTransport{}
	secondary := &fakeTransport{}
	tr := newTransport(Config{
		Primary:        primary,
		BuildSecondary: func() (transport.Transport, error) { return secondary, nil },
		ProbeEndpoint:  "/v3/probe",
		ProbeToken:     "token",
		ProbeBackoff:   []time.Duration{time.Hour},
		RescueTimeout:  200 * time.Millisecond,
	}, time.Hour)
	t.Cleanup(func() { _ = tr.Close() })
	var wrongOrder atomic.Bool
	secondary.onCloseIdle = func() {
		if tr.h3CooldownUntil.Load() == 0 {
			wrongOrder.Store(true)
		}
	}
	tr.stateMu.Lock()
	tr.h3RescueBackoff = 5 * time.Millisecond
	tr.stateMu.Unlock()

	tr.markH2Down(errors.New("network switch"))
	gen := tr.h2DownGen.Load()
	for range config.HTTP3RescueFailThreshold {
		tr.observeRescue(gen, false)
	}
	waitFor(t, "h3 liveness recovery", func() bool {
		tr.stateMu.Lock()
		defer tr.stateMu.Unlock()
		return !tr.h3CoolingDown() && tr.h3RescueBackoff == 0 && secondary.idleClosed.Load() > 0
	})
	require.NotEqualValues(t, 0, secondary.opened.Load(), "the h3 cooldown must be retried by a liveness probe")
	require.EqualValues(t, 0, tr.h3Failures.Load(), "h3 rescue failures = %d, want cleared by liveness success", tr.h3Failures.Load())
	require.False(t, wrongOrder.Load(), "h3 liveness success cleared the cooldown before recycling idle connections")
}

// 救援存活探测失败时先回收旧 h3 连接并拉长下一次冷却，避免一直对着同一条旧连接重试。
func TestH3RescueLivenessFailureRecyclesAndEscalates(t *testing.T) {
	primary := &fakeTransport{}
	secondary := &fakeTransport{stream: &fakeStream{awaitErr: context.DeadlineExceeded}}
	tr := newTransport(Config{
		Primary:        primary,
		BuildSecondary: func() (transport.Transport, error) { return secondary, nil },
		ProbeEndpoint:  "/v3/probe",
		ProbeToken:     "token",
		ProbeBackoff:   []time.Duration{time.Hour},
		RescueTimeout:  50 * time.Millisecond,
	}, time.Hour)
	t.Cleanup(func() { _ = tr.Close() })
	tr.stateMu.Lock()
	tr.h3RescueBackoff = 5 * time.Millisecond
	tr.stateMu.Unlock()

	tr.markH2Down(errors.New("network switch"))
	gen := tr.h2DownGen.Load()
	for range config.HTTP3RescueFailThreshold {
		tr.observeRescue(gen, false)
	}
	waitFor(t, "failed liveness probe to recycle h3", func() bool {
		return secondary.idleClosed.Load() > 0
	})
	tr.stateMu.Lock()
	backoff := tr.h3RescueBackoff
	tr.stateMu.Unlock()
	require.Greater(t, backoff, 10*time.Millisecond, "rescue cooldown after a failed liveness probe = %v, want escalation above the first 10ms cooldown", backoff)
}

// 成对探针确认两条路径同时失败时，下一轮不能等 30 分钟的常态探针：后台轻量探测
// 任一路径成功即触发一轮绕过空闲门控的完整复核。
func TestBothProbeFailureRunsPathHealAndRevalidates(t *testing.T) {
	h := newUpgradeHarness(t)
	h.advertise()
	h.tr.pathHealBackoff = []time.Duration{10 * time.Millisecond}
	var calls atomic.Int32
	h.tr.probeFn = func(context.Context, transport.Transport) probeOutcome {
		calls.Add(1)
		return outcomeFailed()
	}
	h.tr.stateMu.Lock()
	h.tr.nextProbeAt = time.Now().Add(-time.Second)
	h.tr.stateMu.Unlock()
	var wrongOrder atomic.Bool
	h.primary.onCloseIdle = func() {
		h.tr.stateMu.Lock()
		defer h.tr.stateMu.Unlock()
		if !h.tr.pathDown.Load() || h.tr.healProbePending {
			wrongOrder.Store(true)
		}
	}

	h.tr.upgradeTick(time.Now())
	waitFor(t, "path heal and revalidation request", func() bool {
		h.tr.stateMu.Lock()
		pending := h.tr.healProbePending
		inFlight := h.tr.probeInFlight
		h.tr.stateMu.Unlock()
		return !inFlight && !h.tr.pathDown.Load() && pending && !h.tr.pathHealRunning.Load()
	})
	{
		got := calls.Load()
		require.EqualValues(t, 2, got, "quality probe calls = %d, want one paired probe (2 path calls)", got)
	}
	require.False(t, h.primary.idleClosed.Load() == 0 || h.secondary.idleClosed.Load() == 0, "path recovery must recycle idle connections on both transports")
	h.tr.stateMu.Lock()
	attempt := h.tr.pathHealAttempt
	h.tr.stateMu.Unlock()
	require.Equal(t, 0, attempt, "path heal attempt = %d, want reset after recovery", attempt)
	require.False(t, wrongOrder.Load(), "path heal published recovery before recycling idle connections")

	// h3 修复前可能被海量流占用；恢复后的复核必须由 heal 标记豁免空闲门控。
	h.primary.stats.ActiveStreams = config.H3UpgradeIdleMaxStreams + 1
	h.tr.stateMu.Lock()
	gate := h.tr.probeLaunchGateLocked(time.Now(), false)
	h.tr.stateMu.Unlock()
	require.False(t, !gate.ready || !gate.healForce || !gate.bypassIdle, "heal probe gate = %+v, want a ready probe bypassing the idle gate", gate)
}

// 明确归因到 h3 的探针失败必须先回收 h3 空闲连接，下一次探针才会使用新连接，
// 而不是反复验证旧网络上的同一条 QUIC 连接。
func TestH3ProbeFailureRecyclesIdleConnection(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	var calls atomic.Int32
	h.tr.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(20<<10, 60*time.Millisecond)
		}
		return outcomeFailed()
	}
	h.tr.stateMu.Lock()
	h.tr.nextProbeAt = time.Now().Add(-time.Second)
	h.tr.stateMu.Unlock()
	before := h.secondary.idleClosed.Load()

	h.tr.upgradeTick(time.Now())
	waitFor(t, "h3 probe failure to recycle idle connections", func() bool {
		h.tr.stateMu.Lock()
		inFlight := h.tr.probeInFlight
		h.tr.stateMu.Unlock()
		return !inFlight && calls.Load() == 2 && h.secondary.idleClosed.Load() > before
	})
}

// 旧冷却 timer 睡眠期间清掉冷却并重新 arm 短冷却时，新的恢复循环必须被唤醒并立刻按新截止时间探测；
// 否则旧的 recoveringH3 会占着循环，直到旧 timer 到期才处理新的冷却。
func TestH3RecoveryWakesOnRearmedCooldown(t *testing.T) {
	primary := &fakeTransport{}
	secondary := &fakeTransport{}
	tr := newTransport(Config{
		Primary:        primary,
		BuildSecondary: func() (transport.Transport, error) { return secondary, nil },
		ProbeEndpoint:  "/v3/probe",
		ProbeToken:     "token",
		ProbeBackoff:   []time.Duration{time.Hour},
		RescueTimeout:  50 * time.Millisecond,
	}, time.Hour)
	t.Cleanup(func() { _ = tr.Close() })

	tr.markH2Down(errors.New("network switch"))
	tr.stateMu.Lock()
	tr.h3RescueBackoff = 2500 * time.Millisecond
	_ = tr.armH3RescueCooldownLocked(time.Now())
	tr.stateMu.Unlock()
	tr.startH3Recovery()
	waitFor(t, "h3 recovery loop", func() bool { return tr.recoveringH3.Load() })
	// 循环内部没有“已进入旧 timer 等待”的可观测状态；这段真实退避窗口保证随后重新 arm
	// 短冷却时，唤醒的是睡在旧 timer 上的循环，而不是尚未读取状态的同一次启动。
	time.Sleep(50 * time.Millisecond)

	tr.stateMu.Lock()
	tr.clearH3RescueStateLocked()
	tr.h3RescueBackoff = 5 * time.Millisecond
	_ = tr.armH3RescueCooldownLocked(time.Now())
	tr.stateMu.Unlock()
	tr.startH3Recovery()
	waitForWithin(t, 500*time.Millisecond, "rearmed h3 cooldown to be probed", func() bool {
		tr.stateMu.Lock()
		defer tr.stateMu.Unlock()
		return secondary.opened.Load() > 0 && !tr.h3CoolingDown() && tr.h3RescueBackoff == 0
	})
}

// 路径存活循环睡在旧的长退避上时，新一轮双失败必须唤醒它并按新尝试次数重新计算退避，
// 不能等旧 timer 到期才探测。
func TestPathHealWakesOnNewAttempt(t *testing.T) {
	h := newUpgradeHarness(t)
	h.tr.pathHealBackoff = []time.Duration{10 * time.Millisecond, 5 * time.Second}
	h.tr.stateMu.Lock()
	h.tr.pathHealAttempt = 2
	h.tr.pathDown.Store(true)
	h.tr.stateMu.Unlock()
	h.tr.startPathHeal()
	waitFor(t, "path heal loop", func() bool { return h.tr.pathHealRunning.Load() })
	// 与 h3 恢复循环相同：没有可观察的“已睡在旧 timer 上”状态，保留真实退避窗口让
	// 新的 attempt 必须经由唤醒信号生效，而不是被首次迭代直接读到。
	time.Sleep(50 * time.Millisecond)

	h.tr.stateMu.Lock()
	h.tr.pathHealAttempt = 1
	h.tr.pathEpoch++
	h.tr.stateMu.Unlock()
	h.tr.startPathHeal()
	waitForWithin(t, 500*time.Millisecond, "new path heal attempt to probe", func() bool {
		return h.primary.idleClosed.Load() > 0 || h.secondary.idleClosed.Load() > 0
	})
}

// 路径存活探测在途时 h2 判死并重新 arm h3 救援冷却，迟到的探测成功不能清除这份新冷却。
func TestStalePathHealDoesNotClearNewCooldown(t *testing.T) {
	block := make(chan struct{})
	primary := &fakeTransport{stream: &fakeStream{blockAwait: block}}
	secondary := &fakeTransport{stream: &fakeStream{blockAwait: block}}
	tr := newTransport(Config{
		Primary:        primary,
		BuildSecondary: func() (transport.Transport, error) { return secondary, nil },
		ProbeEndpoint:  "/v3/probe",
		ProbeToken:     "token",
		ProbeBackoff:   []time.Duration{time.Hour},
		RescueTimeout:  2 * time.Second,
	}, time.Hour)
	t.Cleanup(func() { _ = tr.Close() })
	tr.pathHealBackoff = []time.Duration{5 * time.Millisecond}
	tr.stateMu.Lock()
	tr.pathDown.Store(true)
	tr.pathHealAttempt = 1
	tr.stateMu.Unlock()
	tr.startPathHeal()
	waitFor(t, "path heal liveness probe", func() bool { return primary.opened.Load() > 0 })

	tr.markH2Down(errors.New("network switch"))
	tr.stateMu.Lock()
	tr.h3RescueBackoff = 2 * time.Second
	_ = tr.armH3RescueCooldownLocked(time.Now())
	wantUntil := tr.h3CooldownUntil.Load()
	wantBackoff := tr.h3RescueBackoff
	tr.stateMu.Unlock()
	close(block)

	waitFor(t, "stale path heal to finish", func() bool { return !tr.pathHealRunning.Load() })
	tr.stateMu.Lock()
	gotUntil := tr.h3CooldownUntil.Load()
	gotBackoff := tr.h3RescueBackoff
	tr.stateMu.Unlock()
	require.False(t, gotUntil != wantUntil || gotBackoff != wantBackoff || !tr.h3CoolingDown(), "stale path heal cleared the new h3 cooldown: until=%d (want %d), backoff=%v (want %v), cooling=%v", gotUntil, wantUntil, gotBackoff, wantBackoff, tr.h3CoolingDown())
}
