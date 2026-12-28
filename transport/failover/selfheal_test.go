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
	tr := newProbeTestTransport(primary, secondary, []time.Duration{10 * time.Millisecond})
	t.Cleanup(func() { _ = tr.Close() })
	var wrongOrder atomic.Bool
	primary.onCloseIdle = func() {
		if !tr.ctl.stateSnapshot().h2Down {
			wrongOrder.Store(true)
		}
	}
	tr.ctl.markH2Down(errors.New("network switch"))
	waitFor(t, "h2 recovery probe", func() bool { return primary.opened.Load() >= 1 })
	tr.ctl.mu.Lock()
	tr.ctl.st.h3CooldownUntil = time.Unix(0, time.Now().Add(time.Hour).UnixNano())
	tr.ctl.st.h3ProbeCooldownUntil = time.Unix(0, time.Now().Add(time.Hour).UnixNano())
	tr.ctl.st.h3Failures = 1
	tr.ctl.st.h3RescueBackoff = config.HTTP3RescueCooldownBase
	tr.ctl.st.h3ProbeFailStreak = 1
	tr.ctl.st.cooldownUntil = time.Now().Add(time.Hour)
	tr.ctl.st.retryProbePending = true
	tr.ctl.st.pathDown = true
	tr.ctl.mu.Unlock()
	close(block)

	waitFor(t, "h2 recovery", func() bool { return !tr.ctl.stateSnapshot().h2Down })
	waitFor(t, "idle h2 connections recycled", func() bool { return primary.idleClosed.Load() > 0 })
	tr.ctl.mu.Lock()
	backoff := tr.ctl.st.h3RescueBackoff
	healPending := tr.ctl.st.healProbePending
	cooldown := tr.ctl.st.cooldownUntil
	nextProbe := tr.ctl.st.nextProbeAt
	tr.ctl.mu.Unlock()
	require.False(t, backoff != 0 || tr.ctl.h3CoolingDown() || tr.ctl.h3ProbeCoolingDown(time.Now()), "h3 soft cooldown leaked across h2 recovery: backoff=%v rescue_cooling=%v probe_cooling=%v", backoff, tr.ctl.h3CoolingDown(), tr.ctl.h3ProbeCoolingDown(time.Now()))
	require.False(t, tr.ctl.stateSnapshot().h3Failures != 0 || !cooldown.IsZero() || !nextProbe.IsZero(), "stale h3 failure state survived recovery: failures=%d cooldown=%v next_probe=%v", tr.ctl.stateSnapshot().h3Failures, cooldown, nextProbe)
	require.True(t, healPending, "h2 recovery must request one probe bypassing the idle gate")
	require.False(t, tr.ctl.stateSnapshot().pathDown, "h2 recovery must clear the shared path-down state")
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

	tr.ctl.markH2Down(errors.New("first outage"))
	waitFor(t, "stale h2 recovery probe", func() bool { return primary.opens.Load() >= 1 })
	tr.ctl.mu.Lock()
	tr.ctl.st.h2Down = false
	tr.ctl.mu.Unlock()
	tr.ctl.markH2Down(errors.New("second outage"))
	tr.ctl.updateState(func(s *state) { s.h3RescueBackoff = 2 * time.Second })
	_ = tr.ctl.armH3RescueCooldown(time.Now())
	tr.ctl.mu.Lock()
	wantUntil := tr.ctl.st.h3CooldownUntil.UnixNano()
	wantBackoff := tr.ctl.st.h3RescueBackoff
	tr.ctl.mu.Unlock()
	close(block)

	waitFor(t, "stale h2 recovery rejection and new probe", func() bool {
		return primary.opens.Load() >= 2
	})
	tr.ctl.mu.Lock()
	gotUntil := tr.ctl.st.h3CooldownUntil.UnixNano()
	gotBackoff := tr.ctl.st.h3RescueBackoff
	tr.ctl.mu.Unlock()
	require.False(t, gotUntil != wantUntil || gotBackoff != wantBackoff || !tr.ctl.h3CoolingDown(), "stale h2 recovery cleared the new h3 cooldown: until=%d (want %d), backoff=%v (want %v), cooling=%v", gotUntil, wantUntil, gotBackoff, wantBackoff, tr.ctl.h3CoolingDown())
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

	tr.ctl.markH2Down(errors.New("network switch"))
	gen := tr.ctl.stateSnapshot().h2DownGen
	for range config.HTTP3RescueFailThreshold {
		tr.ctl.observeRescue(gen, false)
	}
	tr.ctl.mu.Lock()
	first := tr.ctl.st.h3RescueBackoff
	firstUntil := tr.ctl.st.h3CooldownUntil.UnixNano()
	tr.ctl.mu.Unlock()
	require.Equal(t, config.HTTP3RescueCooldownBase, first, "first rescue cooldown = %v, want %v", first, config.HTTP3RescueCooldownBase)
	require.Greater(t, firstUntil, time.Now().UnixNano(), "the first rescue failure must arm a future cooldown")

	for range config.HTTP3RescueFailThreshold {
		tr.ctl.observeRescue(gen, false)
	}
	tr.ctl.mu.Lock()
	second := tr.ctl.st.h3RescueBackoff
	tr.ctl.mu.Unlock()
	{
		want := min(first*2, config.HTTP3RescueCooldownMax)
		require.Equal(t, want, second, "second rescue cooldown = %v, want %v", second, want)
	}

	tr.ctl.observeRescue(gen, true)
	tr.ctl.mu.Lock()
	reset := tr.ctl.st.h3RescueBackoff
	tr.ctl.mu.Unlock()
	require.False(t, reset != 0 || tr.ctl.h3CoolingDown() || tr.ctl.stateSnapshot().h3Failures != 0, "rescue success must clear the cooldown: backoff=%v cooling=%v failures=%d", reset, tr.ctl.h3CoolingDown(), tr.ctl.stateSnapshot().h3Failures)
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
		if tr.ctl.stateSnapshot().h3CooldownUntil.UnixNano() == 0 {
			wrongOrder.Store(true)
		}
	}
	tr.ctl.mu.Lock()
	tr.ctl.st.h3RescueBackoff = 5 * time.Millisecond
	tr.ctl.mu.Unlock()

	tr.ctl.markH2Down(errors.New("network switch"))
	gen := tr.ctl.stateSnapshot().h2DownGen
	for range config.HTTP3RescueFailThreshold {
		tr.ctl.observeRescue(gen, false)
	}
	waitFor(t, "h3 liveness recovery", func() bool {
		tr.ctl.mu.Lock()
		defer tr.ctl.mu.Unlock()
		return !h3CoolingDownAt(&tr.ctl.st, time.Now()) && tr.ctl.st.h3RescueBackoff == 0 && secondary.idleClosed.Load() > 0
	})
	require.NotEqualValues(t, 0, secondary.opened.Load(), "the h3 cooldown must be retried by a liveness probe")
	failures := tr.ctl.stateSnapshot().h3Failures
	require.Equal(t, 0, failures, "h3 rescue failures = %d, want cleared by liveness success", failures)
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
	tr.ctl.mu.Lock()
	tr.ctl.st.h3RescueBackoff = 5 * time.Millisecond
	tr.ctl.mu.Unlock()

	tr.ctl.markH2Down(errors.New("network switch"))
	gen := tr.ctl.stateSnapshot().h2DownGen
	for range config.HTTP3RescueFailThreshold {
		tr.ctl.observeRescue(gen, false)
	}
	waitFor(t, "failed liveness probe to recycle h3", func() bool {
		return secondary.idleClosed.Load() > 0
	})
	tr.ctl.mu.Lock()
	backoff := tr.ctl.st.h3RescueBackoff
	tr.ctl.mu.Unlock()
	require.Greater(t, backoff, 10*time.Millisecond, "rescue cooldown after a failed liveness probe = %v, want escalation above the first 10ms cooldown", backoff)
}

// 成对探针确认两条路径同时失败时，下一轮不能等 30 分钟的常态探针：后台轻量探测
// 任一路径成功即触发一轮绕过空闲门控的完整复核。
func TestBothProbeFailureRunsPathHealAndRevalidates(t *testing.T) {
	h := newUpgradeHarness(t)
	h.advertise()
	h.tr.ctl.setTuning(func(c *controller) { c.pathHealBackoff = []time.Duration{10 * time.Millisecond} })
	var calls atomic.Int32
	h.tr.runner.probeFn = func(context.Context, transport.Transport) probeOutcome {
		calls.Add(1)
		return outcomeFailed()
	}
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = time.Now().Add(-time.Second)
	h.tr.ctl.mu.Unlock()
	var wrongOrder atomic.Bool
	h.primary.onCloseIdle = func() {
		h.tr.ctl.mu.Lock()
		defer h.tr.ctl.mu.Unlock()
		if !h.tr.ctl.st.pathDown || h.tr.ctl.st.healProbePending {
			wrongOrder.Store(true)
		}
	}

	h.tr.ctl.upgradeTick(time.Now())
	waitFor(t, "path heal and revalidation request", func() bool {
		h.tr.ctl.mu.Lock()
		defer h.tr.ctl.mu.Unlock()
		return !h.tr.ctl.st.probeInFlight && !h.tr.ctl.st.pathDown &&
			h.tr.ctl.st.healProbePending && !h.tr.ctl.st.pathHealRunning
	})
	{
		got := calls.Load()
		require.EqualValues(t, 2, got, "quality probe calls = %d, want one paired probe (2 path calls)", got)
	}
	require.False(t, h.primary.idleClosed.Load() == 0 || h.secondary.idleClosed.Load() == 0, "path recovery must recycle idle connections on both transports")
	h.tr.ctl.mu.Lock()
	attempt := h.tr.ctl.st.pathHealAttempt
	h.tr.ctl.mu.Unlock()
	require.Equal(t, 0, attempt, "path heal attempt = %d, want reset after recovery", attempt)
	require.False(t, wrongOrder.Load(), "path heal published recovery before recycling idle connections")

	// h3 修复前可能被海量流占用；恢复后的复核必须由 heal 标记豁免空闲门控。
	h.primary.stats.ActiveStreams = config.H3UpgradeIdleMaxStreams + 1
	now := time.Now()
	st := h.tr.ctl.stateSnapshot()
	en := h.tr.ctl.observe(now)
	gate := probeLaunchGateOf(&st, h.tr.ctl, en, false)
	require.False(t, !gate.ready || !gate.healForce || !gate.bypassIdle, "heal probe gate = %+v, want a ready probe bypassing the idle gate", gate)
}

// 明确归因到 h3 的探针失败必须先回收 h3 空闲连接，下一次探针才会使用新连接，
// 而不是反复验证旧网络上的同一条 QUIC 连接。
func TestH3ProbeFailureRecyclesIdleConnection(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startRepairTrial(t, time.Now())
	var calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(20<<10, 60*time.Millisecond)
		}
		return outcomeFailed()
	}
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = time.Now().Add(-time.Second)
	h.tr.ctl.mu.Unlock()
	before := h.secondary.idleClosed.Load()

	h.tr.ctl.upgradeTick(time.Now())
	waitFor(t, "h3 probe failure to recycle idle connections", func() bool {
		h.tr.ctl.mu.Lock()
		inFlight := h.tr.ctl.st.probeInFlight
		h.tr.ctl.mu.Unlock()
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

	tr.ctl.markH2Down(errors.New("network switch"))
	tr.ctl.updateState(func(s *state) { s.h3RescueBackoff = 2500 * time.Millisecond })
	_ = tr.ctl.armH3RescueCooldown(time.Now())
	// 先确认长冷却已排期但尚未到点。
	time.Sleep(30 * time.Millisecond)
	require.EqualValues(t, 0, secondary.opened.Load(), "liveness probe must wait for the armed cooldown")

	tr.ctl.clearH3RescueState()
	tr.ctl.updateState(func(s *state) { s.h3RescueBackoff = 5 * time.Millisecond })
	_ = tr.ctl.armH3RescueCooldown(time.Now())
	waitForWithin(t, 500*time.Millisecond, "rearmed h3 cooldown to be probed", func() bool {
		tr.ctl.mu.Lock()
		defer tr.ctl.mu.Unlock()
		return secondary.opened.Load() > 0 && !h3CoolingDownAt(&tr.ctl.st, time.Now()) && tr.ctl.st.h3RescueBackoff == 0
	})
}

// 路径存活循环睡在旧的长退避上时，新一轮双失败必须唤醒它并按新尝试次数重新计算退避，
// 不能等旧 timer 到期才探测。
func TestPathHealWakesOnNewAttempt(t *testing.T) {
	h := newUpgradeHarness(t)
	h.tr.ctl.setTuning(func(c *controller) { c.pathHealBackoff = []time.Duration{10 * time.Millisecond, 5 * time.Second} })
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.pathHealAttempt = 2
	h.tr.ctl.st.pathDown = true
	h.tr.ctl.mu.Unlock()
	h.tr.ctl.startPathHeal()
	time.Sleep(30 * time.Millisecond)
	require.EqualValues(t, 0, h.primary.idleClosed.Load()+h.secondary.idleClosed.Load(), "long backoff attempt must not probe yet")

	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.pathHealAttempt = 1
	h.tr.ctl.st.pathEpoch++
	h.tr.ctl.mu.Unlock()
	h.tr.ctl.startPathHeal()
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
	tr.ctl.setTuning(func(c *controller) { c.pathHealBackoff = []time.Duration{5 * time.Millisecond} })
	tr.ctl.mu.Lock()
	tr.ctl.st.pathDown = true
	tr.ctl.st.pathHealAttempt = 1
	tr.ctl.mu.Unlock()
	tr.ctl.startPathHeal()
	waitFor(t, "path heal liveness probe", func() bool { return primary.opened.Load() > 0 })

	tr.ctl.markH2Down(errors.New("network switch"))
	tr.ctl.updateState(func(s *state) { s.h3RescueBackoff = 2 * time.Second })
	_ = tr.ctl.armH3RescueCooldown(time.Now())
	tr.ctl.mu.Lock()
	wantUntil := tr.ctl.st.h3CooldownUntil.UnixNano()
	wantBackoff := tr.ctl.st.h3RescueBackoff
	tr.ctl.mu.Unlock()
	close(block)

	waitFor(t, "stale path heal to finish", func() bool { return !tr.ctl.stateSnapshot().pathHealRunning })
	tr.ctl.mu.Lock()
	gotUntil := tr.ctl.st.h3CooldownUntil.UnixNano()
	gotBackoff := tr.ctl.st.h3RescueBackoff
	tr.ctl.mu.Unlock()
	require.False(t, gotUntil != wantUntil || gotBackoff != wantBackoff || !tr.ctl.h3CoolingDown(), "stale path heal cleared the new h3 cooldown: until=%d (want %d), backoff=%v (want %v), cooling=%v", gotUntil, wantUntil, gotBackoff, wantBackoff, tr.ctl.h3CoolingDown())
}
