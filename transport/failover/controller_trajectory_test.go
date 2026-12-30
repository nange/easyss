package failover

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport/diag"
	"github.com/stretchr/testify/require"
)

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) NewTimer(d time.Duration) timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{c: c, ch: make(chan time.Time, 1), deadline: c.now.Add(d), active: true}
	c.timers = append(c.timers, t)
	return t
}

// Advance 推进假时钟并触发所有到期定时器；调用方随后用 synctest.Wait 等控制器处理完。
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	now := c.now
	var due []*fakeTimer
	for _, t := range c.timers {
		if t.active && !t.deadline.After(now) {
			t.active = false
			due = append(due, t)
		}
	}
	c.mu.Unlock()
	for _, t := range due {
		select {
		case t.ch <- now:
		default:
		}
	}
}

type fakeTimer struct {
	c        *fakeClock
	ch       chan time.Time
	deadline time.Time
	active   bool
}

func (t *fakeTimer) C() <-chan time.Time { return t.ch }

func (t *fakeTimer) Stop() {
	t.c.mu.Lock()
	t.active = false
	t.c.mu.Unlock()
}

func (t *fakeTimer) Reset(d time.Duration) {
	t.c.mu.Lock()
	select {
	case <-t.ch:
	default:
	}
	t.deadline = t.c.now.Add(d)
	t.active = true
	t.c.mu.Unlock()
}

type probeCall struct {
	task   probeTask
	result chan probeResult
}

type livenessCall struct {
	task   livenessTask
	result chan livenessResult
}

type idleCall struct {
	scope   idleScope
	release chan struct{}
}

type scriptedRunner struct {
	mu       sync.Mutex
	idle     string
	probes   chan probeCall
	liveness chan livenessCall
	idles    chan idleCall

	activeProbes    atomic.Int32
	maxActiveProbes atomic.Int32
	probeStarts     atomic.Int32
	idleReads       atomic.Int32
	canceledTasks   atomic.Int32
}

func newScriptedRunner() *scriptedRunner {
	return &scriptedRunner{
		probes:   make(chan probeCall, 64),
		liveness: make(chan livenessCall, 64),
		idles:    make(chan idleCall, 64),
	}
}

func (r *scriptedRunner) setIdle(reason string) {
	r.mu.Lock()
	r.idle = reason
	r.mu.Unlock()
}

func (r *scriptedRunner) IdleBlock() string {
	r.idleReads.Add(1)
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.idle
}

func (r *scriptedRunner) RunProbe(ctx context.Context, task probeTask) probeResult {
	n := r.activeProbes.Add(1)
	for {
		m := r.maxActiveProbes.Load()
		if n <= m || r.maxActiveProbes.CompareAndSwap(m, n) {
			break
		}
	}
	defer r.activeProbes.Add(-1)
	r.probeStarts.Add(1)
	res := make(chan probeResult, 1)
	r.probes <- probeCall{task: task, result: res}
	select {
	case out := <-res:
		return out
	case <-ctx.Done():
		r.canceledTasks.Add(1)
		return probeResult{}
	}
}

func (r *scriptedRunner) RunLiveness(ctx context.Context, task livenessTask) livenessResult {
	res := make(chan livenessResult, 1)
	r.liveness <- livenessCall{task: task, result: res}
	select {
	case out := <-res:
		return out
	case <-ctx.Done():
		r.canceledTasks.Add(1)
		return livenessResult{}
	}
}

func (r *scriptedRunner) CloseIdle(ctx context.Context, scope idleScope) {
	call := idleCall{scope: scope, release: make(chan struct{})}
	r.idles <- call
	select {
	case <-call.release:
	case <-ctx.Done():
		r.canceledTasks.Add(1)
	}
}

type trajectory struct {
	t      *testing.T
	clock  *fakeClock
	runner *scriptedRunner
	ctl    *controller
	altSvc *AltSvc
	start  time.Time
}

func newTrajectory(t *testing.T, configure func(*controller)) *trajectory {
	t.Helper()
	start := time.Now()
	clock := newFakeClock(start)
	runner := newScriptedRunner()
	altSvc := NewAltSvc(443)
	altSvc.now = clock.Now
	ctl := newController(controllerConfig{
		probeEndpoint:     "/v3/probe",
		probeToken:        "token",
		probeBackoff:      []time.Duration{10 * time.Second, 20 * time.Second},
		altSvc:            altSvc,
		canBuildSecondary: true,
	}, clock, runner, config.H3UpgradeCheckInterval)
	if configure != nil {
		configure(ctl)
	}
	ctl.start()
	return &trajectory{t: t, clock: clock, runner: runner, ctl: ctl, altSvc: altSvc, start: start}
}

func (tr *trajectory) advertise() {
	tr.altSvc.Observe(altSvcResponse(`h3=":443"; ma=3600`))
}

func (tr *trajectory) advance(d time.Duration) {
	// 先等管理循环停在定时器上，再推进假时钟：保证等待时长按推进前的 now 计算。
	synctest.Wait()
	tr.clock.Advance(d)
	synctest.Wait()
}

func (tr *trajectory) expectProbe() probeCall {
	tr.t.Helper()
	select {
	case call := <-tr.runner.probes:
		return call
	default:
		tr.t.Fatal("expected a quality probe to be launched")
		return probeCall{}
	}
}

func (tr *trajectory) expectNoProbe() {
	tr.t.Helper()
	select {
	case call := <-tr.runner.probes:
		tr.t.Fatalf("unexpected quality probe round %d", call.task.round)
	default:
	}
}

func (tr *trajectory) finishProbe(call probeCall, h2, h3 probeOutcome) {
	tr.t.Helper()
	call.result <- probeResult{h2: h2, h3: h3}
	synctest.Wait()
}

func (tr *trajectory) expectLiveness() livenessCall {
	tr.t.Helper()
	select {
	case call := <-tr.runner.liveness:
		return call
	default:
		tr.t.Fatal("expected a liveness task to be launched")
		return livenessCall{}
	}
}

func (tr *trajectory) expectNoLiveness() {
	tr.t.Helper()
	select {
	case call := <-tr.runner.liveness:
		tr.t.Fatalf("unexpected liveness task %v", call.task.kind)
	default:
	}
}

func (tr *trajectory) finishLiveness(call livenessCall, res livenessResult) {
	tr.t.Helper()
	call.result <- res
	synctest.Wait()
}

func (tr *trajectory) expectIdle() idleCall {
	tr.t.Helper()
	select {
	case call := <-tr.runner.idles:
		return call
	default:
		tr.t.Fatal("expected an idle-connection cleanup")
		return idleCall{}
	}
}

func (tr *trajectory) snapshot() (state, diag.H3State, *diag.H3UpgradeStats) {
	now := tr.clock.Now()
	en := tr.ctl.observeFull(now)
	tr.ctl.mu.Lock()
	st := tr.ctl.st
	tr.ctl.mu.Unlock()
	return st, h3StateOf(&st, tr.ctl, now, true), upgradeStatsOf(&st, tr.ctl, en, now)
}

// 慢 h2、健康 h3 的完整策略轨迹：首轮探针进入修复型 trial，下一轮探针确认升级；
// 升级后不再排期周期复核。
func TestTrajectoryRepairTrialUpgradeThenNoPeriodicReview(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, func(c *controller) {
			c.reviewInterval = 20 * time.Second
		})
		defer tr.ctl.close()
		tr.advertise()

		slowH2 := outcomeOK(20<<10, 60*time.Millisecond)
		healthyH3 := outcomeOK(400<<10, 80*time.Millisecond)

		// 启动首轮探针：t0+5s 的 tick 发起，绕过空闲门控。
		tr.advance(5 * time.Second)
		call := tr.expectProbe()
		require.Equal(t, uint64(1), call.task.round)
		require.True(t, call.task.bypassIdle, "startup probe must bypass the idle gate")
		require.EqualValues(t, 1, tr.runner.activeProbes.Load(), "probe must be in flight")
		tr.finishProbe(call, slowH2, healthyH3)

		st, h3State, up := tr.snapshot()
		require.Equal(t, upgradeTrial, st.upgrade, "phase = %v, want trial", st.upgrade)
		require.Equal(t, reasonRepair, st.upgradeReason, "trial reason = %v, want repair", st.upgradeReason)
		require.True(t, st.nextProbeAt.Equal(tr.start.Add(20*time.Second)), "trial probe due = %v, want start+20s", st.nextProbeAt)
		require.Equal(t, diag.H3StateTrial, h3State)
		require.Equal(t, "trial", up.Phase)
		dec := tr.ctl.Route()
		require.Equal(t, routeSecondary, dec.target, "repair trial routes all new streams to h3")
		require.False(t, dec.rescue)

		// trial 探针间隔 15s：t0+10s、t0+15s 的 tick 都不应发起新探针。
		tr.advance(5 * time.Second)
		tr.expectNoProbe()
		tr.advance(5 * time.Second)
		tr.expectNoProbe()

		// t0+20s 发起确认轮，一轮达标立即晋升 upgraded。
		tr.advance(5 * time.Second)
		call = tr.expectProbe()
		require.Equal(t, uint64(2), call.task.round)
		require.True(t, call.task.bypassIdle, "trial confirmation probe bypasses the idle gate")
		tr.finishProbe(call, slowH2, healthyH3)
		st, h3State, up = tr.snapshot()
		require.Equal(t, upgradeUpgraded, st.upgrade, "phase = %v, want upgraded", st.upgrade)
		require.True(t, st.nextProbeAt.IsZero(), "upgraded must not schedule a periodic review probe")
		require.Equal(t, diag.H3StateUpgraded, h3State)
		require.Equal(t, "upgraded", up.Phase)
		require.Equal(t, "repair", up.Reason)
		require.Equal(t, routeSecondary, tr.ctl.Route().target)

		// 升级后即使 h2 恢复，也不再主动排期复核；新流继续走 h3。
		tr.advance(20 * time.Second)
		tr.expectNoProbe()
		tr.advance(20 * time.Second)
		tr.expectNoProbe()
		st, h3State, up = tr.snapshot()
		require.Equal(t, upgradeUpgraded, st.upgrade, "phase = %v, want upgraded", st.upgrade)
		require.Equal(t, diag.H3StateUpgraded, h3State)
		require.Equal(t, "upgraded", up.Phase)
		require.Equal(t, routeSecondary, tr.ctl.Route().target, "upgraded phase keeps routing new streams to h3")
		require.Equal(t, int32(1), tr.runner.maxActiveProbes.Load(), "at most one quality probe may be in flight")
	})
}

// 诊断里的 probe_mode 必须与实际发起形态同源：off 常态排期显示 h2 优先，到点发起的也是 probeH2First。
func TestTrajectoryOffPeriodicProbeModeMatchesLaunch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, func(c *controller) {
			c.st.startupProbePending = false
			c.st.h3Seen = true
			c.st.nextProbeAt = c.st.nextTick.Add(15 * time.Second)
		})
		defer tr.ctl.close()
		tr.advertise()

		_, _, up := tr.snapshot()
		require.NotNil(t, up.NextProbeAt, "periodic schedule missing: %+v", up)
		require.Equal(t, "h2_then_h3_if_degraded", up.ProbeMode, "probe mode = %q, want h2_then_h3_if_degraded", up.ProbeMode)

		tr.advance(20 * time.Second)
		call := tr.expectProbe()
		require.Equal(t, probeH2First, call.task.mode, "launched probe mode = %v, want probeH2First", call.task.mode)
		require.False(t, call.task.bypassIdle, "off periodic probe must stay idle-gated")
		tr.finishProbe(call, outcomeOK(1<<20, 60*time.Millisecond), outcomeOK(1<<20, 60*time.Millisecond))
	})
}

// h3 连续两次探针失败后同时进入探针冷却与短退避重试：排期仍在，但这轮 h3 不允许探测，只能报 h2_only。
func TestTrajectoryProbeModeDuringH3ProbeCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, func(c *controller) {
			c.st.startupProbePending = false
			c.st.h3Seen = true
		})
		defer tr.ctl.close()
		tr.advertise()

		tr.advance(5 * time.Second)
		call := tr.expectProbe()
		require.Equal(t, probeH2First, call.task.mode, "periodic off probe mode = %v, want probeH2First", call.task.mode)
		tr.finishProbe(call,
			outcomeOK(20<<10, 60*time.Millisecond),
			outcomeFailed())

		_, _, up := tr.snapshot()
		require.Equal(t, "h2_h3_paired", up.ProbeMode, "probe mode after first h3 failure = %q, want h2_h3_paired", up.ProbeMode)

		tr.advance(30 * time.Second)
		call = tr.expectProbe()
		require.Equal(t, probeBoth, call.task.mode, "retry probe mode = %v, want probeBoth", call.task.mode)
		tr.finishProbe(call,
			outcomeOK(1<<20, 60*time.Millisecond),
			outcomeFailed())

		st, _, up := tr.snapshot()
		require.False(t, st.h3ProbeCooldownUntil.IsZero(), "h3 probe cooldown must be armed after two failures")
		require.True(t, st.h3RetryPending, "h3 retry must stay pending until the next launch tick")
		require.NotNil(t, up.NextProbeAt, "retry schedule must still be visible: %+v", up)
		require.Equal(t, "h2_only", up.ProbeMode, "probe mode during h3 probe cooldown = %q, want h2_only", up.ProbeMode)
	})
}

// 机会型 trial 的 canary 计数属于控制器状态：1/4 新流交给 h3，其余留在 h2。
func TestTrajectoryOpportunityCanaryRoutesInController(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.advertise()

		tr.advance(5 * time.Second)
		call := tr.expectProbe()
		tr.finishProbe(call,
			outcomeOK(1<<20, 60*time.Millisecond),
			outcomeOK(2<<20, 60*time.Millisecond))
		st, _, _ := tr.snapshot()
		require.Equal(t, upgradeTrial, st.upgrade)
		require.Equal(t, reasonOpportunity, st.upgradeReason)

		var targets []routeTarget
		for range 8 {
			targets = append(targets, tr.ctl.Route().target)
		}
		require.Equal(t, []routeTarget{
			routePrimary, routePrimary, routePrimary, routeSecondary,
			routePrimary, routePrimary, routePrimary, routeSecondary,
		}, targets, "opportunity canary must send every fourth new stream to h3")
		st, _, _ = tr.snapshot()
		require.Equal(t, uint64(8), st.canaryCounter)
	})
}

// h2 恢复必须先清理再发布：清理完成前路由保持 h3 救援，完成后才切回 h2，
// 并在下一次 tick 发起一轮绕过空闲门控的复核探针。
func TestTrajectoryH2RecoveryWaitsForCleanupBeforePublishing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.advertise()
		tr.runner.setIdle("client busy: upload above 64 KiB/s")

		tr.ctl.reportH2Failure(routeStamp{h2Gen: 0}, errors.New("h2 failed"))
		synctest.Wait()
		require.Equal(t, routeSecondary, tr.ctl.Route().target, "h2 down routes to h3 rescue")
		require.True(t, tr.ctl.Route().rescue)

		// 首次恢复探测在判死后的退避到期时才发起。
		tr.advance(9 * time.Second)
		tr.expectNoLiveness()
		tr.advance(time.Second)
		call := tr.expectLiveness()
		require.Equal(t, livenessH2, call.task.kind)
		require.Equal(t, uint64(1), call.task.gen)

		tr.finishLiveness(call, livenessResult{ok: true})
		idle := tr.expectIdle()
		require.Equal(t, idleScope{primary: true, secondary: true}, idle.scope, "h2 recovery cleans both idle pools")

		st, h3State, _ := tr.snapshot()
		require.True(t, st.h2Down, "recovery must not be published before cleanup finishes")
		require.NotNil(t, st.cleaning[recoveryH2], "h2 recovery must be in cleaning state")
		require.Equal(t, diag.H3StateActive, h3State)
		dec := tr.ctl.Route()
		require.Equal(t, routeSecondary, dec.target, "new streams must stay on h3 until cleanup finishes")
		require.True(t, dec.rescue)

		close(idle.release)
		synctest.Wait()
		st, h3State, _ = tr.snapshot()
		require.False(t, st.h2Down, "recovery publishes only after cleanupFinished")
		require.Nil(t, st.cleaning[recoveryH2])
		require.True(t, st.healProbePending, "h2 recovery must request one forced review probe")
		require.True(t, st.nextProbeAt.IsZero())
		require.True(t, st.quality.h2.probe.at.IsZero(), "old h2 probe evidence must be cleared")
		require.Equal(t, routePrimary, tr.ctl.Route().target)
		require.Equal(t, diag.H3StateStandby, h3State)

		// 下一次 tick 的复核探针绕过空闲门控（runner 一直报告 busy）。
		tr.advance(5 * time.Second)
		probe := tr.expectProbe()
		require.True(t, probe.task.bypassIdle, "heal review probe must bypass the idle gate")
		tr.finishProbe(probe, outcomeOK(1<<20, 60*time.Millisecond), outcomeOK(2<<20, 60*time.Millisecond))
		st, _, _ = tr.snapshot()
		require.False(t, st.healProbePending, "heal force is consumed on launch")
	})
}

// 清理期间出现新的故障（新 h2 代 + h3 冷却）时，旧的清理完成事件不能发布恢复或清掉新冷却。
func TestTrajectoryStaleH2CleanupDoesNotClearNewFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.advertise()

		tr.ctl.reportH2Failure(routeStamp{h2Gen: 0}, errors.New("first outage"))
		synctest.Wait()
		tr.advance(10 * time.Second)
		call := tr.expectLiveness()
		require.Equal(t, livenessH2, call.task.kind)
		tr.finishLiveness(call, livenessResult{ok: true})
		idle := tr.expectIdle()

		// 清理仍在进行：制造一个新的 h2 故障代，并让 h3 救援失败触发新冷却。
		tr.ctl.updateState(func(s *state) {
			s.h2Down = false
			s.h3RescueBackoff = time.Hour
		})
		tr.ctl.reportH2Failure(routeStamp{h2Gen: 1}, errors.New("second outage"))
		synctest.Wait()
		snap, _, _ := tr.snapshot()
		gen := snap.h2DownGen
		require.Equal(t, uint64(2), gen)
		tr.ctl.observeRescue(gen, false)
		tr.ctl.observeRescue(gen, false)
		synctest.Wait()
		before, _, _ := tr.snapshot()
		require.True(t, h3CoolingDownAt(&before, tr.clock.Now()), "new rescue failures must arm a fresh h3 cooldown")
		wantCooldown := before.h3CooldownUntil

		close(idle.release)
		synctest.Wait()
		after, _, _ := tr.snapshot()
		require.True(t, after.h2Down, "stale cleanup completion must not publish recovery over a new outage")
		require.Nil(t, after.cleaning[recoveryH2])
		require.True(t, after.h3CooldownUntil.Equal(wantCooldown), "stale cleanup must not clear the new h3 cooldown")
		require.Equal(t, config.HTTP3RescueCooldownMax, after.h3RescueBackoff)
		dec := tr.ctl.Route()
		require.ErrorIs(t, dec.err, errH2Unavailable, "h2 down with fresh h3 cooldown must surface errH2Unavailable")

		// h3 冷却上限 10s：先消费这次 h3 救援存活探测，再验证新代 h2 恢复探测从清理完成
		// 时刻按下一档退避（20s）起算，而不是沿用旧代的锚点。
		tr.advance(10 * time.Second)
		h3Call := tr.expectLiveness()
		require.Equal(t, livenessH3, h3Call.task.kind)
		tr.finishLiveness(h3Call, livenessResult{ok: true})
		h3Idle := tr.expectIdle()
		close(h3Idle.release)
		synctest.Wait()
		tr.advance(9 * time.Second)
		tr.expectNoLiveness()
		tr.advance(time.Second)
		next := tr.expectLiveness()
		require.Equal(t, livenessH2, next.task.kind)
		require.Equal(t, gen, next.task.gen)
	})
}

// h3 救援存活探测成功也要等旧空闲连接清理完成才清冷却；清理期间再次触发冷却时旧完成事件被丢弃。
func TestTrajectoryH3RecoveryPublishesAfterCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// 把 h2 恢复探测推远，确保这里观察到的存活任务只来自 h3 救援冷却。
		tr := newTrajectory(t, func(c *controller) {
			c.cfg.probeBackoff = []time.Duration{time.Hour}
		})
		defer tr.ctl.close()
		tr.ctl.reportH2Failure(routeStamp{h2Gen: 0}, errors.New("h2 failed"))
		synctest.Wait()
		snap, _, _ := tr.snapshot()
		gen := snap.h2DownGen
		tr.ctl.observeRescue(gen, false)
		tr.ctl.observeRescue(gen, false)
		synctest.Wait()
		st, _, _ := tr.snapshot()
		require.Equal(t, config.HTTP3RescueCooldownBase, st.h3RescueBackoff)
		require.ErrorIs(t, tr.ctl.Route().err, errH2Unavailable, "cooling h3 must not be selected for rescue")

		tr.advance(4 * time.Second)
		tr.expectNoLiveness()
		tr.advance(time.Second)
		call := tr.expectLiveness()
		require.Equal(t, livenessH3, call.task.kind)
		tr.finishLiveness(call, livenessResult{ok: true})
		idle := tr.expectIdle()
		require.Equal(t, idleScope{secondary: true}, idle.scope, "h3 rescue cleanup only closes h3 idle connections")

		during, _, _ := tr.snapshot()
		require.NotZero(t, during.h3RescueBackoff, "cooldown state must remain until cleanup finishes")
		require.Equal(t, call.task.epoch, during.h3RescueEpoch)

		// 清理期间真实救援流再次失败到阈值：新的冷却/代次必须保留，旧清理结果不能清掉它。
		tr.ctl.observeRescue(gen, false)
		tr.ctl.observeRescue(gen, false)
		synctest.Wait()
		armed, _, _ := tr.snapshot()
		require.Equal(t, 2*config.HTTP3RescueCooldownBase, armed.h3RescueBackoff)
		require.True(t, h3CoolingDownAt(&armed, tr.clock.Now()))

		close(idle.release)
		synctest.Wait()
		after, _, _ := tr.snapshot()
		require.Equal(t, armed.h3CooldownUntil, after.h3CooldownUntil, "stale h3 cleanup must not clear the new cooldown")
		require.Equal(t, armed.h3RescueBackoff, after.h3RescueBackoff)
		require.False(t, after.recoveringH3)

		// 新冷却到期后重新探测，清理完成才真正清掉冷却并恢复 h3 救援可用性。
		tr.advance(10 * time.Second)
		next := tr.expectLiveness()
		require.Equal(t, livenessH3, next.task.kind)
		tr.finishLiveness(next, livenessResult{ok: true})
		idle = tr.expectIdle()
		close(idle.release)
		synctest.Wait()
		final, _, _ := tr.snapshot()
		require.Zero(t, final.h3RescueBackoff)
		require.True(t, final.h3CooldownUntil.IsZero())
		dec := tr.ctl.Route()
		require.NoError(t, dec.err)
		require.Equal(t, routeSecondary, dec.target)
		require.True(t, dec.rescue)
	})
}

// h3 救援冷却封顶 10s：连续失败多轮后，下一次 h3 存活探测仍必须在 10s 内到期。
func TestTrajectoryH3RescueCooldownCapsAtTenSeconds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, func(c *controller) {
			c.cfg.probeBackoff = []time.Duration{time.Hour}
		})
		defer tr.ctl.close()
		tr.ctl.reportH2Failure(routeStamp{h2Gen: 0}, errors.New("h2 failed"))
		synctest.Wait()
		snap, _, _ := tr.snapshot()
		gen := snap.h2DownGen

		for range 5 {
			tr.ctl.observeRescue(gen, false)
			tr.ctl.observeRescue(gen, false)
			synctest.Wait()
		}
		st, _, _ := tr.snapshot()
		require.Equal(t, config.HTTP3RescueCooldownMax, st.h3RescueBackoff)

		tr.advance(9 * time.Second)
		tr.expectNoLiveness()
		tr.advance(time.Second)
		call := tr.expectLiveness()
		require.Equal(t, livenessH3, call.task.kind)
	})
}

// h3 救援恢复的存活探测在飞与清理未完成期间，新流都不得被路由到 h3；真实救援流的成功
// 只能使恢复结果等清理完成，不能取消清理任务或提前清掉冷却状态。
func TestTrajectoryH3RecoveryBlocksRoutingAndSuccessKeepsCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, func(c *controller) {
			c.cfg.probeBackoff = []time.Duration{time.Hour}
		})
		defer tr.ctl.close()
		tr.ctl.reportH2Failure(routeStamp{h2Gen: 0}, errors.New("h2 failed"))
		synctest.Wait()
		snap, _, _ := tr.snapshot()
		gen := snap.h2DownGen
		tr.ctl.observeRescue(gen, false)
		tr.ctl.observeRescue(gen, false)
		synctest.Wait()

		tr.advance(5 * time.Second)
		call := tr.expectLiveness()
		require.Equal(t, livenessH3, call.task.kind)
		st, h3State, _ := tr.snapshot()
		require.True(t, st.recoveringH3, "h3 liveness probe must be in flight")
		require.Equal(t, diag.H3StateCooling, h3State, "h3 probe in flight must keep the cooling state")
		require.ErrorIs(t, tr.ctl.Route().err, errH2Unavailable, "h3 rescue must be unavailable while its liveness probe is in flight")
		require.True(t, tr.ctl.rescueSkipped())

		tr.finishLiveness(call, livenessResult{ok: true})
		idle := tr.expectIdle()
		require.Equal(t, idleScope{secondary: true}, idle.scope)
		st, h3State, _ = tr.snapshot()
		require.NotNil(t, st.cleaning[recoveryH3])
		require.Equal(t, diag.H3StateCooling, h3State, "h3 cleanup must keep the cooling state")
		require.ErrorIs(t, tr.ctl.Route().err, errH2Unavailable, "h3 rescue must stay unavailable until cleanup finishes")
		require.True(t, tr.ctl.rescueSkipped())

		// 清理期间真实救援流成功：不得取消清理，也不得提前清掉冷却/发布恢复。
		tr.ctl.observeRescue(gen, true)
		synctest.Wait()
		require.Zero(t, tr.runner.canceledTasks.Load(), "success must not cancel the cleanup task")
		st, h3State, _ = tr.snapshot()
		require.NotNil(t, st.cleaning[recoveryH3], "cleanup task must remain pending")
		require.True(t, st.recoveringH3)
		require.False(t, st.h3CooldownUntil.IsZero(), "cooldown state must stay until cleanup finishes")
		require.Equal(t, diag.H3StateCooling, h3State)
		require.ErrorIs(t, tr.ctl.Route().err, errH2Unavailable)

		close(idle.release)
		synctest.Wait()
		st, h3State, _ = tr.snapshot()
		require.Nil(t, st.cleaning[recoveryH3])
		require.False(t, st.recoveringH3)
		require.True(t, st.h3CooldownUntil.IsZero())
		require.Equal(t, diag.H3StateActive, h3State)
		dec := tr.ctl.Route()
		require.NoError(t, dec.err)
		require.Equal(t, routeSecondary, dec.target)
		require.True(t, dec.rescue)
	})
}

// h3 存活探测仍在飞时真实救援流成功：改为直接进入清理阶段，清理完成前仍不得路由到 h3。
func TestTrajectoryH3RescueSuccessDuringLivenessStartsCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, func(c *controller) {
			c.cfg.probeBackoff = []time.Duration{time.Hour}
		})
		defer tr.ctl.close()
		tr.ctl.reportH2Failure(routeStamp{h2Gen: 0}, errors.New("h2 failed"))
		synctest.Wait()
		snap, _, _ := tr.snapshot()
		gen := snap.h2DownGen
		tr.ctl.observeRescue(gen, false)
		tr.ctl.observeRescue(gen, false)
		synctest.Wait()

		tr.advance(5 * time.Second)
		liveness := tr.expectLiveness()
		require.Equal(t, livenessH3, liveness.task.kind)

		tr.ctl.observeRescue(gen, true)
		synctest.Wait()
		idle := tr.expectIdle()
		require.Equal(t, idleScope{secondary: true}, idle.scope)
		require.Equal(t, int32(1), tr.runner.canceledTasks.Load(), "in-flight liveness probe must be cancelled in favor of cleanup")
		during, h3State, _ := tr.snapshot()
		require.NotNil(t, during.cleaning[recoveryH3])
		require.Equal(t, diag.H3StateCooling, h3State)
		require.ErrorIs(t, tr.ctl.Route().err, errH2Unavailable)

		close(idle.release)
		synctest.Wait()
		final, h3State, _ := tr.snapshot()
		require.Nil(t, final.cleaning[recoveryH3])
		require.False(t, final.recoveringH3)
		require.True(t, final.h3CooldownUntil.IsZero())
		require.Equal(t, diag.H3StateActive, h3State)
	})
}

// 路径自愈成功先回收两条传输的空闲连接再发布；清理期间的新一轮双失败使旧完成事件失效，
// 恢复失败后按当前尝试序号重新排期。
func TestTrajectoryPathHealCleanupAndStaleCompletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, func(c *controller) {
			c.pathHealBackoff = []time.Duration{5 * time.Second, 10 * time.Second}
		})
		defer tr.ctl.close()
		tr.advertise()

		tr.advance(5 * time.Second)
		probe := tr.expectProbe()
		tr.finishProbe(probe, outcomeFailed(), outcomeFailed())
		st, _, _ := tr.snapshot()
		require.True(t, st.pathDown)
		require.Equal(t, 1, st.pathHealAttempt)

		tr.advance(5 * time.Second)
		call := tr.expectLiveness()
		require.Equal(t, livenessPath, call.task.kind)
		require.Equal(t, uint64(1), call.task.epoch)
		tr.finishLiveness(call, livenessResult{h2OK: true})
		idle := tr.expectIdle()
		require.Equal(t, idleScope{primary: true, secondary: true}, idle.scope)

		during, _, _ := tr.snapshot()
		require.True(t, during.pathDown, "path-down state must remain until cleanup finishes")
		require.False(t, during.healProbePending)

		// 清理期间又一轮双失败：换代并使旧清理结果失效，同时不提前发布恢复。
		tr.ctl.injectProbeAt(tr.clock.Now(), outcomeFailed(), outcomeFailed(), false,
			probeRoundLaunch{phase: upgradeOff, epoch: during.upgradeEpoch})
		synctest.Wait()
		stale, _, _ := tr.snapshot()
		require.True(t, stale.pathDown)
		require.Equal(t, during.pathEpoch+1, stale.pathEpoch)
		require.Equal(t, 2, stale.pathHealAttempt)

		close(idle.release)
		synctest.Wait()
		after, _, _ := tr.snapshot()
		require.True(t, after.pathDown, "stale path cleanup must not publish recovery")
		require.False(t, after.healProbePending)
		require.False(t, after.pathHealRunning)
		require.True(t, after.pathHealDueAt.Equal(tr.clock.Now().Add(10*time.Second)), "retry must use the current attempt's backoff, got %v", after.pathHealDueAt)

		tr.advance(9 * time.Second)
		tr.expectNoLiveness()
		tr.advance(time.Second)
		next := tr.expectLiveness()
		require.Equal(t, livenessPath, next.task.kind)
		require.Equal(t, after.pathEpoch, next.task.epoch)
		tr.finishLiveness(next, livenessResult{h2OK: true})
		idle = tr.expectIdle()
		close(idle.release)
		synctest.Wait()
		final, _, _ := tr.snapshot()
		require.False(t, final.pathDown)
		require.True(t, final.healProbePending)
		require.True(t, final.nextProbeAt.IsZero())
		require.Equal(t, 0, final.pathHealAttempt)
	})
}

// 路径自愈清理期间收到成功的质量探针：不能清 pathDown、不能取消清理；恢复等清理完成后
// 才发布，并保留“恢复后必须强制复核”的 healProbePending。
func TestTrajectoryPathHealSuccessProbeWaitsForCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, func(c *controller) {
			c.pathHealBackoff = []time.Duration{5 * time.Second, 10 * time.Second}
		})
		defer tr.ctl.close()
		tr.advertise()

		tr.advance(5 * time.Second)
		probe := tr.expectProbe()
		tr.finishProbe(probe, outcomeFailed(), outcomeFailed())
		tr.advance(5 * time.Second)
		call := tr.expectLiveness()
		tr.finishLiveness(call, livenessResult{h2OK: true})
		idle := tr.expectIdle()
		require.Equal(t, idleScope{primary: true, secondary: true}, idle.scope)

		during, _, _ := tr.snapshot()
		require.True(t, during.pathDown)
		require.NotNil(t, during.cleaning[recoveryPath])
		require.True(t, during.pathHealRunning)

		tr.ctl.injectProbeAt(tr.clock.Now(),
			outcomeOK(100<<10, 60*time.Millisecond), outcomeOK(100<<10, 60*time.Millisecond), false,
			probeRoundLaunch{phase: upgradeOff, epoch: during.upgradeEpoch})
		synctest.Wait()
		mid, _, _ := tr.snapshot()
		require.True(t, mid.pathDown, "successful probe must not clear pathDown before cleanup finishes")
		require.NotNil(t, mid.cleaning[recoveryPath], "successful probe must not drop the cleanup task")
		require.Equal(t, during.pathEpoch, mid.pathEpoch, "successful probe must not advance the path epoch before cleanup")
		require.Zero(t, tr.runner.canceledTasks.Load(), "successful probe must not cancel cleanup")

		close(idle.release)
		synctest.Wait()
		after, _, _ := tr.snapshot()
		require.False(t, after.pathDown)
		require.True(t, after.healProbePending)
		require.Nil(t, after.cleaning[recoveryPath])
		require.False(t, after.pathHealRunning)
		require.Equal(t, during.pathEpoch+1, after.pathEpoch)
	})
}

// 路径自愈清理已入队/执行中时真实 h2 失败：可以停止尚未完成的路径存活探测，但不能取消
// 清理任务；清理必须跑完，只是完成事件因 h2Down/epoch 变化不再发布路径恢复。
func TestTrajectoryH2FailureKeepsPathCleanupRunning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, func(c *controller) {
			c.pathHealBackoff = []time.Duration{5 * time.Second, 10 * time.Second}
			c.cfg.probeBackoff = []time.Duration{time.Hour}
		})
		defer tr.ctl.close()
		tr.advertise()

		tr.advance(5 * time.Second)
		probe := tr.expectProbe()
		tr.finishProbe(probe, outcomeFailed(), outcomeFailed())
		tr.advance(5 * time.Second)
		call := tr.expectLiveness()
		require.Equal(t, livenessPath, call.task.kind)
		tr.finishLiveness(call, livenessResult{h2OK: true})
		idle := tr.expectIdle()
		require.Equal(t, idleScope{primary: true, secondary: true}, idle.scope)

		during, _, _ := tr.snapshot()
		require.NotNil(t, during.cleaning[recoveryPath])
		tr.ctl.reportH2Failure(routeStamp{h2Gen: during.h2DownGen}, errors.New("h2 failed"))
		synctest.Wait()
		st, _, _ := tr.snapshot()
		require.True(t, st.h2Down, "h2 failure must switch routing to h3 rescue")
		require.NotNil(t, st.cleaning[recoveryPath], "h2 failure must not cancel the already queued path cleanup")
		require.Zero(t, tr.runner.canceledTasks.Load(), "path cleanup must run to completion")
		dec := tr.ctl.Route()
		require.Equal(t, routeSecondary, dec.target)
		require.True(t, dec.rescue)

		close(idle.release)
		synctest.Wait()
		after, _, _ := tr.snapshot()
		require.True(t, after.h2Down)
		require.False(t, after.pathDown, "stale path cleanup must not publish path recovery")
		require.Nil(t, after.cleaning[recoveryPath])
		require.False(t, after.pathHealRunning)
	})
}

// 迟到/重复的任务结果按任务 ID 丢弃，不改变当前相位或覆盖正在进行的探针。
func TestTrajectoryLateTaskResultIsDropped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.advertise()

		tr.advance(5 * time.Second)
		first := tr.expectProbe()
		tr.finishProbe(first, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
		before, _, _ := tr.snapshot()
		require.Equal(t, upgradeTrial, before.upgrade)

		tr.advance(15 * time.Second)
		second := tr.expectProbe()
		require.Equal(t, uint64(2), second.task.round)
		require.NotEqual(t, first.task.id, second.task.id)

		// 重复投递第一轮（旧任务 ID）的结果，样本足以让 h3 看起来明显更优。
		tr.ctl.sendWithEnv(probeFinished{
			taskID: first.task.id,
			round:  first.task.round,
			launch: first.task.launch,
			result: probeResult{
				h2: outcomeOK(1<<20, 60*time.Millisecond),
				h3: outcomeOK(2<<20, 60*time.Millisecond),
			},
		}, tr.ctl.observeFull(tr.clock.Now()))
		synctest.Wait()
		after, _, _ := tr.snapshot()
		require.Equal(t, upgradeTrial, after.upgrade, "stale task result must not change the phase")
		require.Equal(t, before.trial.reason, after.trial.reason)
		require.Equal(t, before.trial.lastProbeRound, after.trial.lastProbeRound)
		require.True(t, after.probeInFlight, "stale result must not clear the in-flight probe")
		require.Equal(t, second.task.id, after.probeTaskID)
		require.Equal(t, before.quality.h3.probe, after.quality.h3.probe,
			"stale result must not overwrite the current quality sample")

		tr.finishProbe(second, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 650*time.Millisecond))
		final, _, _ := tr.snapshot()
		require.Equal(t, upgradeTrial, final.upgrade)
		require.Equal(t, 1, final.trial.reject, "only the current task's result is counted")
		require.False(t, final.probeInFlight)
	})
}

// 空闲门控拒绝后不忙循环：只有固定策略 tick 重新评估，下一次 tick 之前不再唤醒。
func TestTrajectoryIdleGateDoesNotBusyLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.advertise()

		// 消耗启动首轮强制探针。
		tr.advance(5 * time.Second)
		call := tr.expectProbe()
		require.True(t, call.task.bypassIdle)
		tr.finishProbe(call, outcomeOK(20<<10, 60*time.Millisecond), outcomeFailed())
		st, _, _ := tr.snapshot()
		require.Equal(t, upgradeOff, st.upgrade)
		require.False(t, st.startupProbePending)

		// 把下一次探针排到已到期，并让空闲门控拒绝。
		tr.ctl.updateState(func(s *state) { s.nextProbeAt = tr.clock.Now().Add(-time.Second) })
		tr.runner.setIdle("client busy: upload above 64 KiB/s")

		tr.advance(5 * time.Second)
		tr.expectNoProbe()
		st, _, _ = tr.snapshot()
		require.EqualValues(t, 1, st.probeIdleSkips, "idle-blocked due probe must be counted once")
		reads := tr.runner.idleReads.Load()

		// 非 tick 时刻没有到期事件：管理循环不应被唤醒重新评估。
		tr.advance(time.Second)
		tr.expectNoProbe()
		require.Equal(t, reads, tr.runner.idleReads.Load(), "loop must not spin between policy ticks")
		st, _, _ = tr.snapshot()
		require.EqualValues(t, 1, st.probeIdleSkips)

		// 下一次 tick 再评估一次，仍被空闲门控拒绝。
		tr.advance(4 * time.Second)
		tr.expectNoProbe()
		st, _, _ = tr.snapshot()
		require.EqualValues(t, 2, st.probeIdleSkips)
		require.Greater(t, tr.runner.idleReads.Load(), reads)
	})
}

// h2 恢复探测以“上一轮完成”为下一档退避锚点，序列用完后停在最后一项。
func TestTrajectoryH2RecoveryBackoffAnchorsOnCompletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.ctl.reportH2Failure(routeStamp{h2Gen: 0}, errors.New("h2 failed"))
		synctest.Wait()

		tr.advance(10 * time.Second)
		first := tr.expectLiveness()
		require.Equal(t, livenessH2, first.task.kind)
		tr.finishLiveness(first, livenessResult{ok: false})
		// 失败后的下一次到期 = 完成时刻 + 第二档 20s，而不是判死时刻 + 20s。
		tr.advance(19 * time.Second)
		tr.expectNoLiveness()
		tr.advance(time.Second)
		second := tr.expectLiveness()
		require.Equal(t, livenessH2, second.task.kind)
		tr.finishLiveness(second, livenessResult{ok: false})
		// 序列已用完：再等 20s（最后一项）仍会发起。
		tr.advance(19 * time.Second)
		tr.expectNoLiveness()
		tr.advance(time.Second)
		third := tr.expectLiveness()
		require.Equal(t, livenessH2, third.task.kind)
	})
}

// trial 超时只在 tick 生效；冷却重试到点后按策略 tick 发起并绕过空闲门控，
// 飞行中的旧 trial 探针迟到结果不能覆盖新的冷却排期。
func TestTrajectoryTrialTimeoutCooldownRetryAndLateProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.advertise()
		tr.runner.setIdle("client busy: upload above 64 KiB/s")

		// t0+5s 启动首轮（强制）→ 修复型 trial。
		tr.advance(5 * time.Second)
		startup := tr.expectProbe()
		tr.finishProbe(startup, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
		st, _, _ := tr.snapshot()
		require.Equal(t, upgradeTrial, st.upgrade)
		trialStart := st.trial.startedAt

		// t0+20s 的 trial 探针发出后一直不返回，模拟飞行中；trial 超时仍在 tick 上生效。
		tr.advance(15 * time.Second)
		inflight := tr.expectProbe()
		require.True(t, inflight.task.bypassIdle, "trial probe bypasses idle gate")
		tr.advance(100 * time.Second) // t0+120s，尚未到 trial 2 分钟超时
		st, _, _ = tr.snapshot()
		require.Equal(t, upgradeTrial, st.upgrade, "trial must still be active before timeout")
		tr.advance(5 * time.Second) // t0+125s = trialStart + 2m
		st, _, _ = tr.snapshot()
		require.Equal(t, upgradeOff, st.upgrade, "trial timeout must revert at the tick after the deadline")
		require.Equal(t, "trial ended without enough evidence", st.lastExitReason)
		require.True(t, st.cooldownUntil.Equal(trialStart.Add(config.H3UpgradeTrialTimeout+config.H3UpgradeCooldown)))
		require.True(t, st.retryProbePending)
		require.True(t, st.nextProbeAt.Equal(st.cooldownUntil), "next probe must be scheduled at cooldown end")
		wantNext := st.nextProbeAt
		wantCooldown := st.cooldownUntil
		require.True(t, st.probeInFlight, "the in-flight probe is still pending")

		// 迟到的 trial 探针结果不能覆盖回退后的冷却排期。
		tr.finishProbe(inflight, outcomeOK(1<<20, 60*time.Millisecond), outcomeFailed())
		st, _, _ = tr.snapshot()
		require.Equal(t, upgradeOff, st.upgrade)
		require.True(t, st.nextProbeAt.Equal(wantNext), "late trial result must not move the cooldown schedule")
		require.True(t, st.cooldownUntil.Equal(wantCooldown))
		require.True(t, st.retryProbePending, "late result must not consume the cooldown retry")
		require.Equal(t, 0, st.probeRetryCount)

		// 冷却结束前 tick 不发起探针。
		tr.advance(config.H3UpgradeCooldown - time.Second)
		tr.expectNoProbe()

		// 冷却结束后的 tick 发起强制重试，即使流量仍然繁忙。
		tr.advance(time.Second)
		retry := tr.expectProbe()
		require.True(t, retry.task.bypassIdle, "retry after cooldown bypasses the idle gate once")
		require.False(t, retry.task.urgent)
		st, _, _ = tr.snapshot()
		require.False(t, st.retryProbePending, "retry force is consumed on launch")
		require.EqualValues(t, 0, st.probeIdleSkips, "forced retry must not be counted as an idle skip")
	})
}

// 关闭先拒绝新路由并取消控制器 ctx，等待管理循环与在途任务退出，之后才由门面关闭传输。
func TestTrajectoryCloseCancelsAndWaitsForInflightTasks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		tr.advertise()
		tr.advance(5 * time.Second)
		_ = tr.expectProbe()
		require.EqualValues(t, 1, tr.runner.activeProbes.Load())

		closed := make(chan struct{})
		go func() {
			tr.ctl.close()
			close(closed)
		}()
		synctest.Wait()
		select {
		case <-closed:
		default:
			t.Fatal("controller close must wait for and return after canceling in-flight tasks")
		}
		require.GreaterOrEqual(t, tr.runner.canceledTasks.Load(), int32(1), "in-flight probe must be canceled by controller ctx")
		require.Equal(t, int32(0), tr.runner.activeProbes.Load(), "no task may outlive controller close")
		require.ErrorIs(t, tr.ctl.Route().err, errClosed, "closed controller must reject new routes")
		tr.ctl.reportH2Failure(routeStamp{h2Gen: 0}, errors.New("after close"))
		synctest.Wait()
		st, _, _ := tr.snapshot()
		require.False(t, st.h2Down, "events after close must be ignored")
		select {
		case <-tr.runner.probes:
			t.Fatal("no new probe may be launched after close")
		default:
		}
	})
}

// 清理期间 Close 不发布恢复，也不遗留清理/探针任务。
func TestTrajectoryCloseDuringCleanupDoesNotPublish(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		tr.advertise()
		tr.ctl.reportH2Failure(routeStamp{h2Gen: 0}, errors.New("h2 failed"))
		synctest.Wait()
		tr.advance(10 * time.Second)
		call := tr.expectLiveness()
		tr.finishLiveness(call, livenessResult{ok: true})
		_ = tr.expectIdle()

		closed := make(chan struct{})
		go func() {
			tr.ctl.close()
			close(closed)
		}()
		synctest.Wait()
		select {
		case <-closed:
		default:
			t.Fatal("close must cancel a blocked cleanup task and return")
		}
		st, _, _ := tr.snapshot()
		require.True(t, st.h2Down, "closed controller must not publish recovery from a canceled cleanup")
	})
}

// 调度压力下同一时刻最多只有一个质量探针在飞；并发路由调用只读取一致的路由决定。
func TestTrajectoryConcurrentRoutesKeepSingleProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.advertise()

		errs := make(chan error, 64)
		for step := range 30 {
			synctest.Wait()
			tr.clock.Advance(5 * time.Second)
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					for range 25 {
						if dec := tr.ctl.Route(); dec.err != nil {
							errs <- dec.err
							return
						}
					}
				})
			}
			wg.Wait()
			synctest.Wait()
			select {
			case err := <-errs:
				t.Fatalf("unexpected route error: %v", err)
			default:
			}
			select {
			case call := <-tr.runner.probes:
				call.result <- probeResult{
					h2: outcomeOK(20<<10, 60*time.Millisecond),
					h3: outcomeOK(400<<10, 80*time.Millisecond),
				}
				synctest.Wait()
			default:
			}
			require.LessOrEqual(t, tr.runner.maxActiveProbes.Load(), int32(1),
				"step %d: more than one quality probe in flight", step)
		}
		require.Equal(t, int32(1), tr.runner.maxActiveProbes.Load(), "the trajectory must exercise at least one probe")
	})
}

// 被取消（aborted）的探针结果必须释放 in-flight 槽位，否则调度会永久停摆；
// 旧任务随后返回的结果按任务 ID 丢弃，下一次策略 tick 能正常发起新探针。
func TestTrajectoryAbortedProbeResultClearsInFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.advertise()

		tr.advance(5 * time.Second)
		call := tr.expectProbe()
		tr.ctl.sendWithEnv(probeFinished{
			taskID: call.task.id,
			round:  call.task.round,
			urgent: call.task.urgent,
			launch: call.task.launch,
			result: probeResult{aborted: true},
		}, tr.ctl.observeFull(tr.clock.Now()))
		synctest.Wait()
		st, _, _ := tr.snapshot()
		require.False(t, st.probeInFlight, "aborted result must release the in-flight slot")
		require.Zero(t, st.probeTaskID)
		require.True(t, st.nextProbeAt.IsZero(), "aborted probe must be retried at the next policy tick")

		call.result <- probeResult{
			h2: outcomeOK(1<<20, 60*time.Millisecond),
			h3: outcomeOK(2<<20, 60*time.Millisecond),
		}
		synctest.Wait()
		st, _, _ = tr.snapshot()
		require.Equal(t, upgradeOff, st.upgrade, "late result from the aborted task must be dropped")
		require.False(t, st.probeInFlight)

		tr.advance(5 * time.Second)
		next := tr.expectProbe()
		require.NotEqual(t, call.task.id, next.task.id)
		require.Equal(t, uint64(2), next.task.round)
		tr.finishProbe(next, outcomeFailed(), outcomeFailed())
	})
}

// 空闲统计只在门禁时间已到且本轮不豁免空闲检查时才采样：启动首轮与 trial 的强制探针
// tick 不查询传输统计，避免每个策略 tick 都付这份成本。
func TestTrajectoryTickSamplesIdleOnlyWhenGateNeedsIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.runner.setIdle("client busy: upload above 64 KiB/s")
		tr.advertise()

		tr.advance(5 * time.Second)
		call := tr.expectProbe()
		require.True(t, call.task.bypassIdle)
		require.Zero(t, tr.runner.idleReads.Load(), "forced startup tick must not sample idle stats")

		tr.finishProbe(call, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
		reads := tr.runner.idleReads.Load()
		require.EqualValues(t, 1, reads, "probe completion samples the environment once for phase evaluation")

		tr.advance(15 * time.Second)
		trialProbe := tr.expectProbe()
		require.True(t, trialProbe.task.bypassIdle)
		require.Equal(t, reads, tr.runner.idleReads.Load(), "trial tick with idle bypass must not sample idle stats")
		tr.finishProbe(trialProbe, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
	})
}
