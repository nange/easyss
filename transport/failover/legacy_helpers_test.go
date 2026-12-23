package failover

import (
	"time"

	"github.com/nange/easyss/v3/transport"
)

// 该文件提供旧测试沿用的锁内辅助入口：它们只是把测试构造的合成事件喂给同一套
// reducer/纯函数，不参与生产路径。

func (c *controller) stateSnapshot() state {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st
}

func (c *controller) updateState(fn func(*state)) {
	c.mu.Lock()
	fn(&c.st)
	c.mu.Unlock()
	c.signal()
}

func (c *controller) setTuning(fn func(*controller)) {
	c.mu.Lock()
	fn(c)
	c.mu.Unlock()
	c.signal()
}

func (c *controller) probeLaunchGateLocked(now time.Time, urgent bool) probeLaunchGate {
	return probeLaunchGateOf(&c.st, c, c.observeFull(now), urgent)
}

func (c *controller) probeScheduleAtLocked(now time.Time) time.Time {
	return probeScheduleAtOf(&c.st, c, c.observeFull(now), now)
}

func (c *controller) probeEndpointUnsupported(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return probeEndpointUnsupportedAt(&c.st, now)
}

func (c *controller) h3ProbeCoolingDown(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return h3ProbeCoolingDownAt(&c.st, now)
}

func (c *controller) revertUpgradeLocked(now time.Time, reason string, cooldown time.Duration) {
	r := &reducer{c: c, s: &c.st, env: c.observe(now)}
	r.revertUpgrade(now, reason, cooldown)
	c.pending = append(c.pending, r.effects...)
	c.signal()
}

func (c *controller) armH3RescueCooldownLocked(now time.Time) time.Duration {
	r := &reducer{c: c, s: &c.st, env: c.observe(now)}
	d := r.armH3RescueCooldown(now)
	c.pending = append(c.pending, r.effects...)
	return d
}

func (c *controller) clearH3RescueStateLocked() {
	r := &reducer{c: c, s: &c.st, env: c.observe(c.clock.Now())}
	r.clearH3RescueState()
	c.pending = append(c.pending, r.effects...)
	c.signal()
}

func (c *controller) applyProbeRoundLocked(now time.Time, round uint64, h2, h3 probeOutcome, urgent bool, launch probeRoundLaunch) {
	r := &reducer{c: c, s: &c.st, env: c.observeFull(now)}
	r.applyProbeRound(now, round, h2, h3, urgent, launch)
	c.pending = append(c.pending, r.effects...)
	c.signal()
}

func (c *controller) evaluatePhaseLocked(now time.Time) {
	r := &reducer{c: c, s: &c.st, env: c.observeFull(now)}
	r.evaluatePhase()
	c.pending = append(c.pending, r.effects...)
	c.signal()
}

func (c *controller) upgradeTick(at time.Time) {
	en := c.observeFull(at)
	c.mu.Lock()
	if c.st.closed {
		c.mu.Unlock()
		return
	}
	r := &reducer{c: c, s: &c.st, env: en}
	r.tick()
	c.pending = append(c.pending, r.effects...)
	c.mu.Unlock()
	if len(r.effects) > 0 {
		c.signal()
	}
}

func (c *controller) injectProbeAt(at time.Time, h2, h3 probeOutcome, urgent bool, launch probeRoundLaunch) {
	en := c.observeFull(at)
	c.mu.Lock()
	if c.st.closed {
		c.mu.Unlock()
		return
	}
	c.st.probeRound++
	round := c.st.probeRound
	r := &reducer{c: c, s: &c.st, env: en}
	r.applyProbeRound(at, round, h2, h3, urgent, launch)
	r.evaluatePhase()
	c.pending = append(c.pending, r.effects...)
	c.mu.Unlock()
	if len(r.effects) > 0 {
		c.signal()
	}
}

func (c *controller) startPathHeal() {
	now := c.clock.Now()
	c.mu.Lock()
	r := &reducer{c: c, s: &c.st, env: c.observe(now)}
	r.schedulePathHeal(now)
	c.pending = append(c.pending, r.effects...)
	c.mu.Unlock()
	c.signal()
}

func (c *controller) startH3Recovery() {
	c.signal()
}

func (c *controller) finishH2Recovery(gen uint64) bool {
	now := c.clock.Now()
	en := c.observe(now)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.st.closed || !c.st.h2Down || c.st.h2DownGen != gen {
		return false
	}
	c.st.h2Down = false
	c.st.recovering = false
	c.st.h2RecoveryTaskID = 0
	c.st.h2RecoveryAttempt = 0
	c.st.h2RecoveryDueAt = time.Time{}
	r := &reducer{c: c, s: &c.st, env: en}
	r.noteH2Recovered()
	c.pending = append(c.pending, r.effects...)
	c.signal()
	return true
}

func (c *controller) runProbeRound(round uint64, urgent, bypassIdle bool, launch probeRoundLaunch) {
	c.mu.Lock()
	id := c.st.probeTaskID
	c.mu.Unlock()
	task := probeTask{id: id, round: round, urgent: urgent, bypassIdle: bypassIdle, launch: launch}
	res := c.runner.RunProbe(c.ctx, task)
	if c.ctx.Err() != nil {
		return
	}
	now := c.clock.Now()
	c.sendWithEnv(probeFinished{taskID: id, round: round, urgent: urgent, launch: launch, result: res}, c.observeFull(now))
}

func newProbeTestTransport(primary, secondary *fakeTransport, backoff []time.Duration) *Transport {
	return newTransport(Config{
		Primary:       primary,
		RescueTimeout: 200 * time.Millisecond,
		ProbeBackoff:  backoff,
		ProbeEndpoint: "/v3/probe",
		ProbeToken:    "token",
		BuildSecondary: func() (transport.Transport, error) {
			return secondary, nil
		},
	}, time.Hour)
}

func (c *controller) observeUpgradeResult(epoch uint64, ok bool) {
	c.reportUpgradeResult(routeStamp{upgradeEpoch: epoch}, ok)
}

func (c *controller) observeRescue(gen uint64, ok bool) {
	c.reportRescue(routeStamp{h2Gen: gen}, ok)
}

func (c *controller) markH2Down(cause error) {
	now := c.clock.Now()
	en := c.observe(now)
	c.mu.Lock()
	if c.st.closed {
		c.mu.Unlock()
		return
	}
	gen := c.st.h2DownGen
	r := &reducer{c: c, s: &c.st, env: en}
	r.attemptOutcome(attemptOutcome{kind: outcomeH2Failed, stamp: routeStamp{h2Gen: gen}, cause: cause})
	c.pending = append(c.pending, r.effects...)
	c.mu.Unlock()
	if len(r.effects) > 0 {
		c.signal()
	}
}

func (c *controller) markH3Unsupported(cause error) {
	c.reportH3Unavailable(cause)
}

func (c *controller) h3CoolingDown() bool {
	now := c.clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	return h3CoolingDownAt(&c.st, now)
}
