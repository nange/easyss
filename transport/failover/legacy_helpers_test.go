package failover

import (
	"time"

	"github.com/nange/easyss/v3/transport"
)

// 该文件提供旧测试沿用的合成事件入口：它们只把测试构造的事件喂给同一套 reducer，
// 不参与生产路径。除 phaseOfLocked（调用方必须持 c.mu，仅用于已持锁的断言）外，
// 所有辅助方法自行加锁，测试不得在持锁状态下调用它们。

func (c *controller) stateSnapshot() state {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st
}

func (c *controller) currentRouteStamp() routeStamp {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st.stamp()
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

func (c *controller) revertUpgrade(now time.Time, reason string, cooldown time.Duration) {
	en := c.observe(now)
	c.mu.Lock()
	if !c.st.closed {
		r := &reducer{c: c, s: &c.st, env: en}
		r.revertUpgrade(now, reason, cooldown)
		c.pending = append(c.pending, r.effects...)
	}
	c.mu.Unlock()
	c.signal()
}

func (c *controller) armH3RescueCooldown(now time.Time) time.Duration {
	en := c.observe(now)
	c.mu.Lock()
	var backoff time.Duration
	if !c.st.closed {
		r := &reducer{c: c, s: &c.st, env: en}
		backoff = r.armH3RescueCooldown(now)
		c.pending = append(c.pending, r.effects...)
	}
	c.mu.Unlock()
	c.signal()
	return backoff
}

func (c *controller) clearH3RescueState() {
	now := c.clock.Now()
	en := c.observe(now)
	c.mu.Lock()
	if !c.st.closed {
		r := &reducer{c: c, s: &c.st, env: en}
		r.clearH3RescueState()
		c.pending = append(c.pending, r.effects...)
	}
	c.mu.Unlock()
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
	stamp := c.currentRouteStamp()
	stamp.upgradeEpoch = epoch
	c.reportUpgradeResult(stamp, ok)
}

func (c *controller) observeRescue(gen uint64, ok bool) {
	stamp := c.currentRouteStamp()
	stamp.h2Gen = gen
	c.reportRescue(stamp, ok)
}

func (c *controller) markH2Down(cause error) {
	now := c.clock.Now()
	en := c.observe(now)
	c.mu.Lock()
	if c.st.closed {
		c.mu.Unlock()
		return
	}
	r := &reducer{c: c, s: &c.st, env: en}
	r.attemptOutcome(attemptOutcome{kind: outcomeH2Failed, stamp: c.st.stamp(), cause: cause})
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
