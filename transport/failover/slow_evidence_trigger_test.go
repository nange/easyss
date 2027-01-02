package failover

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// slowEvidenceTransport 模拟带同代主动探针确认能力的 h2：测试可手动触发慢证据通知。
type slowEvidenceTransport struct {
	*fakeTransport
	mu        sync.Mutex
	observers []func(transport.SlowEvidenceKind)
}

func (t *slowEvidenceTransport) OnSlowEvidence(fn func(transport.SlowEvidenceKind)) func() {
	if fn == nil {
		return func() {}
	}
	t.mu.Lock()
	idx := len(t.observers)
	t.observers = append(t.observers, fn)
	t.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			t.mu.Lock()
			t.observers[idx] = nil
			t.mu.Unlock()
		})
	}
}

func (t *slowEvidenceTransport) notifySlowEvidence(kind transport.SlowEvidenceKind) {
	t.mu.Lock()
	observers := append([]func(transport.SlowEvidenceKind){}, t.observers...)
	t.mu.Unlock()
	for _, fn := range observers {
		if fn != nil {
			fn(kind)
		}
	}
}

func (t *slowEvidenceTransport) notifyDegraded() {
	t.notifySlowEvidence(transport.SlowEvidenceDegraded)
}

func (t *slowEvidenceTransport) notifySuspect() {
	t.notifySlowEvidence(transport.SlowEvidenceSuspect)
}

func (h *upgradeHarness) primaryTransport() transport.Transport { return h.tr.cfg.Primary }

func newSlowEvidenceHarness(t *testing.T) (*upgradeHarness, *slowEvidenceTransport) {
	t.Helper()
	primary := &slowEvidenceTransport{fakeTransport: &fakeTransport{stream: &fakeStream{}}}
	secondary := &fakeTransport{stream: &fakeStream{}}
	altSvc := NewAltSvc(443)
	tr := newTransport(Config{
		Primary:        primary,
		BuildSecondary: func() (transport.Transport, error) { return secondary, nil },
		ProbeEndpoint:  "/v3/probe",
		ProbeToken:     "token",
		ProbeBackoff:   []time.Duration{time.Hour},
		AltSvc:         altSvc,
	}, time.Hour)
	tr.ctl.setTuning(func(c *controller) { c.probeInterval = time.Hour })
	tr.ctl.setTuning(func(c *controller) { c.trialProbeInterval = time.Hour })
	tr.ctl.setTuning(func(c *controller) { c.reviewInterval = time.Hour })
	tr.runner.probeFn = func(context.Context, transport.Transport) probeOutcome {
		return probeOutcome{status: probeInconclusive}
	}
	tr.runner.probeSpeed = func() (int64, int64) { return 0, 0 }
	tr.ctl.updateState(func(s *state) {
		s.startupProbePending = false
		s.h3Seen = true
		s.nextProbeAt = time.Now().Add(24 * time.Hour)
	})
	t.Cleanup(func() { _ = tr.Close() })
	return &upgradeHarness{tr: tr, primary: primary.fakeTransport, secondary: secondary, altSvc: altSvc}, primary
}

// 慢证据到达时 off 相位应立刻排一轮成对质量探针，不等常态周期、也不被空闲门控挡住；
// 若 h2 确实慢而 h3 更快，这一轮就能直接进入修复型 trial。
func TestDegradedEvidenceTriggersImmediatePairedProbe(t *testing.T) {
	h, primary := newSlowEvidenceHarness(t)
	h.advertise()
	h.primary.stats.ActiveStreams = config.H3UpgradeIdleMaxStreams + 1
	h.tr.runner.probeSpeed = func() (int64, int64) {
		return config.H3UpgradeIdleMaxUploadBPS + 1, config.H3UpgradeIdleMaxDownloadBPS + 1
	}
	var h2Calls, h3Calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		if tr == h.primaryTransport() {
			h2Calls.Add(1)
			return outcomeOK(20<<10, 80*time.Millisecond)
		}
		h3Calls.Add(1)
		return outcomeOK(400<<10, 90*time.Millisecond)
	}

	primary.notifyDegraded()

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		h.tr.ctl.mu.Lock()
		inFlight := h.tr.ctl.st.probeInFlight
		phase := h.tr.ctl.st.upgrade
		h.tr.ctl.mu.Unlock()
		assert.False(c, inFlight, "probe still in flight")
		assert.Equal(c, upgradeTrial, phase, "slow h2 evidence must let the immediate paired probe start a repair trial")
	}, 3*time.Second, 5*time.Millisecond, "degraded evidence did not trigger an immediate paired probe")
	require.EqualValues(t, 1, h2Calls.Load(), "h2 probe calls = %d, want 1", h2Calls.Load())
	require.EqualValues(t, 1, h3Calls.Load(), "h3 probe calls = %d, want 1", h3Calls.Load())
	require.Equal(t, upgradeTrial, phaseOf(h.tr), "phase = %v, want repair trial", phaseOf(h.tr))
}

// 被动采样上报的 suspect 证据（无需 genpool degraded 确认）同样应立即触发成对质量复测，
// 覆盖 80–256KiB/s 的慢速区间：h2 测得 150KiB/s、h3 400KiB/s 时应进入机会型 trial。
func TestSlowSuspectEvidenceTriggersImmediatePairedProbe(t *testing.T) {
	h, primary := newSlowEvidenceHarness(t)
	h.advertise()
	var h2Calls, h3Calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		if tr == h.primaryTransport() {
			h2Calls.Add(1)
			return outcomeOK(150<<10, 80*time.Millisecond)
		}
		h3Calls.Add(1)
		return outcomeOK(400<<10, 90*time.Millisecond)
	}

	primary.notifySuspect()

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		h.tr.ctl.mu.Lock()
		inFlight := h.tr.ctl.st.probeInFlight
		phase := h.tr.ctl.st.upgrade
		reason := h.tr.ctl.st.upgradeReason
		h.tr.ctl.mu.Unlock()
		assert.False(c, inFlight, "probe still in flight")
		assert.Equal(c, upgradeTrial, phase, "suspect evidence must trigger an immediate paired probe")
		assert.Equal(c, reasonOpportunity, reason, "h2 150KiB/s vs h3 400KiB/s should enter opportunity trial")
	}, 3*time.Second, 5*time.Millisecond, "suspect evidence did not trigger an immediate paired probe")
	require.EqualValues(t, 1, h2Calls.Load(), "h2 probe calls = %d, want 1", h2Calls.Load())
	require.EqualValues(t, 1, h3Calls.Load(), "h3 probe calls = %d, want 1", h3Calls.Load())
}

// 同一段劣化期间重复的慢证据不能反复抢占成对探针；h2 质量探针恢复健康后清除 ack。
func TestDegradedEvidenceAckedUntilH2Healthy(t *testing.T) {
	h, primary := newSlowEvidenceHarness(t)
	h.advertise()
	var h2Calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		if tr == h.primaryTransport() {
			h2Calls.Add(1)
			return outcomeOK(20<<10, 80*time.Millisecond)
		}
		return outcomeOK(20<<10, 80*time.Millisecond)
	}
	primary.notifyDegraded()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		h.tr.ctl.mu.Lock()
		inFlight := h.tr.ctl.st.probeInFlight
		h.tr.ctl.mu.Unlock()
		assert.False(c, inFlight, "first immediate probe still in flight")
	}, 3*time.Second, 5*time.Millisecond)
	first := h2Calls.Load()
	require.EqualValues(t, 1, first, "first degraded evidence must launch one h2 probe")

	h.tr.ctl.mu.Lock()
	acked := h.tr.ctl.st.slowProbeAcked
	h.tr.ctl.mu.Unlock()
	require.True(t, acked, "slow evidence must be acknowledged until h2 is seen healthy")

	// 同段劣化内重复确认：先越过 30s throttle，证明抑制来自 ack 而不是节流。
	h.tr.ctl.updateState(func(s *state) { s.slowProbeThrottleUntil = time.Time{} })
	primary.notifyDegraded()
	h.tr.ctl.upgradeTick(time.Now())
	require.Equal(t, first, h2Calls.Load(), "a repeat confirmation during the same degradation must not re-trigger a probe")

	// h2 质量探针恢复健康后清除 ack，下一次慢证据还需越过固定冷却（另测）。
	h.tr.ctl.updateState(func(s *state) { s.slowProbeThrottleUntil = time.Time{} })
	h.injectProbe(time.Now(), outcomeOK(1<<20, 60*time.Millisecond), outcomeOK(1<<20, 60*time.Millisecond))
	h.tr.ctl.mu.Lock()
	rearmed := h.tr.ctl.st.slowProbeAcked
	h.tr.ctl.mu.Unlock()
	require.False(t, rearmed, "a healthy h2 quality probe must re-arm the degraded trigger")

	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		if tr == h.primaryTransport() {
			h2Calls.Add(1)
			return outcomeOK(20<<10, 80*time.Millisecond)
		}
		return outcomeOK(400<<10, 90*time.Millisecond)
	}
	primary.notifyDegraded()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		h.tr.ctl.mu.Lock()
		inFlight := h.tr.ctl.st.probeInFlight
		h.tr.ctl.mu.Unlock()
		assert.False(c, inFlight, "re-armed probe still in flight")
	}, 3*time.Second, 5*time.Millisecond, "re-armed degraded evidence did not trigger a probe")
	require.Greater(t, h2Calls.Load(), first, "re-armed degraded evidence must launch a fresh probe")
}

// 快探针清除 ack 后仍须遵守慢证据固定冷却，冷却到期才允许下一轮即时复测。
func TestSlowEvidenceCooldownBlocksAfterHealthyProbe(t *testing.T) {
	h, primary := newSlowEvidenceHarness(t)
	h.advertise()
	var h2Calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		if tr == h.primaryTransport() {
			h2Calls.Add(1)
		}
		return outcomeOK(20<<10, 80*time.Millisecond)
	}

	primary.notifySuspect()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		h.tr.ctl.mu.Lock()
		inFlight := h.tr.ctl.st.probeInFlight
		h.tr.ctl.mu.Unlock()
		assert.False(c, inFlight, "first immediate probe still in flight")
	}, 3*time.Second, 5*time.Millisecond)
	require.EqualValues(t, 1, h2Calls.Load(), "first suspect must launch one h2 probe")

	h.tr.ctl.mu.Lock()
	cooldown := h.tr.ctl.st.slowProbeThrottleUntil
	h.tr.ctl.mu.Unlock()
	require.Greater(t, time.Until(cooldown), 4*time.Minute,
		"slow evidence cooldown must be independent of the 30s failure-probe interval")

	// 健康的 h2 质量探针会清除 ack，但不能绕过固定冷却。
	h.injectProbe(time.Now(), outcomeOK(1<<20, 60*time.Millisecond), outcomeOK(1<<20, 60*time.Millisecond))
	h.tr.ctl.mu.Lock()
	acked := h.tr.ctl.st.slowProbeAcked
	h.tr.ctl.mu.Unlock()
	require.False(t, acked, "healthy h2 probe must clear ack")

	primary.notifySuspect()
	h.tr.ctl.mu.Lock()
	acked = h.tr.ctl.st.slowProbeAcked
	pending := h.tr.ctl.st.slowProbePending
	throttle := h.tr.ctl.st.slowProbeThrottleUntil
	inFlight := h.tr.ctl.st.probeInFlight
	h.tr.ctl.mu.Unlock()
	require.False(t, acked, "suspect evidence inside cooldown must not arm ack")
	require.False(t, pending, "suspect evidence inside cooldown must not arm a pending probe")
	require.True(t, throttle.Equal(cooldown), "suspect evidence inside cooldown must not extend the cooldown")
	require.False(t, inFlight, "suspect evidence inside cooldown must not launch a probe")

	h.tr.ctl.updateState(func(s *state) { s.slowProbeThrottleUntil = time.Time{} })
	primary.notifySuspect()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		h.tr.ctl.mu.Lock()
		inFlight := h.tr.ctl.st.probeInFlight
		h.tr.ctl.mu.Unlock()
		assert.False(c, inFlight, "probe after cooldown still in flight")
		assert.EqualValues(c, 2, h2Calls.Load(), "cooldown expiry must allow a fresh probe")
	}, 3*time.Second, 5*time.Millisecond)
}

// 没有 Alt-Svc 宣告（h3 不可用）时，慢证据不能留下待办阻塞后续的 h2 常态测速。
func TestDegradedEvidenceIgnoredWhenH3NotAdvertised(t *testing.T) {
	h, primary := newSlowEvidenceHarness(t)
	h.tr.ctl.updateState(func(s *state) { s.h3Seen = false })
	primary.notifyDegraded()
	h.tr.ctl.mu.Lock()
	pending := h.tr.ctl.st.slowProbePending
	acked := h.tr.ctl.st.slowProbeAcked
	h.tr.ctl.mu.Unlock()
	require.False(t, pending || acked, "slow evidence must not arm a pending probe while h3 is unavailable: pending=%v acked=%v", pending, acked)
}

// 慢证据与已有强制待办（启动/重试/heal）重叠时只发一轮探针，并把这些标志一并消费；
// 已有待办本身就会发起成对复测，慢证据不额外叠加一轮。
func TestDegradedEvidenceCoalescesWithExistingForceProbes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		armed func(*state)
	}{
		{"startup", func(s *state) { s.startupProbePending = true }},
		{"retry", func(s *state) { s.retryProbePending = true }},
		{"heal", func(s *state) { s.healProbePending = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, primary := newSlowEvidenceHarness(t)
			h.advertise()
			h.tr.ctl.updateState(func(s *state) { tc.armed(s); s.nextProbeAt = time.Time{} })
			var h2Calls atomic.Int32
			h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
				if tr == h.primaryTransport() {
					h2Calls.Add(1)
					return outcomeOK(20<<10, 80*time.Millisecond)
				}
				return outcomeOK(400<<10, 90*time.Millisecond)
			}
			primary.notifyDegraded()
			h.tr.ctl.mu.Lock()
			slowPending, acked := h.tr.ctl.st.slowProbePending, h.tr.ctl.st.slowProbeAcked
			h.tr.ctl.mu.Unlock()
			require.False(t, slowPending || acked, "slow evidence must not stack on an existing force probe: pending=%v acked=%v", slowPending, acked)

			h.tr.ctl.upgradeTick(time.Now())
			require.EventuallyWithT(t, func(c *assert.CollectT) {
				h.tr.ctl.mu.Lock()
				inFlight := h.tr.ctl.st.probeInFlight
				h.tr.ctl.mu.Unlock()
				assert.False(c, inFlight, "probe still in flight")
			}, 3*time.Second, 5*time.Millisecond)
			require.EqualValues(t, 1, h2Calls.Load(), "overlapping force probes must coalesce into one h2 probe")
		})
	}
}

// 升级相位（trial/upgraded）或 h2 判死时慢证据不触发额外复测：相位内已有自己的探针节奏，
// h2 判死则由救援路径处理。
func TestDegradedEvidenceIgnoredOutsideOffPhase(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*upgradeHarness)
	}{
		{"trial", func(h *upgradeHarness) { h.startRepairTrial(t, time.Now()) }},
		{"upgraded", func(h *upgradeHarness) { h.startUpgraded(t, time.Now()) }},
		{"h2Down", func(h *upgradeHarness) {
			h.tr.ctl.updateState(func(s *state) { s.h2Down = true })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, primary := newSlowEvidenceHarness(t)
			h.advertise()
			h.tr.ctl.setTuning(func(c *controller) { c.trialProbeInterval = time.Hour })
			tc.setup(h)
			primary.notifyDegraded()
			h.tr.ctl.mu.Lock()
			pending := h.tr.ctl.st.slowProbePending
			acked := h.tr.ctl.st.slowProbeAcked
			h.tr.ctl.mu.Unlock()
			require.False(t, pending || acked, "slow evidence must not arm a probe outside off phase: pending=%v acked=%v", pending, acked)
		})
	}
}

// Close 必须解除慢证据订阅，关闭后的通知不能再进入已关闭的控制器。
func TestCloseUnsubscribesDegradedEvidence(t *testing.T) {
	h, primary := newSlowEvidenceHarness(t)
	h.advertise()
	require.NoError(t, h.tr.Close())
	primary.mu.Lock()
	observers := append([]func(transport.SlowEvidenceKind){}, primary.observers...)
	primary.mu.Unlock()
	require.Len(t, observers, 1, "test must register exactly one observer")
	for i, fn := range observers {
		require.Nil(t, fn, "observer %d must be removed on Close", i)
	}
	primary.notifyDegraded()
	h.tr.ctl.mu.Lock()
	acked := h.tr.ctl.st.slowProbeAcked
	h.tr.ctl.mu.Unlock()
	require.False(t, acked, "closed transport must not react to a late degraded notification")
}

// h3 只是短时冷却（探针冷却）时，慢证据必须保留待办、不被 tick 清掉，冷却结束后立即复测；
// 已确认的 ack 也不能在冷却期间被清掉。
func TestSlowEvidenceRetainedAcrossH3ProbeCooldown(t *testing.T) {
	h, primary := newSlowEvidenceHarness(t)
	h.advertise()
	h.tr.ctl.updateState(func(s *state) { s.h3ProbeCooldownUntil = time.Now().Add(time.Minute) })
	primary.notifySuspect()
	h.tr.ctl.mu.Lock()
	pending, acked := h.tr.ctl.st.slowProbePending, h.tr.ctl.st.slowProbeAcked
	h.tr.ctl.mu.Unlock()
	require.True(t, pending && acked, "evidence during a short h3 probe cooldown must be retained: pending=%v acked=%v", pending, acked)
	h.tr.ctl.upgradeTick(time.Now())
	h.tr.ctl.mu.Lock()
	pending, acked = h.tr.ctl.st.slowProbePending, h.tr.ctl.st.slowProbeAcked
	h.tr.ctl.mu.Unlock()
	require.True(t, pending && acked, "ticks during a short h3 cooldown must not drop retained evidence: pending=%v acked=%v", pending, acked)
	var h2Calls, h3Calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		if tr == h.primaryTransport() {
			h2Calls.Add(1)
			return outcomeOK(20<<10, 80*time.Millisecond)
		}
		h3Calls.Add(1)
		return outcomeOK(400<<10, 90*time.Millisecond)
	}
	h.tr.ctl.updateState(func(s *state) { s.h3ProbeCooldownUntil = time.Now().Add(-time.Second) })
	h.tr.ctl.upgradeTick(time.Now())
	require.Eventually(t, func() bool {
		h.tr.ctl.mu.Lock()
		defer h.tr.ctl.mu.Unlock()
		return !h.tr.ctl.st.probeInFlight
	}, 3*time.Second, 5*time.Millisecond, "retained slow evidence did not launch after the h3 cooldown ended")
	require.EqualValues(t, 1, h2Calls.Load(), "h2 probe calls = %d, want 1", h2Calls.Load())
	require.EqualValues(t, 1, h3Calls.Load(), "h3 probe calls = %d, want 1", h3Calls.Load())
}

// h3 永久不可用（unsupported）时慢证据不能留下待办。
func TestSlowEvidenceDroppedWhenH3Unsupported(t *testing.T) {
	h, primary := newSlowEvidenceHarness(t)
	h.advertise()
	h.tr.ctl.updateState(func(s *state) { s.h3Unsupported = true })
	primary.notifySuspect()
	h.tr.ctl.mu.Lock()
	pending, acked := h.tr.ctl.st.slowProbePending, h.tr.ctl.st.slowProbeAcked
	h.tr.ctl.mu.Unlock()
	require.False(t, pending || acked, "slow evidence must not arm a pending probe while h3 is unsupported: pending=%v acked=%v", pending, acked)
}
