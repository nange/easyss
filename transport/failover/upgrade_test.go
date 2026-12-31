package failover

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/diag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type upgradeHarness struct {
	tr        *Transport
	primary   *fakeTransport
	secondary *fakeTransport
	altSvc    *AltSvc
}

// newUpgradeHarness 的判定循环周期设为一小时：测试用 upgradeTick 手动驱动状态机；
// 探针调度推迟到 24h 后，探针结果由 injectProbe 直接注入，避免异步 goroutine 干扰断言。
func newUpgradeHarness(t *testing.T) *upgradeHarness {
	t.Helper()
	primary := &fakeTransport{stream: &fakeStream{}}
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
	tr.ctl.updateState(func(s *state) { s.nextProbeAt = time.Now().Add(24 * time.Hour) })
	t.Cleanup(func() { _ = tr.Close() })
	return &upgradeHarness{tr: tr, primary: primary, secondary: secondary, altSvc: altSvc}
}

func (h *upgradeHarness) advertise() {
	h.altSvc.Observe(altSvcResponse(`h3=":443"; ma=3600`))
}

func outcomeOK(bps float64, rtt time.Duration) probeOutcome {
	return probeOutcome{status: probeOK, bps: bps, rtt: rtt}
}

func outcomeFailed() probeOutcome {
	return probeOutcome{status: probeFailed}
}

// retryBackoffFor 复算 off 相位短退避序列当前档位的计划值（probeRetryBackoff 只是该值的镜像，
// 行为本身由 nextProbeAt 断言）。
func retryBackoffFor(count int) time.Duration {
	if count <= 0 {
		return 0
	}
	return min(config.H3UpgradeProbeRetryBase<<(count-1), config.H3UpgradeProbeRetryMax)
}

func phaseOf(tr *Transport) upgradePhase {
	return tr.ctl.stateSnapshot().upgrade
}

// phaseOfLocked 只允许在已持有 c.ctl.mu 的断言块内调用；其他位置使用 phaseOf。
func phaseOfLocked(tr *Transport) upgradePhase {
	return tr.ctl.st.upgrade
}

// injectProbe 模拟一轮已完成的成对探针；h3 有结果时像生产路径一样先建出 h3 传输。
func (h *upgradeHarness) injectProbe(at time.Time, h2, h3 probeOutcome) {
	h.injectProbeFrom(at, h2, h3, probeRoundLaunch{phase: phaseOf(h.tr), epoch: h.tr.ctl.stateSnapshot().upgradeEpoch})
}

// injectProbeFrom 模拟一轮从指定发起相位开始、现在才返回的探针。
func (h *upgradeHarness) injectProbeFrom(at time.Time, h2, h3 probeOutcome, launch probeRoundLaunch) {
	if h3.status != probeInconclusive {
		_, _ = h.tr.secondaryTransport()
	}
	h.tr.ctl.injectProbeAt(at, h2, h3, false, launch)
}

func (h *upgradeHarness) waitProbeCalls(t *testing.T, calls *atomic.Int32, want int32) {
	t.Helper()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		h.tr.ctl.mu.Lock()
		inFlight := h.tr.ctl.st.probeInFlight
		h.tr.ctl.mu.Unlock()
		got := calls.Load()
		assert.False(c, inFlight, "probe still in flight")
		assert.Equal(c, want, got, "probe calls = %d, want %d", got, want)
	}, 3*time.Second, 5*time.Millisecond)
}

// prime 在未宣告 Alt-Svc 前调用一次，让被动采样建立零基线。
func (h *upgradeHarness) prime(at time.Time) {
	h.tr.ctl.upgradeTick(at)
}

// startRepairTrial 启动一次修复型试用并初始化 h3 的被动采样基线，返回 trial 开始时刻。
func (h *upgradeHarness) startRepairTrial(t *testing.T, base time.Time) time.Time {
	t.Helper()
	h.prime(base)
	h.advertise()
	start := base.Add(time.Second)
	h.injectProbe(start, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
	require.Equal(t, upgradeTrial, phaseOf(h.tr), "phase = %v, want trial after a low h2 probe", phaseOf(h.tr))
	h.tr.ctl.upgradeTick(start.Add(time.Millisecond)) // 初始化 h3 被动基线
	return start
}

// startOpportunityTrial 启动机会型 canary 试用并初始化 h3 被动基线。
func (h *upgradeHarness) startOpportunityTrial(t *testing.T, base time.Time) time.Time {
	t.Helper()
	h.prime(base)
	h.advertise()
	start := base.Add(time.Second)
	h.injectProbe(start, outcomeOK(1<<20, 60*time.Millisecond), outcomeOK(2<<20, 60*time.Millisecond))
	require.Equal(t, upgradeTrial, phaseOf(h.tr), "phase = %v, want opportunity trial", phaseOf(h.tr))
	h.tr.ctl.upgradeTick(start.Add(time.Millisecond))
	return start
}

// startUpgraded 启动修复型 trial 并用一轮成对探针确认升级到 upgraded 相位。
func (h *upgradeHarness) startUpgraded(t *testing.T, base time.Time) time.Time {
	t.Helper()
	start := h.startRepairTrial(t, base)
	at := start.Add(15 * time.Second)
	h.injectProbe(at, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeUpgraded, phase, "phase = %v, want upgraded", phase)
	}
	return start
}

func TestUpgradeRequiresAltSvcAndHealthyH3Probe(t *testing.T) {
	// 有 h2 劣化探针但没有 Alt-Svc：不试用。
	noAdvert := newUpgradeHarness(t)
	base := time.Now()
	noAdvert.prime(base)
	noAdvert.injectProbe(base.Add(time.Second), outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
	require.Equal(t, upgradeOff, phaseOf(noAdvert.tr), "phase = %v, want off without Alt-Svc", phaseOf(noAdvert.tr))

	// 有 Alt-Svc 与 h2 劣化，但 h3 探针失败：不把新流交给未知路径。
	h := newUpgradeHarness(t)
	h.prime(base)
	h.advertise()
	h.injectProbe(base.Add(time.Second), outcomeOK(20<<10, 60*time.Millisecond), outcomeFailed())
	require.Equal(t, upgradeOff, phaseOf(h.tr), "phase = %v, want off while the h3 probe is failing", phaseOf(h.tr))

	// 有 Alt-Svc、h2 探针劣化、h3 探针健康：进入 trial。
	h2 := newUpgradeHarness(t)
	h2.prime(base)
	h2.advertise()
	h2.injectProbe(base.Add(time.Second), outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
	require.Equal(t, upgradeTrial, phaseOf(h2.tr), "phase = %v, want trial", phaseOf(h2.tr))
	{
		state := h2.tr.Stats().H3State
		require.Equal(t, diag.H3StateTrial, state, "H3State = %q, want trial", state)
	}
}

// 好网络浏览器场景：h2 RTT 60ms、h3 RTT 100ms 时 h3 探针吞吐再高也不进入 trial，
// 避免内层 HTTP/2 窗口受 RTT 拖累出现 20MB/s -> 11MB/s 的回退。
func TestHealthyH2StaysWhenH3RTTWorse(t *testing.T) {
	base := time.Now()
	for _, h3bps := range []float64{22 << 20, 26 << 20, 30 << 20} {
		h := newUpgradeHarness(t)
		h.prime(base)
		h.advertise()
		h.injectProbe(base.Add(time.Second), outcomeOK(20<<20, 60*time.Millisecond), outcomeOK(h3bps, 100*time.Millisecond))
		require.Equal(t, upgradeOff, phaseOf(h.tr), "h3 %.0fMB/s @100ms triggered %v on healthy h2 @60ms", h3bps/(1<<20), phaseOf(h.tr))
	}
}

// 机会型升级只在探针吞吐与 RTT 同时更优时启动，并用 1/4 新流 canary，其余仍走 h2。
func TestOpportunityTrialUsesCanary(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startOpportunityTrial(t, time.Now())
	for range 4 {
		stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "Open")
		_ = stream.Close()
	}
	{
		got := h.secondary.opened.Load()
		require.EqualValues(t, 1, got, "h3 opened %d times, want 1 canary out of 4", got)
	}
	{
		got := h.primary.opened.Load()
		require.EqualValues(t, 3, got, "h2 opened %d times, want 3", got)
	}
}

func TestRepairTrialRoutesAllNewStreamsToH3(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startRepairTrial(t, time.Now())
	stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open during trial")
	_ = stream.Close()
	{
		got := h.secondary.opened.Load()
		require.EqualValues(t, 1, got, "h3 opened %d times, want 1", got)
	}
	{
		got := h.primary.opened.Load()
		require.EqualValues(t, 0, got, "h2 opened %d times, want 0", got)
	}
}

// 修复型只由 /v3/probe 确认：未消费到新探针轮次前不会晋升，首次达标的
// 成对探针立即保留 h3，不再等待第二轮确认。
func TestRepairTrialConfirmsByProbes(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	start := h.startRepairTrial(t, base)
	h.tr.ctl.upgradeTick(start.Add(10 * time.Second))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase = %v, want trial before a new probe round", phase)
	}

	at := start.Add(15 * time.Second)
	h.injectProbe(at, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeUpgraded, phase, "phase = %v, want upgraded after the first probe confirmation", phase)
	}
	{
		state := h.tr.Stats().H3State
		require.Equal(t, diag.H3StateUpgraded, state, "H3State = %q, want upgraded", state)
	}
	before := h.secondary.opened.Load()
	stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open after upgrade")
	_ = stream.Close()
	require.Equal(t, before+1, h.secondary.opened.Load(), "new streams must use h3 after the upgrade is confirmed")
}

// h3 探针 RTT 超过修复型允许范围：连续两个样本拒绝后退回 h2 并冷却；冷却后新证据可再次试用。
func TestRepairTrialRejectsSlowH3AndCoolsDown(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.advertise()
	start := base.Add(time.Second)
	// h2 探针慢（低于 80KB/s）触发修复型；h3 达到下限且 RTT 合理。
	h.injectProbe(start, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase = %v, want repair trial after a slow h2 probe", phase)
	}

	revertAt := start
	for i := 1; i <= config.H3UpgradeRevertSamples; i++ {
		revertAt = start.Add(time.Duration(i*15) * time.Second)
		// h3 400KB/s 达到下限，但 RTT 650ms 超过 600ms 上限 → 连续两次探针拒绝。
		h.injectProbe(revertAt, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 650*time.Millisecond))
	}
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeOff, phase, "phase = %v, want off when h3 probe RTT stays out of range", phase)
	}
	{
		state := h.tr.Stats().H3State
		require.Equal(t, diag.H3StateStandby, state, "H3State = %q, want standby", state)
	}

	cooldownAt := revertAt.Add(time.Minute)
	h.injectProbe(cooldownAt, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeOff, phase, "trial started during cooldown: %v", phase)
	}
	after := revertAt.Add(config.H3UpgradeCooldown + time.Second)
	h.injectProbe(after, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase = %v, want trial after cooldown with fresh evidence", phase)
	}
}

func TestTrialTimesOutWithoutEvidence(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	start := h.startRepairTrial(t, base)
	h.tr.ctl.upgradeTick(start.Add(config.H3UpgradeTrialTimeout + time.Second))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeOff, phase, "phase = %v, want off after trial timeout", phase)
	}
}

// 机会型升级只由成对探针确认：一轮健康探针就保留 h3，canary 分流比例不参与判定。
func TestOpportunityConfirmsByPairedProbes(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	start := h.startOpportunityTrial(t, base)

	at := start.Add(15 * time.Second)
	h.injectProbe(at, outcomeOK(1<<20, 60*time.Millisecond), outcomeOK(2<<20, 60*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeUpgraded, phase, "phase = %v, want upgraded after one better probe round", phase)
	}
}

// trial 最多尝试两轮确认：首轮未达标只记一次拒绝，第二轮达标仍立即升级。
func TestTrialConfirmsOnSecondAttemptAfterReject(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	start := h.startOpportunityTrial(t, base)

	at := start.Add(15 * time.Second)
	h.injectProbe(at, outcomeOK(1<<20, 60*time.Millisecond), outcomeOK(1<<20, 100*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase = %v, want trial after the first reject", phase)
	}
	{
		up := h.tr.Stats().H3Upgrade
		require.False(t, up == nil || up.TrialConfirm != 0 || up.TrialReject != 1, "upgrade stats after one reject = %+v, want confirm=0 reject=1", up)
	}

	h.injectProbe(at.Add(15*time.Second), outcomeOK(1<<20, 60*time.Millisecond), outcomeOK(2<<20, 60*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeUpgraded, phase, "phase = %v, want upgraded after the second-round confirmation", phase)
	}
	{
		up := h.tr.Stats().H3Upgrade
		require.False(t, up == nil || up.TrialConfirm != 1 || up.TrialReject != 1, "upgrade stats after second-round confirmation = %+v, want confirm=1 reject=1", up)
	}
}

// h2 探针持续失败时，修复型试用的配对探针永远不成立；低流量/空闲用户应能用健康的 h3
// 探针（h2 劣化仍成立）确认升级，而不是反复超时。
func TestRepairTrialConfirmsWithFailedH2Probe(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.advertise()
	start := base.Add(time.Second)
	h.injectProbe(start, outcomeFailed(), outcomeOK(400<<10, 80*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase = %v, want repair trial after a failed h2 probe", phase)
	}

	// 触发试用的 h3 探针已消费，不能立即算第一次确认。
	h.tr.ctl.upgradeTick(start.Add(10 * time.Second))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase = %v, want trial before a new probe round", phase)
	}

	at := start.Add(15 * time.Second)
	h.injectProbe(at, outcomeFailed(), outcomeOK(400<<10, 80*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeUpgraded, phase, "phase = %v, want upgraded after one healthy h3-only probe round", phase)
	}
}

// h2 探针一次瞬时失败触发修复型 trial 后，下一轮 h2 探针已恢复健康且明显快于 h3：
// 试用应立即结束、不应把新流切到更慢的 h3，也不应触发冷却。
func TestRepairTrialStopsWhenH2ProbeRecovers(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.advertise()
	start := base.Add(time.Second)
	h.injectProbe(start, outcomeFailed(), outcomeOK(400<<10, 80*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase = %v, want repair trial after a failed h2 probe", phase)
	}

	at := start.Add(15 * time.Second)
	h.injectProbe(at, outcomeOK(1<<20, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeOff, phase, "phase = %v, want off after the h2 probe recovered healthy", phase)
	}
	require.False(t, h.tr.ctl.h3CoolingDown(), "h2 recovery must end the trial without cooling down h3")
	before := h.primary.opened.Load()
	stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open after h2 recovery")
	_ = stream.Close()
	require.Equal(t, before+1, h.primary.opened.Load(), "new streams must stay on h2 after the repair trial is aborted")
}

// 修复型确认以当前 h2 探针的 RTT 为基线：h2 劣化时 RTT 很高，h3 的 RTT 上限随基线放大；
// 若沿用冻结零基线（上限 600ms）会误拒绝。
func TestRepairTrialUsesCurrentH2ProbeAsBaseline(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.advertise()
	start := base.Add(time.Second)
	h.injectProbe(start, outcomeFailed(), outcomeOK(400<<10, 80*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase = %v, want repair trial after a failed h2 probe", phase)
	}

	at := start.Add(15 * time.Second)
	// h2 探针慢且 RTT 400ms，h3 RTT 700ms 在 2× 基线上限（800ms）内 → 确认。
	h.injectProbe(at, outcomeOK(20<<10, 400*time.Millisecond), outcomeOK(400<<10, 700*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeUpgraded, phase, "phase = %v, want upgraded using the current h2 probe RTT as baseline", phase)
	}
}

// 探针证据过期不是 h2 恢复：过期样本不能让 trial 提前退出；
// 只有新的健康 h2 探针才能结束修复型试用且不触发冷却。
func TestRepairTrialStaleProbeIsNotRecovery(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.advertise()
	start := base.Add(time.Second)
	// h2 探针慢（低于 80KB/s）触发修复型；h3 达到下限且 RTT 合理。
	h.injectProbe(start, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase = %v, want repair trial", phase)
	}
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.trial.until = start.Add(time.Hour)
	h.tr.ctl.mu.Unlock()

	late := start.Add(config.H3UpgradeProbeTTL + time.Second)
	h.tr.ctl.upgradeTick(late)
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase = %v, want trial while probe evidence is stale", phase)
	}

	h.injectProbe(late.Add(time.Second), outcomeOK(1<<20, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeOff, phase, "phase = %v, want off after a fresh healthy h2 probe", phase)
	}
	require.False(t, h.tr.ctl.h3CoolingDown(), "h2 probe recovery must end the trial without cooling down h3")
}

// 保留 h3 后不再强制定时切回 h2；只有 h2 探针恢复且 h3 不再明显更优（连续两轮）才回退。
func TestUpgradedStaysWhenH2Recovers(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	start := h.startRepairTrial(t, base)
	at := start.Add(time.Second)
	h.injectProbe(at, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeUpgraded, phase, "phase = %v, want upgraded", phase)
	}

	at = at.Add(10 * time.Second)
	h.injectProbe(at, outcomeOK(1<<20, 60*time.Millisecond), outcomeOK(1<<20, 100*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeUpgraded, phase, "phase = %v, want upgraded after one healthy h2 round", phase)
	}
	at = at.Add(10 * time.Second)
	h.injectProbe(at, outcomeOK(1<<20, 60*time.Millisecond), outcomeOK(1<<20, 100*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeUpgraded, phase, "phase = %v, want upgraded after h2 recovers; no periodic review", phase)
	}
	{
		state := h.tr.Stats().H3State
		require.Equal(t, diag.H3StateUpgraded, state, "H3State = %q, want upgraded", state)
	}
	before := h.secondary.opened.Load()
	stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open while upgraded")
	_ = stream.Close()
	require.Equal(t, before+1, h.secondary.opened.Load(), "upgraded streams must stay on h3 after h2 recovers")
}

// 若 h2 恢复后 h3 仍明显更快（吞吐与 RTT 都满足条件），不应回退。
func TestUpgradedStaysWhenH3StillBetter(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	start := h.startRepairTrial(t, base)
	at := start.Add(time.Second)
	h.injectProbe(at, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
	for range 3 {
		at = at.Add(10 * time.Second)
		h.injectProbe(at, outcomeOK(1<<20, 60*time.Millisecond), outcomeOK(2<<20, 60*time.Millisecond))
	}
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeUpgraded, phase, "phase = %v, want upgraded while h3 is still clearly better", phase)
	}
}

// h3 开流失败：本次请求让回 h2，不直接撤销升级；连续失败达到阈值只请求即时探针。
func TestUpgradeOpenFailureFallsBackToH2(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startRepairTrial(t, time.Now())
	h.secondary.openErr = errors.New("udp blocked")

	for i := 1; i <= config.H3UpgradeStreamFailThreshold; i++ {
		stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "Open must fall back to h2")
		_ = stream.Close()
		{
			phase := phaseOf(h.tr)
			require.Equal(t, upgradeTrial, phase, "phase = %v after %d h3 open failure(s), want trial", phase, i)
		}
		{
			got := h.primary.opened.Load()
			require.Equal(t, int32(i), got, "h2 opened %d times after %d h3 open failures, want %d", got, i, i)
		}
		{
			got := h.secondary.opened.Load()
			require.Equal(t, int32(i), got, "h3 opened %d times after %d failures, want %d", got, i, i)
		}
	}
	h.tr.ctl.mu.Lock()
	streak, next := h.tr.ctl.st.upgradeFailStreak, h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	require.False(t, streak != 0 || !next.IsZero(), "streak = %d nextProbeAt = %v, want threshold to request an immediate probe", streak, next)
}

// 升级流的首个真实响应只触发探测：取消不算失败、成功清零连续失败；连续失败不改变相位或冷却。
func TestUpgradeStreamLivenessFeedback(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startRepairTrial(t, time.Now())

	awaitH3 := func(awaitErr error) {
		t.Helper()
		h.secondary.stream = &fakeStream{awaitErr: awaitErr}
		stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "Open during trial")
		_ = stream.AwaitResponse(context.Background())
		_ = stream.Close()
	}
	streak := func() int {
		h.tr.ctl.mu.Lock()
		defer h.tr.ctl.mu.Unlock()
		return h.tr.ctl.st.upgradeFailStreak
	}

	for range config.H3UpgradeStreamFailThreshold {
		awaitH3(context.Canceled)
	}
	{
		phase := phaseOf(h.tr)
		require.False(t, phase != upgradeTrial || streak() != 0, "phase = %v streak = %d, want trial with no failure for canceled streams", phase, streak())
	}

	awaitH3(context.DeadlineExceeded)
	{
		phase := phaseOf(h.tr)
		require.False(t, phase != upgradeTrial || streak() != 1, "phase = %v streak = %d, want trial with one failure", phase, streak())
	}
	awaitH3(nil)
	require.Equal(t, 0, streak(), "successful response must reset the failure streak, got %d", streak())

	awaitH3(context.DeadlineExceeded)
	awaitH3(context.DeadlineExceeded)
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase = %v, want trial after consecutive h3 first-response failures", phase)
	}
	{
		got := h.tr.ctl.stateSnapshot().h3Failures
		require.Equal(t, 0, got, "h3Failures = %d, want 0; liveness failures are not rescue failures", got)
	}
	require.False(t, h.tr.ctl.h3CoolingDown() || h.tr.ctl.h3ProbeCoolingDown(time.Now()), "upgrade stream failures must not trigger rescue or quality-probe cooldown")
	h.tr.ctl.mu.Lock()
	cool, next := h.tr.ctl.st.cooldownUntil, h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	require.False(t, !cool.IsZero() || !next.IsZero(), "cooldown = %v nextProbeAt = %v, want immediate probe without upgrade cooldown", cool, next)
	{
		up := h.tr.Stats().H3Upgrade
		require.False(t, up == nil || up.LastExitReason != "", "H3Upgrade stats = %+v, want no exit reason", up)
	}

	before := h.secondary.opened.Load()
	stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open after probe request")
	_ = stream.Close()
	require.Equal(t, before+1, h.secondary.opened.Load(), "new streams must stay on h3 until the paired probe decides")
}

// 已升级相位同样只请求即时探针，不因连续真实流失败直接退回 h2。
func TestUpgradedStreamFailureRequestsProbe(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	var calls atomic.Int32
	h.tr.runner.probeFn = func(context.Context, transport.Transport) probeOutcome {
		calls.Add(1)
		return probeOutcome{status: probeInconclusive}
	}

	for i := 1; i <= config.H3UpgradeStreamFailThreshold; i++ {
		h.secondary.stream = &fakeStream{awaitErr: context.DeadlineExceeded}
		stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "Open during upgraded phase")
		_ = stream.AwaitResponse(context.Background())
		_ = stream.Close()
		{
			phase := phaseOf(h.tr)
			require.Equal(t, upgradeUpgraded, phase, "phase = %v after %d failure(s), want upgraded until the probe decides", phase, i)
		}
	}
	h.tr.ctl.mu.Lock()
	cool, next := h.tr.ctl.st.cooldownUntil, h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	require.False(t, !cool.IsZero() || !next.IsZero(), "cooldown = %v nextProbeAt = %v, want immediate probe without upgrade cooldown", cool, next)
	require.False(t, h.tr.ctl.h3CoolingDown(), "stream failures must not trigger the rescue cooldown")
	h.tr.ctl.upgradeTick(time.Now())
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		got := calls.Load()
		assert.EqualValues(c, 2, got, "probe calls = %d, want one h2/h3 pair after stream failures", got)
	}, 3*time.Second, 5*time.Millisecond)
}

// 旧 epoch/已 off 相位的升级流结果不能触发当前相位的探针；当前 epoch 的失败才累计。
func TestUpgradeStreamFailureRequiresCurrentEpoch(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	epoch := h.tr.ctl.stateSnapshot().upgradeEpoch
	h.tr.ctl.mu.Lock()
	initialNext := h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()

	for range config.H3UpgradeStreamFailThreshold {
		h.tr.ctl.observeUpgradeResult(epoch-1, false)
	}
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeUpgraded, phase, "phase = %v, want upgraded after stale stream failures", phase)
	}
	h.tr.ctl.mu.Lock()
	streak, next := h.tr.ctl.st.upgradeFailStreak, h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	require.False(t, streak != 0 || !next.Equal(initialNext), "stale stream failures must not accumulate or schedule probes: streak=%d next=%v", streak, next)

	h.tr.ctl.observeUpgradeResult(epoch, false)
	h.tr.ctl.mu.Lock()
	streak = h.tr.ctl.st.upgradeFailStreak
	h.tr.ctl.mu.Unlock()
	{
		phase := phaseOf(h.tr)
		require.False(t, phase != upgradeUpgraded || streak != 1, "current stream failure phase = %v streak = %d, want upgraded with 1 failure", phase, streak)
	}
	h.tr.ctl.observeUpgradeResult(epoch, false)
	h.tr.ctl.mu.Lock()
	streak, next = h.tr.ctl.st.upgradeFailStreak, h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	{
		phase := phaseOf(h.tr)
		require.False(t, phase != upgradeUpgraded || streak != 0 || !next.IsZero(), "threshold phase = %v streak = %d next = %v, want upgraded with an immediate probe", phase, streak, next)
	}

	h.tr.ctl.revertUpgrade(time.Now(), "test exit", 0)
	h.tr.ctl.updateState(func(s *state) { s.nextProbeAt = time.Now().Add(time.Hour) })
	for range config.H3UpgradeStreamFailThreshold {
		h.tr.ctl.observeUpgradeResult(epoch, false)
	}
	h.tr.ctl.mu.Lock()
	next = h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	require.True(t, next.After(time.Now()), "stream failures in off phase must not schedule probes, next=%v", next)
}

// 真实流失败触发的即时探针受最小间隔节流：间隔内保留证据并把 urgent 排到最早可发起
// 时刻，到期后由判定周期自动发起，不依赖新的失败或下一轮周期探针。
func TestUpgradeStreamProbeTriggerThrottled(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	epoch := h.tr.ctl.stateSnapshot().upgradeEpoch
	now := time.Now()

	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.lastProbeAt = now
	h.tr.ctl.st.nextProbeAt = now.Add(time.Hour)
	h.tr.ctl.mu.Unlock()
	for range config.H3UpgradeStreamFailThreshold {
		h.tr.ctl.observeUpgradeResult(epoch, false)
	}
	h.tr.ctl.mu.Lock()
	streak, next, pending := h.tr.ctl.st.upgradeFailStreak, h.tr.ctl.st.nextProbeAt, h.tr.ctl.st.probeUrgentPending
	backoff := h.tr.ctl.st.probeUrgentBackoffUntil
	h.tr.ctl.mu.Unlock()
	require.False(t, !next.Equal(now.Add(time.Hour)) || streak != config.H3UpgradeStreamFailThreshold || !pending, "next=%v streak=%d pending=%v, want evidence retained and urgent probe scheduled", next, streak, pending)
	require.False(t, !backoff.After(time.Now()) || backoff.Sub(now) > config.H3UpgradeStreamProbeMinInterval+time.Second, "probeUrgentBackoffUntil = %v (from %v), want the min interval", backoff, now)

	var calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(1<<20, 60*time.Millisecond)
		}
		return outcomeOK(2<<20, 60*time.Millisecond)
	}
	// 最小间隔内判定周期不发起。
	h.tr.ctl.upgradeTick(now.Add(time.Second))
	{
		got := calls.Load()
		require.EqualValues(t, 0, got, "urgent probe launched inside the min interval: calls=%d", got)
	}
	// 间隔到期后无需新的失败或周期探针即可自动发起。
	h.tr.ctl.upgradeTick(now.Add(config.H3UpgradeStreamProbeMinInterval + time.Second))
	h.waitProbeCalls(t, &calls, 2)
	h.tr.ctl.mu.Lock()
	streak, pending = h.tr.ctl.st.upgradeFailStreak, h.tr.ctl.st.probeUrgentPending
	h.tr.ctl.mu.Unlock()
	require.False(t, streak != 0 || pending, "after urgent probe launch: streak=%d pending=%v, want 0/false", streak, pending)
}

// 故障归因探针绕过空闲门控且不写质量样本；持续繁忙时也能凭 h2 成功、h3 失败退出升级。
func TestUrgentProbeRunsWhileBusyAndReverts(t *testing.T) {
	for _, tt := range []struct {
		name  string
		start func(*upgradeHarness, time.Time)
	}{
		{name: "trial", start: func(h *upgradeHarness, base time.Time) { h.startRepairTrial(t, base) }},
		{name: "upgraded", start: func(h *upgradeHarness, base time.Time) { h.startUpgraded(t, base) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base := time.Now()
			h := newUpgradeHarness(t)
			tt.start(h, base)
			wantPhase := phaseOf(h.tr)
			h.primary.stats.ActiveStreams = config.H3UpgradeIdleMaxStreams + 1
			h.tr.runner.probeSpeed = func() (int64, int64) {
				return config.H3UpgradeIdleMaxUploadBPS + 1, config.H3UpgradeIdleMaxDownloadBPS + 1
			}
			var calls atomic.Int32
			h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
				calls.Add(1)
				if tr == h.primary {
					return outcomeOK(20<<10, 60*time.Millisecond)
				}
				return outcomeFailed()
			}
			failStreams := func() {
				t.Helper()
				h.secondary.stream = &fakeStream{awaitErr: context.DeadlineExceeded}
				for range config.H3UpgradeStreamFailThreshold {
					stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
					require.NoError(t, err, "Open during %v", wantPhase)
					_ = stream.AwaitResponse(context.Background())
					_ = stream.Close()
				}
			}
			waitProbe := func(wantCalls int32, want upgradePhase) {
				t.Helper()
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					h.tr.ctl.mu.Lock()
					inFlight := h.tr.ctl.st.probeInFlight
					gotCalls := calls.Load()
					gotPhase := phaseOfLocked(h.tr)
					h.tr.ctl.mu.Unlock()
					assert.False(c, inFlight, "probe still in flight")
					assert.Equal(c, wantCalls, gotCalls, "probe calls = %d, want %d", gotCalls, wantCalls)
					assert.Equal(c, want, gotPhase, "phase = %v, want %v", gotPhase, want)
				}, 3*time.Second, 5*time.Millisecond, "probe wait: calls/phase did not converge (want calls=%d phase=%v)", wantCalls, want)
			}

			failStreams()
			h.tr.ctl.mu.Lock()
			pending := h.tr.ctl.st.probeUrgentPending
			h.tr.ctl.mu.Unlock()
			require.True(t, pending, "stream failures must request an urgent probe")
			h.tr.ctl.upgradeTick(time.Now())
			waitProbe(2, wantPhase)
			h.tr.ctl.mu.Lock()
			h3Streak := h.tr.ctl.st.h3ProbeFailStreak
			qualityFailed := h.tr.ctl.st.quality.h2.probeFailed || h.tr.ctl.st.quality.h3.probeFailed
			h.tr.ctl.mu.Unlock()
			require.Equal(t, 1, h3Streak, "h3ProbeFailStreak = %d, want 1 after the first h2-ok/h3-fail urgent probe", h3Streak)
			require.False(t, qualityFailed, "urgent probe must not update quality samples")

			h.tr.ctl.mu.Lock()
			h.tr.ctl.st.lastProbeAt = time.Now().Add(-config.H3UpgradeStreamProbeMinInterval - time.Second)
			h.tr.ctl.mu.Unlock()
			failStreams()
			h.tr.ctl.upgradeTick(time.Now())
			waitProbe(4, upgradeOff)
			require.True(t, h.tr.ctl.h3ProbeCoolingDown(time.Now()), "consecutive h3-only probe failures must pause quality probes")
			require.False(t, h.tr.ctl.h3CoolingDown(), "h3-only probe failures must not pause h3 rescue")
		})
	}
}

// 探针在飞时拒绝故障探针请求不能丢掉已累计的失败证据；下一轮判定后再次失败要能立刻触发。
func TestUpgradeStreamFailureEvidenceRetainedWhileProbeInFlight(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	epoch := h.tr.ctl.stateSnapshot().upgradeEpoch
	now := time.Now()
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.probeInFlight = true
	h.tr.ctl.st.nextProbeAt = now.Add(time.Hour)
	h.tr.ctl.mu.Unlock()
	for range config.H3UpgradeStreamFailThreshold {
		h.tr.ctl.observeUpgradeResult(epoch, false)
	}
	h.tr.ctl.mu.Lock()
	streak, next, pending := h.tr.ctl.st.upgradeFailStreak, h.tr.ctl.st.nextProbeAt, h.tr.ctl.st.probeUrgentPending
	h.tr.ctl.mu.Unlock()
	require.False(t, streak != config.H3UpgradeStreamFailThreshold || !next.Equal(now.Add(time.Hour)) || pending, "streak=%d next=%v pending=%v, want rejected evidence retained", streak, next, pending)
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.probeInFlight = false
	h.tr.ctl.mu.Unlock()
	h.tr.ctl.observeUpgradeResult(epoch, false)
	h.tr.ctl.mu.Lock()
	streak, next, pending = h.tr.ctl.st.upgradeFailStreak, h.tr.ctl.st.nextProbeAt, h.tr.ctl.st.probeUrgentPending
	h.tr.ctl.mu.Unlock()
	require.False(t, streak != 0 || !next.IsZero() || !pending, "streak=%d next=%v pending=%v, want retained evidence to trigger once the probe finishes", streak, next, pending)
}

// 升级后探针限流退避不能挡住真实流故障的 urgent 归因；urgent 只受独立的短退避约束。
func TestRateLimitBackoffDoesNotBlockUrgentAttribution(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.startUpgraded(t, base)
	at := base.Add(time.Second)
	h.injectProbe(at, probeOutcome{status: probeRateLimited}, probeOutcome{status: probeRateLimited})
	epoch := h.tr.ctl.stateSnapshot().upgradeEpoch
	backoffUntil := at.Add(h.tr.ctl.reviewInterval)
	urgentBackoffUntil := at.Add(min(h.tr.ctl.reviewInterval, config.H3UpgradeProbeUrgentMaxBackoff))
	h.tr.ctl.mu.Lock()
	require.True(t, h.tr.ctl.st.probeBackoffUntil.Equal(backoffUntil), "probeBackoffUntil = %v, want %v", h.tr.ctl.st.probeBackoffUntil, backoffUntil)
	require.True(t, h.tr.ctl.st.probeUrgentBackoffUntil.Equal(urgentBackoffUntil), "probeUrgentBackoffUntil = %v, want %v", h.tr.ctl.st.probeUrgentBackoffUntil, urgentBackoffUntil)
	h.tr.ctl.st.lastProbeAt = at.Add(-config.H3UpgradeStreamProbeMinInterval - time.Second)
	h.tr.ctl.mu.Unlock()

	var calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(20<<10, 60*time.Millisecond)
		}
		return outcomeFailed()
	}
	for range config.H3UpgradeStreamFailThreshold {
		h.tr.ctl.observeUpgradeResult(epoch, false)
	}
	h.tr.ctl.mu.Lock()
	streak, next, pending := h.tr.ctl.st.upgradeFailStreak, h.tr.ctl.st.nextProbeAt, h.tr.ctl.st.probeUrgentPending
	urgentBackoff := h.tr.ctl.st.probeUrgentBackoffUntil
	h.tr.ctl.mu.Unlock()
	require.False(t, streak != config.H3UpgradeStreamFailThreshold || !next.Equal(backoffUntil) || !pending || !urgentBackoff.Equal(urgentBackoffUntil), "streak=%d next=%v pending=%v urgentBackoff=%v, want evidence pending until the urgent backoff expires", streak, next, pending, urgentBackoff)

	now := time.Now()
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.probeUrgentBackoffUntil = now.Add(-time.Second)
	h.tr.ctl.st.nextProbeAt = now.Add(-time.Second)
	h.tr.ctl.mu.Unlock()
	h.tr.ctl.observeUpgradeResult(epoch, false)
	h.tr.ctl.mu.Lock()
	streak, next, pending = h.tr.ctl.st.upgradeFailStreak, h.tr.ctl.st.nextProbeAt, h.tr.ctl.st.probeUrgentPending
	h.tr.ctl.mu.Unlock()
	require.False(t, streak != 0 || !pending, "streak=%d next=%v pending=%v, want retained failures to stay pending after urgent backoff expires", streak, next, pending)
	h.tr.ctl.upgradeTick(now)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		h.tr.ctl.mu.Lock()
		inFlight := h.tr.ctl.st.probeInFlight
		h.tr.ctl.mu.Unlock()
		got := calls.Load()
		assert.False(c, inFlight, "probe still in flight")
		assert.EqualValues(c, 2, got, "probe calls = %d, want urgent probe to run while periodic backoff is still active", got)
	}, 3*time.Second, 5*time.Millisecond)
	h.tr.ctl.mu.Lock()
	phase, periodicBackoff := phaseOfLocked(h.tr), h.tr.ctl.st.probeBackoffUntil
	h.tr.ctl.mu.Unlock()
	require.False(t, phase != upgradeUpgraded || !periodicBackoff.Equal(backoffUntil), "phase=%v periodic backoff=%v, want upgraded with periodic backoff %v preserved", phase, periodicBackoff, backoffUntil)
}

// urgent 探针命中 429 时不能丢掉待办：退避期间不重试，到期后无需新的真实流失败也能自动发起。
func TestUrgentProbeRateLimitedRetriesAfterBackoff(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	h.tr.ctl.setTuning(func(c *controller) { c.probeInterval = config.H3UpgradeProbeInterval })
	h.primary.stats.ActiveStreams = config.H3UpgradeIdleMaxStreams + 1
	epoch := h.tr.ctl.stateSnapshot().upgradeEpoch
	var calls atomic.Int32
	h.tr.runner.probeFn = func(context.Context, transport.Transport) probeOutcome {
		calls.Add(1)
		return probeOutcome{status: probeRateLimited}
	}
	for range config.H3UpgradeStreamFailThreshold {
		h.tr.ctl.observeUpgradeResult(epoch, false)
	}
	waitProbe := func(wantCalls int32, wantPending bool) {
		t.Helper()
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			h.tr.ctl.mu.Lock()
			inFlight := h.tr.ctl.st.probeInFlight
			gotCalls := calls.Load()
			pending := h.tr.ctl.st.probeUrgentPending
			h.tr.ctl.mu.Unlock()
			assert.False(c, inFlight, "probe still in flight")
			assert.Equal(c, wantCalls, gotCalls, "probe calls = %d, want %d", gotCalls, wantCalls)
			assert.Equal(c, wantPending, pending, "probe urgent pending = %v, want %v", pending, wantPending)
		}, 3*time.Second, 5*time.Millisecond, "probe wait: calls/pending did not converge (want calls=%d pending=%v)", wantCalls, wantPending)
	}

	h.tr.ctl.upgradeTick(time.Now())
	waitProbe(2, true)
	h.tr.ctl.mu.Lock()
	phase, backoffUntil, urgentBackoffUntil := phaseOfLocked(h.tr), h.tr.ctl.st.probeBackoffUntil, h.tr.ctl.st.probeUrgentBackoffUntil
	h.tr.ctl.mu.Unlock()
	require.False(t, phase != upgradeUpgraded || !backoffUntil.After(time.Now()), "phase=%v backoffUntil=%v, want upgraded with future rate-limit backoff", phase, backoffUntil)
	require.False(t, !urgentBackoffUntil.After(time.Now()) || urgentBackoffUntil.After(time.Now().Add(config.H3UpgradeProbeUrgentMaxBackoff)), "probeUrgentBackoffUntil=%v, want a future short urgent backoff", urgentBackoffUntil)

	h.tr.ctl.upgradeTick(time.Now())
	{
		got := calls.Load()
		require.EqualValues(t, 2, got, "probe calls=%d during rate-limit backoff, want 2", got)
	}

	now := time.Now()
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.probeBackoffUntil = now.Add(-time.Second)
	h.tr.ctl.st.probeUrgentBackoffUntil = now.Add(-time.Second)
	h.tr.ctl.st.nextProbeAt = now.Add(-time.Second)
	h.tr.ctl.mu.Unlock()
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(20<<10, 60*time.Millisecond)
		}
		return outcomeFailed()
	}
	h.tr.ctl.upgradeTick(now)
	waitProbe(4, false)
	h.tr.ctl.mu.Lock()
	phase, h3Streak := phaseOfLocked(h.tr), h.tr.ctl.st.h3ProbeFailStreak
	h.tr.ctl.mu.Unlock()
	require.False(t, phase != upgradeUpgraded || h3Streak != 1, "phase=%v h3ProbeFailStreak=%d, want upgraded with one h3-only failure", phase, h3Streak)
}

// 旧 h2Down 阶段的救援流结果在 trial 中必须被忽略：observeRescue 与 trial 的相位切换
// 共用 stateMu，不能在检查相位后被新 trial 的清零/计数窗口插入。
func TestRescueResultsDoNotPolluteTrial(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startRepairTrial(t, time.Now())
	gen := h.tr.ctl.stateSnapshot().h2DownGen
	h.tr.ctl.observeRescue(gen, false)
	h.tr.ctl.observeRescue(gen, false)
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase = %v, want trial; old rescue failures must be ignored", phase)
	}
	require.False(t, h.tr.ctl.h3CoolingDown(), "old rescue failures must not trigger an h3 cooldown during trial")
	{
		got := h.tr.ctl.stateSnapshot().h3Failures
		require.Equal(t, 0, got, "h3Failures = %d, want 0; rescue results must not pollute trial", got)
	}
}

// 旧 h2Down 阶段的救援流结果在 h2 恢复或进入新的 h2Down 代次后必须被忽略：
// 旧代次失败没有资格触发 h3 冷却。
func TestStaleRescueResultIgnoredAcrossRecovery(t *testing.T) {
	h := newUpgradeHarness(t)
	h.tr.ctl.markH2Down(errors.New("tcp blocked"))
	oldGen := h.tr.ctl.stateSnapshot().h2DownGen

	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.h2Down = false
	h.tr.ctl.mu.Unlock()
	h.tr.ctl.observeRescue(oldGen, false)
	{
		got := h.tr.ctl.stateSnapshot().h3Failures
		require.False(t, got != 0 || h.tr.ctl.h3CoolingDown(), "old rescue result leaked after recovery: failures=%d cooling=%v", got, h.tr.ctl.h3CoolingDown())
	}

	h.tr.ctl.markH2Down(errors.New("tcp blocked again"))
	h.tr.ctl.observeRescue(oldGen, false)
	{
		got := h.tr.ctl.stateSnapshot().h3Failures
		require.False(t, got != 0 || h.tr.ctl.h3CoolingDown(), "old-generation rescue result leaked into new h2Down: failures=%d cooling=%v", got, h.tr.ctl.h3CoolingDown())
	}

	h.tr.ctl.observeRescue(h.tr.ctl.stateSnapshot().h2DownGen, false)
	{
		got := h.tr.ctl.stateSnapshot().h3Failures
		require.Equal(t, 1, got, "current-generation rescue failure count = %d, want 1", got)
	}
}

// h3 探针连续失败：试用在拿到新证据前就被终止；只暂停质量探针，不占用救援冷却。
func TestUpgradeTrialRevertsOnFailingH3Probes(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	start := h.startRepairTrial(t, base)
	at := start.Add(time.Second)
	h.injectProbe(at, outcomeOK(20<<10, 60*time.Millisecond), outcomeFailed())
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase = %v, want trial after the first probe failure", phase)
	}
	at = at.Add(15 * time.Second)
	h.injectProbe(at, outcomeOK(20<<10, 60*time.Millisecond), outcomeFailed())
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeOff, phase, "phase = %v, want off after two failing h3 probes", phase)
	}
	require.True(t, h.tr.ctl.h3ProbeCoolingDown(time.Now()), "failing h3 probes must pause quality probes")
	require.False(t, h.tr.ctl.h3CoolingDown(), "failing h3 probes must not pause h3 rescue")
}

// 只有同轮 h2 探针成功、h3 探针失败的连续证据才撤销升级；双失败是共享故障，不能归因到 h3。
func TestSharedProbeFailureDoesNotRevertUpgrade(t *testing.T) {
	for _, tt := range []struct {
		name  string
		start func(*upgradeHarness, time.Time)
	}{
		{name: "trial", start: func(h *upgradeHarness, base time.Time) { h.startRepairTrial(t, base) }},
		{name: "upgraded", start: func(h *upgradeHarness, base time.Time) { h.startUpgraded(t, base) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base := time.Now()
			h := newUpgradeHarness(t)
			tt.start(h, base)
			wantPhase := phaseOf(h.tr)
			at := base.Add(time.Second)

			for range 2 {
				at = at.Add(15 * time.Second)
				h.injectProbe(at, outcomeFailed(), outcomeFailed())
				{
					phase := phaseOf(h.tr)
					require.Equal(t, wantPhase, phase, "phase = %v after shared h2/h3 probe failure, want %v", phase, wantPhase)
				}
				require.False(t, h.tr.ctl.h3ProbeCoolingDown(at), "shared probe failure must not set the h3-only probe cooldown")
			}

			at = at.Add(15 * time.Second)
			h.injectProbe(at, outcomeOK(20<<10, 60*time.Millisecond), outcomeFailed())
			{
				phase := phaseOf(h.tr)
				require.Equal(t, wantPhase, phase, "phase = %v after one h3-only probe failure, want %v", phase, wantPhase)
			}
			at = at.Add(15 * time.Second)
			h.injectProbe(at, outcomeFailed(), outcomeFailed())
			at = at.Add(15 * time.Second)
			h.injectProbe(at, outcomeOK(20<<10, 60*time.Millisecond), outcomeFailed())
			{
				phase := phaseOf(h.tr)
				require.Equal(t, wantPhase, phase, "phase = %v after shared failure broke the h3-only streak, want %v", phase, wantPhase)
			}
			at = at.Add(15 * time.Second)
			h.injectProbe(at, outcomeOK(20<<10, 60*time.Millisecond), outcomeFailed())
			{
				phase := phaseOf(h.tr)
				require.Equal(t, upgradeOff, phase, "phase = %v, want off after consecutive h3-only probe failures", phase)
			}
			require.True(t, h.tr.ctl.h3ProbeCoolingDown(at), "h3-only probe failures must pause quality probes")
			require.False(t, h.tr.ctl.h3CoolingDown(), "h3-only probe failures must not pause h3 rescue")
		})
	}
}

// /v3/probe 不可用是升级的硬前提：没有可用探针时不做任何被动升级。
func TestProbeUnsupportedDisablesUpgrade(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.advertise()
	h.injectProbe(base.Add(time.Second), probeOutcome{status: probeUnsupported}, probeOutcome{status: probeUnsupported})
	require.True(t, h.tr.ctl.probeEndpointUnsupported(time.Now()), "unsupported probe endpoint must enter retry cooldown")
	{
		up := h.tr.Stats().H3Upgrade
		require.False(t, up == nil || !up.ProbeUnsupported, "stats probe_unsupported = %+v, want true", up)
	}
	for i := 1; i <= 4; i++ {
		at := base.Add(time.Duration(i*5) * time.Second)
		h.tr.ctl.upgradeTick(at)
	}
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeOff, phase, "phase = %v, want off when the probe endpoint is unavailable", phase)
	}
	{
		state := h.tr.Stats().H3State
		require.Equal(t, diag.H3StateStandby, state, "H3State = %q, want standby", state)
	}
}

// 试用过程中发现探针端点不可用：立即退回 h2 并关闭升级路径。
func TestProbeUnsupportedAbortsTrial(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	start := h.startRepairTrial(t, base)
	h.injectProbe(start.Add(time.Second), probeOutcome{status: probeUnsupported}, probeOutcome{status: probeUnsupported})
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeOff, phase, "phase = %v, want off after the probe endpoint becomes unavailable", phase)
	}
	require.True(t, h.tr.ctl.probeEndpointUnsupported(time.Now()), "probe endpoint must stay in retry cooldown")
}

// 429 限速不记路径失败，只拉长探针间隔；探针不会把限速误判成 h3 不可用。
func TestProbeRateLimitBacksOff(t *testing.T) {
	h := newUpgradeHarness(t)
	h.tr.ctl.setTuning(func(c *controller) { c.probeInterval = config.H3UpgradeProbeInterval })
	base := time.Now()
	h.prime(base)
	h.advertise()
	at := base.Add(time.Second)
	h.injectProbe(at, probeOutcome{status: probeRateLimited}, probeOutcome{status: probeRateLimited})
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeOff, phase, "phase = %v, want off on 429", phase)
	}
	require.False(t, h.tr.ctl.probeEndpointUnsupported(time.Now()), "429 must not be treated as an unsupported probe endpoint")
	h.tr.ctl.mu.Lock()
	backoff := h.tr.ctl.st.probeBackoff
	next := h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	require.False(t, backoff != config.H3UpgradeProbeInterval || !next.Equal(at.Add(backoff)), "rate limit backoff = %v next=%v, want first backoff at the probe interval", backoff, next)

	// 常态相位 probeInterval 为 60 分钟：连续 429 翻倍到上限 120 分钟，之后不再增长。
	secondAt := at.Add(2 * time.Hour)
	h.injectProbe(secondAt, probeOutcome{status: probeRateLimited}, probeOutcome{status: probeRateLimited})
	h.tr.ctl.mu.Lock()
	secondBackoff := h.tr.ctl.st.probeBackoff
	h.tr.ctl.mu.Unlock()
	require.Equal(t, config.H3UpgradeProbeMaxBackoff, secondBackoff, "second rate limit backoff = %v, want %v", secondBackoff, config.H3UpgradeProbeMaxBackoff)
	thirdAt := secondAt.Add(3 * time.Hour)
	h.injectProbe(thirdAt, probeOutcome{status: probeRateLimited}, probeOutcome{status: probeRateLimited})
	h.tr.ctl.mu.Lock()
	thirdBackoff := h.tr.ctl.st.probeBackoff
	h.tr.ctl.mu.Unlock()
	require.Equal(t, config.H3UpgradeProbeMaxBackoff, thirdBackoff, "capped rate limit backoff = %v, want %v", thirdBackoff, config.H3UpgradeProbeMaxBackoff)
}

// trial 内的 429 按 trial 探针间隔退避并翻倍，不能被常态的 60 分钟间隔拖成 120 分钟。
func TestProbeRateLimitBackoffUsesTrialInterval(t *testing.T) {
	h := newUpgradeHarness(t)
	h.tr.ctl.setTuning(func(c *controller) { c.trialProbeInterval = config.H3UpgradeTrialProbeInterval })
	base := time.Now()
	start := h.startRepairTrial(t, base)
	at := start.Add(time.Second)
	h.injectProbe(at, probeOutcome{status: probeRateLimited}, probeOutcome{status: probeRateLimited})
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase = %v, want trial after a 429 during trial", phase)
	}
	h.tr.ctl.mu.Lock()
	first := h.tr.ctl.st.probeBackoff
	next := h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	require.False(t, first != config.H3UpgradeTrialProbeInterval || !next.Equal(at.Add(first)), "trial rate limit backoff = %v next=%v, want %v", first, next, config.H3UpgradeTrialProbeInterval)

	secondAt := at.Add(config.H3UpgradeTrialProbeInterval)
	h.injectProbe(secondAt, probeOutcome{status: probeRateLimited}, probeOutcome{status: probeRateLimited})
	h.tr.ctl.mu.Lock()
	second := h.tr.ctl.st.probeBackoff
	h.tr.ctl.mu.Unlock()
	require.Equal(t, 2*config.H3UpgradeTrialProbeInterval, second, "trial rate limit backoff = %v, want %v", second, 2*config.H3UpgradeTrialProbeInterval)
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase = %v, want trial after rate-limited probes", phase)
	}
}

// 升级成功后不再排期周期复核。
func TestUpgradedHasNoPeriodicReviewProbe(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.startUpgraded(t, base)
	h.tr.ctl.mu.Lock()
	next := h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	require.True(t, next.IsZero(), "next review after promotion = %v, want no periodic review", next)

	var calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(1<<20, 60*time.Millisecond)
		}
		return outcomeOK(2<<20, 60*time.Millisecond)
	}
	at := time.Now()
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = at.Add(-time.Second)
	h.tr.ctl.mu.Unlock()
	h.tr.ctl.upgradeTick(at)
	require.Never(t, func() bool { return calls.Load() != 0 }, 100*time.Millisecond, 5*time.Millisecond,
		"upgraded must not launch a periodic review probe")
	require.Equal(t, upgradeUpgraded, phaseOf(h.tr), "phase after ticks = %v, want upgraded", phaseOf(h.tr))
	require.Nil(t, h.tr.Stats().H3Upgrade.NextProbeAt, "upgraded next_probe_at must stay nil")
}

// upgraded 的归因探针遇 429 仍以 reviewInterval 为退避基准；urgent 的短退避另行约束。
func TestUpgradedRateLimitBackoffUsesReviewInterval(t *testing.T) {
	h := newUpgradeHarness(t)
	h.tr.ctl.setTuning(func(c *controller) { c.probeInterval = 30 * time.Minute })
	h.tr.ctl.setTuning(func(c *controller) { c.reviewInterval = 2 * time.Hour })
	h.startUpgraded(t, time.Now())

	at := time.Now()
	h.injectProbe(at, probeOutcome{status: probeRateLimited}, probeOutcome{status: probeRateLimited})
	h.tr.ctl.mu.Lock()
	first, next := h.tr.ctl.st.probeBackoff, h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	require.False(t, first != 2*time.Hour || !next.Equal(at.Add(first)), "upgraded rate limit backoff = %v next=%v, want first backoff at the review interval", first, next)

	secondAt := at.Add(2 * time.Hour)
	h.injectProbe(secondAt, probeOutcome{status: probeRateLimited}, probeOutcome{status: probeRateLimited})
	h.tr.ctl.mu.Lock()
	second, next := h.tr.ctl.st.probeBackoff, h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	require.False(t, second != 4*time.Hour || !next.Equal(secondAt.Add(second)), "second upgraded rate limit backoff = %v next=%v, want 4h from the review interval", second, next)

	thirdAt := secondAt.Add(4 * time.Hour)
	h.injectProbe(thirdAt, probeOutcome{status: probeRateLimited}, probeOutcome{status: probeRateLimited})
	h.tr.ctl.mu.Lock()
	third := h.tr.ctl.st.probeBackoff
	h.tr.ctl.mu.Unlock()
	require.Equal(t, 4*time.Hour, third, "capped upgraded rate limit backoff = %v, want 4h", third)
}

// 首次收到 Alt-Svc 后升级循环会异步发起 h2/h3 成对探针，并在完成后写入质量样本。
func TestUpgradeLoopLaunchesInitialProbe(t *testing.T) {
	h := newUpgradeHarness(t)
	var calls atomic.Int32
	h.tr.runner.probeFn = func(context.Context, transport.Transport) probeOutcome {
		calls.Add(1)
		return outcomeOK(1<<20, 60*time.Millisecond)
	}
	h.tr.ctl.updateState(func(s *state) { s.nextProbeAt = time.Time{} })
	h.advertise()
	h.tr.ctl.upgradeTick(time.Now())

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		h.tr.ctl.mu.Lock()
		inFlight := h.tr.ctl.st.probeInFlight
		h2probe := h.tr.ctl.st.quality.h2.probe.valid
		h3probe := h.tr.ctl.st.quality.h3.probe.valid
		h.tr.ctl.mu.Unlock()
		assert.False(c, inFlight, "probe still in flight")
		assert.True(c, h2probe, "h2 probe result missing")
		assert.True(c, h3probe, "h3 probe result missing")
	}, 3*time.Second, 5*time.Millisecond, "initial upgrade probe did not finish")
	{
		got := calls.Load()
		require.EqualValues(t, 2, got, "probe calls = %d, want one h2/h3 pair", got)
	}
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeOff, phase, "phase = %v, want off when h2 and h3 probes are equal", phase)
	}
}

// 启动后的首轮质量探针不等空闲：h2/h3 都超过空闲上限时也完成成对测量并写入质量样本；
// 消耗后恢复空闲门控，下一轮到期仍忙时只累计跳过，不再重复强制。
func TestStartupProbeBypassesIdleGateOnce(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.advertise()
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = time.Time{}
	h.tr.ctl.mu.Unlock()
	h.primary.stats.ActiveStreams = config.H3UpgradeIdleMaxStreams + 1
	{
		_, err := h.tr.secondaryTransport()
		require.NoError(t, err, "secondaryTransport")
	}
	h.secondary.stats.ActiveStreams = config.H3UpgradeIdleMaxStreams + 1
	h.tr.runner.probeSpeed = func() (int64, int64) {
		return config.H3UpgradeIdleMaxUploadBPS + 1, config.H3UpgradeIdleMaxDownloadBPS + 1
	}
	var calls atomic.Int32
	h.tr.runner.probeFn = func(context.Context, transport.Transport) probeOutcome {
		calls.Add(1)
		return outcomeOK(20<<20, 60*time.Millisecond)
	}

	h.tr.ctl.upgradeTick(base.Add(2 * time.Second))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		h.tr.ctl.mu.Lock()
		inFlight := h.tr.ctl.st.probeInFlight
		h2probe := h.tr.ctl.st.quality.h2.probe.valid
		h3probe := h.tr.ctl.st.quality.h3.probe.valid
		h.tr.ctl.mu.Unlock()
		assert.False(c, inFlight, "probe still in flight")
		assert.True(c, h2probe, "h2 probe result missing")
		assert.True(c, h3probe, "h3 probe result missing")
	}, 3*time.Second, 5*time.Millisecond, "startup probe did not finish while busy")
	{
		got := calls.Load()
		require.EqualValues(t, 2, got, "startup probe calls = %d, want one h2/h3 pair while busy", got)
	}
	up := h.tr.Stats().H3Upgrade
	require.False(t, up == nil || !up.ProbePaired || up.ProbeIdleSkips != 0, "startup probe stats = %+v, want paired samples and no idle skip", up)
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeOff, phase, "phase = %v, want off with equal h2/h3 quality", phase)
	}
	h.tr.ctl.mu.Lock()
	pending := h.tr.ctl.st.startupProbePending
	next := h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	require.False(t, pending, "startup probe must be consumed after its first launch")
	require.True(t, next.After(time.Now()), "next probe = %v, want a scheduled future probe", next)

	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = time.Now().Add(-time.Second)
	h.tr.ctl.mu.Unlock()
	h.tr.ctl.upgradeTick(time.Now())
	{
		got := calls.Load()
		require.EqualValues(t, 2, got, "probe calls after due while busy = %d, want the idle gate to hold the next round", got)
	}
	{
		up = h.tr.Stats().H3Upgrade
		require.False(t, up == nil || up.ProbeIdleSkips != 1, "stats after the second busy round = %+v, want one idle skip", up)
	}
}

// 启动强制探针仍以 Alt-Svc 为前提：能力还没宣告时不能盲探，也不能提前消费这一次机会。
func TestStartupProbeWaitsForAltSvcAdvertisement(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = time.Time{}
	h.tr.ctl.mu.Unlock()
	h.primary.stats.ActiveStreams = config.H3UpgradeIdleMaxStreams + 1
	var calls atomic.Int32
	h.tr.runner.probeFn = func(context.Context, transport.Transport) probeOutcome {
		calls.Add(1)
		return outcomeOK(1<<20, 60*time.Millisecond)
	}

	h.tr.ctl.upgradeTick(base.Add(time.Second))
	{
		got := calls.Load()
		require.EqualValues(t, 0, got, "probe calls without Alt-Svc = %d, want 0", got)
	}
	{
		up := h.tr.Stats().H3Upgrade
		require.False(t, up == nil || up.BlockedReason != "server does not advertise h3", "blocked reason before Alt-Svc = %+v", up)
	}
	h.tr.ctl.mu.Lock()
	pending := h.tr.ctl.st.startupProbePending
	h.tr.ctl.mu.Unlock()
	require.True(t, pending, "startup probe must not be consumed before the server advertises h3")

	h.advertise()
	h.tr.ctl.upgradeTick(base.Add(2 * time.Second))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		h.tr.ctl.mu.Lock()
		inFlight := h.tr.ctl.st.probeInFlight
		h2probe := h.tr.ctl.st.quality.h2.probe.valid
		h3probe := h.tr.ctl.st.quality.h3.probe.valid
		h.tr.ctl.mu.Unlock()
		assert.False(c, inFlight, "probe still in flight")
		assert.True(c, h2probe, "h2 probe result missing")
		assert.True(c, h3probe, "h3 probe result missing")
	}, 3*time.Second, 5*time.Millisecond, "startup probe after Alt-Svc did not finish while busy")
	{
		got := calls.Load()
		require.EqualValues(t, 2, got, "startup probe calls after Alt-Svc = %d, want one h2/h3 pair while busy", got)
	}
	{
		up := h.tr.Stats().H3Upgrade
		require.False(t, up == nil || !up.ProbePaired, "startup probe stats after Alt-Svc = %+v, want paired samples", up)
	}
}

// 启动强制探针失败后只安排短退避：不立即重试，也不获得跳过空闲门控的资格。
func TestStartupProbeFailureSchedulesRetryWithoutBypassingIdleGate(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.advertise()
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = time.Time{}
	h.tr.ctl.mu.Unlock()
	h.primary.stats.ActiveStreams = config.H3UpgradeIdleMaxStreams + 1
	var calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(20<<20, 60*time.Millisecond)
		}
		return outcomeFailed()
	}

	h.tr.ctl.upgradeTick(base.Add(time.Second))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		h.tr.ctl.mu.Lock()
		inFlight := h.tr.ctl.st.probeInFlight
		h2probe := h.tr.ctl.st.quality.h2.probe.valid
		h3probeFailed := h.tr.ctl.st.quality.h3.probeFailed
		h.tr.ctl.mu.Unlock()
		assert.False(c, inFlight, "probe still in flight")
		assert.True(c, h2probe, "h2 probe result missing")
		assert.True(c, h3probeFailed, "h3 probe failure missing")
	}, 3*time.Second, 5*time.Millisecond, "failed startup probe did not finish")
	{
		got := calls.Load()
		require.EqualValues(t, 2, got, "startup probe calls = %d, want one failed h2/h3 pair", got)
	}
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeOff, phase, "phase = %v, want off after the failed h3 probe", phase)
	}
	h.tr.ctl.mu.Lock()
	pending := h.tr.ctl.st.startupProbePending
	retryPending := h.tr.ctl.st.retryProbePending
	retryCount := h.tr.ctl.st.probeRetryCount
	next := h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	require.False(t, pending, "failed startup probe must still consume its one-time opportunity")
	require.False(t, retryPending, "failed startup probe must not gain the idle-bypassing retry")
	require.Equal(t, 1, retryCount, "retry count = %d, want 1 after the failed h3 probe", retryCount)
	{
		remaining := time.Until(next)
		require.False(t, remaining <= 0 || remaining > config.H3UpgradeProbeRetryBase, "next probe in %v, want a future retry within %v", remaining, config.H3UpgradeProbeRetryBase)
	}
	h.tr.ctl.upgradeTick(time.Now())
	{
		got := calls.Load()
		require.EqualValues(t, 2, got, "probe calls after the failed startup probe = %d, want no immediate retry", got)
	}
}

// off 相位 h2 成功而 h3 失败的周期轮次按 30s/60s/2m/4m 退避；预算耗尽后保持耗尽，回到常态间隔。
func TestOffPhaseH3ProbeFailureRetryBackoff(t *testing.T) {
	h := newUpgradeHarness(t)
	h.tr.ctl.setTuning(func(c *controller) { c.probeInterval = 30 * time.Minute })
	base := time.Now()
	h.prime(base)
	h.advertise()
	at := base.Add(time.Second)
	wantBackoff := config.H3UpgradeProbeRetryBase
	for attempt := 1; attempt <= config.H3UpgradeProbeRetryLimit; attempt++ {
		h.tr.ctl.mu.Lock()
		h.tr.ctl.st.nextProbeAt = at.Add(h.tr.ctl.probeInterval) // 模拟发起时设置的常态排期
		h.tr.ctl.mu.Unlock()
		h.injectProbe(at, outcomeOK(1<<20, 60*time.Millisecond), outcomeFailed())
		h.tr.ctl.mu.Lock()
		count, backoff, next := h.tr.ctl.st.probeRetryCount, retryBackoffFor(h.tr.ctl.st.probeRetryCount), h.tr.ctl.st.nextProbeAt
		h.tr.ctl.mu.Unlock()
		{
			phase := phaseOf(h.tr)
			require.Equal(t, upgradeOff, phase, "phase = %v, want off after an h3-only failed probe", phase)
		}
		require.False(t, count != attempt || backoff != wantBackoff, "attempt %d: retry count=%d backoff=%v, want count=%d backoff=%v", attempt, count, backoff, attempt, wantBackoff)
		wantNext := at.Add(wantBackoff)
		require.True(t, next.Equal(wantNext), "attempt %d: next probe = %v, want %v", attempt, next, wantNext)
		at = wantNext
		wantBackoff = min(wantBackoff*2, config.H3UpgradeProbeRetryMax)
	}

	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = at.Add(h.tr.ctl.probeInterval)
	h.tr.ctl.mu.Unlock()
	h.injectProbe(at, outcomeOK(1<<20, 60*time.Millisecond), outcomeFailed())
	h.tr.ctl.mu.Lock()
	count, backoff, next := h.tr.ctl.st.probeRetryCount, retryBackoffFor(h.tr.ctl.st.probeRetryCount), h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	wantLastBackoff := min(config.H3UpgradeProbeRetryBase<<(config.H3UpgradeProbeRetryLimit-1), config.H3UpgradeProbeRetryMax)
	require.False(t, count != config.H3UpgradeProbeRetryLimit || backoff != wantLastBackoff, "retry budget exhausted: count=%d backoff=%v, want %d/%v", count, backoff, config.H3UpgradeProbeRetryLimit, wantLastBackoff)
	{
		want := at.Add(h.tr.ctl.probeInterval)
		require.True(t, next.Equal(want), "next probe after exhausting retries = %v, want regular cadence %v", next, want)
	}

	// 后续常态探针仍失败时不能每个周期重新获得 4 次短重试。
	nextAt := at.Add(h.tr.ctl.probeInterval)
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = nextAt.Add(h.tr.ctl.probeInterval)
	h.tr.ctl.mu.Unlock()
	h.injectProbe(nextAt, outcomeOK(1<<20, 60*time.Millisecond), outcomeFailed())
	h.tr.ctl.mu.Lock()
	count, backoff, next = h.tr.ctl.st.probeRetryCount, retryBackoffFor(h.tr.ctl.st.probeRetryCount), h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	require.False(t, count != config.H3UpgradeProbeRetryLimit || backoff != wantLastBackoff, "after regular cadence failure: count=%d backoff=%v, want exhausted %d/%v", count, backoff, config.H3UpgradeProbeRetryLimit, wantLastBackoff)
	{
		want := nextAt.Add(h.tr.ctl.probeInterval)
		require.True(t, next.Equal(want), "next probe after regular cadence failure = %v, want %v", next, want)
	}

	// h3 恢复后清零；之后再次失败重新从 30s 开始短退避。
	successAt := nextAt.Add(h.tr.ctl.probeInterval)
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = successAt.Add(h.tr.ctl.probeInterval)
	h.tr.ctl.mu.Unlock()
	h.injectProbe(successAt, outcomeOK(20<<20, 60*time.Millisecond), outcomeOK(1<<20, 100*time.Millisecond))
	h.tr.ctl.mu.Lock()
	count, backoff = h.tr.ctl.st.probeRetryCount, retryBackoffFor(h.tr.ctl.st.probeRetryCount)
	h.tr.ctl.mu.Unlock()
	require.False(t, count != 0 || backoff != 0, "retry state after h3 recovery = %d/%v, want 0/0", count, backoff)
	failAt := successAt.Add(h.tr.ctl.probeInterval)
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = failAt.Add(h.tr.ctl.probeInterval)
	h.tr.ctl.mu.Unlock()
	h.injectProbe(failAt, outcomeOK(20<<20, 60*time.Millisecond), outcomeFailed())
	h.tr.ctl.mu.Lock()
	count, backoff, next = h.tr.ctl.st.probeRetryCount, retryBackoffFor(h.tr.ctl.st.probeRetryCount), h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	require.False(t, count != 1 || backoff != config.H3UpgradeProbeRetryBase || !next.Equal(failAt.Add(config.H3UpgradeProbeRetryBase)), "retry after h3 recovery: count=%d backoff=%v next=%v, want 1/%v/%v", count, backoff, next, config.H3UpgradeProbeRetryBase, failAt.Add(config.H3UpgradeProbeRetryBase))
}

// 启动首轮 H3 探针成功但质量不达标时，只在这一轮植入短退避序列；后续同序列的配对探针
// 仍不达标继续按 30s/60s/2m/4m 消耗预算，预算耗尽后回到常态节奏。
func TestStartupQualityMissSeedsRetrySequenceOnce(t *testing.T) {
	h := newUpgradeHarness(t)
	h.tr.ctl.setTuning(func(c *controller) { c.probeInterval = 30 * time.Minute })
	base := time.Now()
	h.prime(base)
	h.advertise()
	at := base.Add(time.Second)
	h2OK := outcomeOK(300<<10, 236*time.Millisecond)
	h3Low := outcomeOK(200<<10, 367*time.Millisecond)
	startup := probeRoundLaunch{phase: upgradeOff, epoch: h.tr.ctl.stateSnapshot().upgradeEpoch, startup: true}
	h.injectProbeFrom(at, h2OK, h3Low, startup)
	h.tr.ctl.mu.Lock()
	count, backoff, quality, next := h.tr.ctl.st.probeRetryCount, retryBackoffFor(h.tr.ctl.st.probeRetryCount), h.tr.ctl.st.probeRetryQuality, h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	require.False(t, count != 1 || backoff != config.H3UpgradeProbeRetryBase || !quality, "startup quality miss: count=%d backoff=%v quality=%v, want 1/%v/true", count, backoff, quality, config.H3UpgradeProbeRetryBase)
	{
		want := at.Add(config.H3UpgradeProbeRetryBase)
		require.True(t, next.Equal(want), "startup quality retry next = %v, want %v", next, want)
	}

	nextAt := next
	for step, wantBackoff := range []time.Duration{2 * config.H3UpgradeProbeRetryBase, 4 * config.H3UpgradeProbeRetryBase, 8 * config.H3UpgradeProbeRetryBase} {
		h.tr.ctl.mu.Lock()
		h.tr.ctl.st.nextProbeAt = nextAt.Add(h.tr.ctl.probeInterval)
		h.tr.ctl.mu.Unlock()
		h.injectProbe(nextAt, h2OK, h3Low)
		h.tr.ctl.mu.Lock()
		count, backoff, quality, next = h.tr.ctl.st.probeRetryCount, retryBackoffFor(h.tr.ctl.st.probeRetryCount), h.tr.ctl.st.probeRetryQuality, h.tr.ctl.st.nextProbeAt
		h.tr.ctl.mu.Unlock()
		require.False(t, count != step+2 || backoff != wantBackoff || !quality, "step %d: count=%d backoff=%v quality=%v, want %d/%v/true", step, count, backoff, quality, step+2, wantBackoff)
		{
			want := nextAt.Add(wantBackoff)
			require.True(t, next.Equal(want), "step %d: next = %v, want %v", step, next, want)
		}
		nextAt = next
	}

	// 第 5 次连续质量不达标：预算用尽，回到 60 分钟常态节奏，且计数不再清零。
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = nextAt.Add(h.tr.ctl.probeInterval)
	h.tr.ctl.mu.Unlock()
	h.injectProbe(nextAt, h2OK, h3Low)
	h.tr.ctl.mu.Lock()
	count, backoff, quality, next = h.tr.ctl.st.probeRetryCount, retryBackoffFor(h.tr.ctl.st.probeRetryCount), h.tr.ctl.st.probeRetryQuality, h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	wantLastBackoff := min(config.H3UpgradeProbeRetryBase<<(config.H3UpgradeProbeRetryLimit-1), config.H3UpgradeProbeRetryMax)
	require.False(t, count != config.H3UpgradeProbeRetryLimit || backoff != wantLastBackoff || !quality, "exhausted quality retry: count=%d backoff=%v quality=%v, want %d/%v/true", count, backoff, quality, config.H3UpgradeProbeRetryLimit, wantLastBackoff)
	{
		want := nextAt.Add(h.tr.ctl.probeInterval)
		require.True(t, next.Equal(want), "next after quality retry exhausted = %v, want %v", next, want)
	}
}

// 真实启动强制探针链路也要把 startup 标记带到质量判定：繁忙时首轮 H3 质量不达标同样植入重试。
func TestStartupQualityMissAfterRealProbeSeedsRetry(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.advertise()
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.startupProbePending = true
	h.tr.ctl.st.nextProbeAt = time.Time{}
	h.tr.ctl.mu.Unlock()
	h.primary.stats.ActiveStreams = config.H3UpgradeIdleMaxStreams + 1
	var calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(300<<10, 236*time.Millisecond)
		}
		return outcomeOK(200<<10, 367*time.Millisecond)
	}
	h.tr.ctl.upgradeTick(base.Add(time.Second))
	h.waitProbeCalls(t, &calls, 2)
	h.tr.ctl.mu.Lock()
	count, backoff, quality, next, startupPending := h.tr.ctl.st.probeRetryCount, retryBackoffFor(h.tr.ctl.st.probeRetryCount), h.tr.ctl.st.probeRetryQuality, h.tr.ctl.st.nextProbeAt, h.tr.ctl.st.startupProbePending
	h.tr.ctl.mu.Unlock()
	require.False(t, count != 1 || backoff != config.H3UpgradeProbeRetryBase || !quality || startupPending, "startup probe retry state: count=%d backoff=%v quality=%v startupPending=%v, want 1/%v/true/false", count, backoff, quality, startupPending, config.H3UpgradeProbeRetryBase)
	{
		remaining := time.Until(next)
		require.False(t, remaining <= 0 || remaining > config.H3UpgradeProbeRetryBase, "next probe in %v, want a short retry within %v", remaining, config.H3UpgradeProbeRetryBase)
	}
}

// 启动首轮质量不达标才允许植入序列；非启动首轮的质量不达标仍按常态 60 分钟排期。
func TestNonStartupQualityMissDoesNotSeedRetry(t *testing.T) {
	cases := []struct {
		name   string
		h2, h3 probeOutcome
	}{
		{"h3 below floor", outcomeOK(300<<10, 236*time.Millisecond), outcomeOK(200<<10, 367*time.Millisecond)},
		{"h3 not clearly better", outcomeOK(2<<20, 60*time.Millisecond), outcomeOK(2<<20, 70*time.Millisecond)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newUpgradeHarness(t)
			base := time.Now()
			h.prime(base)
			h.advertise()
			at := base.Add(time.Second)
			h.tr.ctl.mu.Lock()
			h.tr.ctl.st.nextProbeAt = at.Add(h.tr.ctl.probeInterval)
			h.tr.ctl.mu.Unlock()
			h.injectProbe(at, tc.h2, tc.h3)
			h.tr.ctl.mu.Lock()
			count, backoff, quality, next := h.tr.ctl.st.probeRetryCount, retryBackoffFor(h.tr.ctl.st.probeRetryCount), h.tr.ctl.st.probeRetryQuality, h.tr.ctl.st.nextProbeAt
			h.tr.ctl.mu.Unlock()
			{
				phase := phaseOf(h.tr)
				require.Equal(t, upgradeOff, phase, "phase = %v, want off", phase)
			}
			require.False(t, count != 0 || backoff != 0 || quality, "non-startup quality miss seeded retry: count=%d backoff=%v quality=%v", count, backoff, quality)
			{
				want := at.Add(h.tr.ctl.probeInterval)
				require.True(t, next.Equal(want), "next probe = %v, want regular schedule %v", next, want)
			}
		})
	}
}

// 短退避只提前排期：到期时仍受空闲门控阻挡；空闲后新一轮成功探针会清零重试状态。
func TestOffPhaseH3ProbeRetryRespectsIdleGateAndResetsOnSuccess(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.advertise()
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.startupProbePending = false
	h.tr.ctl.mu.Unlock()
	at := base.Add(time.Second)
	h.injectProbe(at, outcomeOK(config.H3UpgradeH2SlowThreshold-1, 60*time.Millisecond), outcomeFailed())
	h.tr.ctl.mu.Lock()
	next := h.tr.ctl.st.nextProbeAt
	retryPending := h.tr.ctl.st.retryProbePending
	h.tr.ctl.mu.Unlock()
	require.False(t, retryPending, "off-phase probe retry must not bypass the idle gate")
	{
		want := at.Add(config.H3UpgradeProbeRetryBase)
		require.True(t, next.Equal(want), "retry schedule = %v, want %v", next, want)
	}

	h.primary.stats.ActiveStreams = config.H3UpgradeIdleMaxStreams + 1
	var calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(config.H3UpgradeH2SlowThreshold-1, 60*time.Millisecond)
		}
		return outcomeOK(1<<20, 60*time.Millisecond)
	}
	h.tr.ctl.upgradeTick(next)
	{
		got := calls.Load()
		require.EqualValues(t, 0, got, "probe calls while busy = %d, want 0", got)
	}
	h.tr.ctl.mu.Lock()
	nextUnchanged := h.tr.ctl.st.nextProbeAt.Equal(next)
	skips := h.tr.ctl.st.probeIdleSkips
	h.tr.ctl.mu.Unlock()
	require.False(t, !nextUnchanged || skips == 0, "busy retry: next unchanged=%v idle skips=%d, want true/>0", nextUnchanged, skips)

	h.primary.stats.ActiveStreams = 0
	h.tr.ctl.upgradeTick(next.Add(time.Second))
	h.waitProbeCalls(t, &calls, 2)
	h.tr.ctl.mu.Lock()
	count, backoff := h.tr.ctl.st.probeRetryCount, retryBackoffFor(h.tr.ctl.st.probeRetryCount)
	h.tr.ctl.mu.Unlock()
	require.False(t, count != 0 || backoff != 0, "retry state after successful pair: count=%d backoff=%v, want 0/0", count, backoff)
}

// h3 探针无结论也不能让 off 相位空等常态间隔。
func TestOffPhaseH3InconclusiveProbeSchedulesRetry(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.advertise()
	at := base.Add(time.Second)
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = at.Add(h.tr.ctl.probeInterval)
	h.tr.ctl.mu.Unlock()
	h.injectProbe(at, outcomeOK(1<<20, 60*time.Millisecond), probeOutcome{status: probeInconclusive})
	h.tr.ctl.mu.Lock()
	count, backoff, next := h.tr.ctl.st.probeRetryCount, retryBackoffFor(h.tr.ctl.st.probeRetryCount), h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	require.False(t, count != 1 || backoff != config.H3UpgradeProbeRetryBase || !next.Equal(at.Add(config.H3UpgradeProbeRetryBase)), "inconclusive h3 probe retry: count=%d backoff=%v next=%v", count, backoff, next)
}

// off 相位的 h2 常态探测不被 h3 探针冷却拖住。
func TestOffPhaseH2PeriodicIgnoresH3ProbeCooldown(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.advertise()
	h.tr.ctl.updateState(func(s *state) {
		s.startupProbePending = false
		s.h3Seen = true
	})
	at := base.Add(time.Second)
	cooldownUntil := at.Add(5 * time.Minute)
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = at.Add(h.tr.ctl.probeInterval)
	h.tr.ctl.st.h3ProbeCooldownUntil = time.Unix(0, cooldownUntil.UnixNano())
	h.tr.ctl.mu.Unlock()
	h.injectProbe(at, outcomeOK(1<<20, 60*time.Millisecond), outcomeFailed())
	retryAt := h.tr.ctl.stateSnapshot().nextProbeAt
	st := h.tr.ctl.stateSnapshot()
	scheduled, _ := probeScheduleOf(&st, h.tr.ctl, h.tr.ctl.observe(at), at)
	{
		want := at.Add(config.H3UpgradeProbeRetryBase)
		require.True(t, retryAt.Equal(want), "retry nextProbeAt = %v, want %v", retryAt, want)
	}
	require.True(t, scheduled.Equal(retryAt), "scheduled probe = %v, want h2 retry time %v (h3 cooldown %v must not block)", scheduled, retryAt, cooldownUntil)
}

// 共享失败或 h2 自己失败时没有 h3 单侧归因，不加速下一轮。
func TestOffPhaseH3ProbeRetryRequiresH2Success(t *testing.T) {
	base := time.Now()
	cases := []struct {
		name   string
		h2, h3 probeOutcome
	}{
		{"both failed", outcomeFailed(), outcomeFailed()},
		{"h2 failed h3 ok", outcomeFailed(), outcomeOK(2<<20, 70*time.Millisecond)},
		{"h2 inconclusive h3 failed", probeOutcome{status: probeInconclusive}, outcomeFailed()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newUpgradeHarness(t)
			h.prime(base)
			h.advertise()
			at := base.Add(time.Second)
			h.tr.ctl.mu.Lock()
			h.tr.ctl.st.nextProbeAt = at.Add(h.tr.ctl.probeInterval)
			h.tr.ctl.mu.Unlock()
			h.injectProbe(at, tc.h2, tc.h3)
			h.tr.ctl.mu.Lock()
			count, backoff, next := h.tr.ctl.st.probeRetryCount, retryBackoffFor(h.tr.ctl.st.probeRetryCount), h.tr.ctl.st.nextProbeAt
			h.tr.ctl.mu.Unlock()
			require.False(t, count != 0 || backoff != 0, "retry state = %d/%v, want 0/0", count, backoff)
			wantNext := at.Add(h.tr.ctl.probeInterval)
			if phaseOf(h.tr) == upgradeTrial {
				wantNext = at.Add(h.tr.ctl.trialProbeInterval)
			}
			require.True(t, next.Equal(wantNext), "next probe = %v, want regular schedule %v", next, wantNext)
		})
	}
}

// 限流与端点不支持沿用各自的退避/冷却，不触发短退避，也不重置已消耗的重试预算。
func TestOffPhaseH3ProbeRetryNotUsedForRateLimitOrUnsupported(t *testing.T) {
	base := time.Now()
	t.Run("rate limited", func(t *testing.T) {
		h := newUpgradeHarness(t)
		h.prime(base)
		h.advertise()
		at := base.Add(time.Second)
		h.injectProbe(at, outcomeOK(1<<20, 60*time.Millisecond), outcomeFailed())
		h.tr.ctl.mu.Lock()
		retryAt := h.tr.ctl.st.nextProbeAt
		h.tr.ctl.st.nextProbeAt = retryAt.Add(h.tr.ctl.probeInterval)
		h.tr.ctl.mu.Unlock()
		h.injectProbe(retryAt, outcomeOK(1<<20, 60*time.Millisecond), probeOutcome{status: probeRateLimited})
		h.tr.ctl.mu.Lock()
		count, retryBackoff := h.tr.ctl.st.probeRetryCount, retryBackoffFor(h.tr.ctl.st.probeRetryCount)
		backoff, next := h.tr.ctl.st.probeBackoff, h.tr.ctl.st.nextProbeAt
		h.tr.ctl.mu.Unlock()
		require.False(t, count != 1 || retryBackoff != config.H3UpgradeProbeRetryBase, "retry state after rate limit = %d/%v, want 1/%v", count, retryBackoff, config.H3UpgradeProbeRetryBase)
		require.False(t, backoff != h.tr.ctl.probeInterval || !next.Equal(retryAt.Add(backoff)), "rate limit backoff=%v next=%v, want first backoff at probe interval", backoff, next)
	})
	t.Run("probe unsupported", func(t *testing.T) {
		h := newUpgradeHarness(t)
		h.prime(base)
		h.advertise()
		at := base.Add(time.Second)
		h.injectProbe(at, outcomeOK(1<<20, 60*time.Millisecond), outcomeFailed())
		h.tr.ctl.mu.Lock()
		retryAt := h.tr.ctl.st.nextProbeAt
		h.tr.ctl.st.nextProbeAt = retryAt.Add(h.tr.ctl.probeInterval)
		h.tr.ctl.mu.Unlock()
		h.injectProbe(retryAt, outcomeOK(1<<20, 60*time.Millisecond), probeOutcome{status: probeUnsupported})
		h.tr.ctl.mu.Lock()
		count, retryBackoff, next := h.tr.ctl.st.probeRetryCount, retryBackoffFor(h.tr.ctl.st.probeRetryCount), h.tr.ctl.st.nextProbeAt
		h.tr.ctl.mu.Unlock()
		require.False(t, count != 1 || retryBackoff != config.H3UpgradeProbeRetryBase, "retry state after unsupported = %d/%v, want 1/%v", count, retryBackoff, config.H3UpgradeProbeRetryBase)
		{
			want := retryAt.Add(h.tr.ctl.probeInterval)
			require.True(t, next.Equal(want), "next probe after unsupported = %v, want regular schedule %v", next, want)
		}
		require.True(t, h.tr.ctl.probeEndpointUnsupported(retryAt.Add(time.Second)), "probe endpoint must stay in its own cooldown")
	})
}

// 重试只属于 off 相位：trial/upgraded 的节奏及升级回退后的冷却排期不能被它提前。
func TestOffPhaseProbeRetryNotUsedOutsideOffPhase(t *testing.T) {
	base := time.Now()
	h := newUpgradeHarness(t)
	start := h.startRepairTrial(t, base)
	h.tr.ctl.mu.Lock()
	trialNext := h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	h.injectProbe(start.Add(time.Second), outcomeOK(20<<10, 60*time.Millisecond), outcomeFailed())
	h.tr.ctl.mu.Lock()
	count, backoff, next := h.tr.ctl.st.probeRetryCount, retryBackoffFor(h.tr.ctl.st.probeRetryCount), h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	require.False(t, count != 0 || backoff != 0, "trial retry state = %d/%v, want 0/0", count, backoff)
	require.True(t, next.Equal(trialNext), "trial next probe = %v, want unchanged %v", next, trialNext)

	up := newUpgradeHarness(t)
	base = time.Now()
	up.startUpgraded(t, base)
	at := base.Add(time.Minute)
	for i := range config.HTTP3RescueFailThreshold {
		up.injectProbe(at.Add(time.Duration(i)*15*time.Second), outcomeOK(20<<10, 60*time.Millisecond), outcomeFailed())
	}
	{
		phase := phaseOf(up.tr)
		require.Equal(t, upgradeOff, phase, "phase = %v, want off after repeated h3-only failures during upgrade", phase)
	}
	up.tr.ctl.mu.Lock()
	count, backoff, next = up.tr.ctl.st.probeRetryCount, retryBackoffFor(up.tr.ctl.st.probeRetryCount), up.tr.ctl.st.nextProbeAt
	retryPending := up.tr.ctl.st.retryProbePending
	up.tr.ctl.mu.Unlock()
	require.False(t, count != 0 || backoff != 0, "reverted retry state = %d/%v, want 0/0", count, backoff)
	require.True(t, retryPending, "reverting from upgraded must keep the existing cooldown retry")
	wantNext := at.Add(15 * time.Second).Add(config.H3UpgradeCooldown)
	require.True(t, next.Equal(wantNext), "next probe after revert = %v, want cooldown schedule %v", next, wantNext)
}

// trial 探针在飞时 trial 超时回退，迟到结果不能当成 off 单侧失败提前排期或消费冷却重试。
func TestLateTrialProbeResultDoesNotOverrideRevertCooldown(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	start := h.startRepairTrial(t, base)
	launchEpoch := h.tr.ctl.stateSnapshot().upgradeEpoch
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.probeInFlight = true
	h.tr.ctl.mu.Unlock()
	timeoutAt := start.Add(config.H3UpgradeTrialTimeout)
	h.tr.ctl.upgradeTick(timeoutAt)
	h.tr.ctl.mu.Lock()
	phase := phaseOfLocked(h.tr)
	cooldownNext := h.tr.ctl.st.nextProbeAt
	pending := h.tr.ctl.st.retryProbePending
	h.tr.ctl.mu.Unlock()
	require.False(t, phase != upgradeOff || !pending, "phase=%v retryProbePending=%v, want off with cooldown retry", phase, pending)
	wantNext := timeoutAt.Add(config.H3UpgradeCooldown)
	require.True(t, cooldownNext.Equal(wantNext), "next probe after trial timeout = %v, want %v", cooldownNext, wantNext)

	lateAt := timeoutAt.Add(time.Second)
	h.injectProbeFrom(lateAt, outcomeOK(20<<20, 60*time.Millisecond), outcomeFailed(),
		probeRoundLaunch{phase: upgradeTrial, epoch: launchEpoch})
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.probeInFlight = false
	next := h.tr.ctl.st.nextProbeAt
	pending = h.tr.ctl.st.retryProbePending
	count := h.tr.ctl.st.probeRetryCount
	h.tr.ctl.mu.Unlock()
	require.False(t, !next.Equal(wantNext) || !pending || count != 0, "late trial result: next=%v pending=%v count=%d, want next=%v pending=true count=0", next, pending, count, wantNext)

	h.primary.stats.ActiveStreams = config.H3UpgradeIdleMaxStreams + 1
	var calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, _ transport.Transport) probeOutcome {
		calls.Add(1)
		return outcomeOK(20<<20, 60*time.Millisecond)
	}
	h.tr.ctl.upgradeTick(lateAt.Add(config.H3UpgradeProbeRetryBase))
	{
		got := calls.Load()
		require.EqualValues(t, 0, got, "probe calls at the old short-retry time = %d, want 0 before cooldown ends", got)
	}
}

// 探针在 off 发起后经历 trial 进入与回退，即使完成时又是 off，旧调度代也不能获得短重试。
func TestLateOffProbeAcrossTrialReentryDoesNotScheduleRetry(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.advertise()
	launch := probeRoundLaunch{phase: upgradeOff, epoch: h.tr.ctl.stateSnapshot().upgradeEpoch}
	start := h.startRepairTrial(t, base)
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.probeInFlight = true
	h.tr.ctl.mu.Unlock()
	timeoutAt := start.Add(config.H3UpgradeTrialTimeout)
	h.tr.ctl.upgradeTick(timeoutAt)
	h.tr.ctl.mu.Lock()
	cooldownNext := h.tr.ctl.st.nextProbeAt
	pending := h.tr.ctl.st.retryProbePending
	h.tr.ctl.mu.Unlock()
	require.True(t, pending, "trial timeout revert must leave the cooldown retry pending")

	h.injectProbeFrom(timeoutAt.Add(time.Second), outcomeOK(20<<20, 60*time.Millisecond), outcomeFailed(), launch)
	h.tr.ctl.mu.Lock()
	next := h.tr.ctl.st.nextProbeAt
	count := h.tr.ctl.st.probeRetryCount
	pending = h.tr.ctl.st.retryProbePending
	h.tr.ctl.st.probeInFlight = false
	h.tr.ctl.mu.Unlock()
	require.False(t, !next.Equal(cooldownNext) || !pending || count != 0, "late off probe across trial: next=%v pending=%v count=%d, want next=%v pending=true count=0", next, pending, count, cooldownNext)
}

// 空闲门控上限放宽为每条路径 64 条活跃流、上传 64 KiB/s、下载 256 KiB/s；等于上限放行，超过才拦截。
func TestProbeIdleGateLimitsAndReasons(t *testing.T) {
	require.False(t, config.H3UpgradeIdleMaxStreams != 64 ||
		config.H3UpgradeIdleMaxUploadBPS != 64<<10 ||
		config.H3UpgradeIdleMaxDownloadBPS != 256<<10, "idle limits = streams %d, upload %d, download %d; want 64 / 64KiB / 256KiB", config.H3UpgradeIdleMaxStreams, config.H3UpgradeIdleMaxUploadBPS, config.H3UpgradeIdleMaxDownloadBPS)
	h := newUpgradeHarness(t)
	{
		_, err := h.tr.secondaryTransport()
		require.NoError(t, err, "secondaryTransport")
	}
	{
		got := h.tr.runner.probeIdleBlock()
		require.Empty(t, got, "idle block at zero load = %q", got)
	}
	h.primary.stats.ActiveStreams = config.H3UpgradeIdleMaxStreams
	{
		got := h.tr.runner.probeIdleBlock()
		require.Empty(t, got, "idle block at the h2 stream limit = %q", got)
	}
	h.primary.stats.ActiveStreams++
	{
		got, want := h.tr.runner.probeIdleBlock(), "client busy: h2 active streams above 64"
		require.Equal(t, want, got, "h2 stream busy reason = %q, want %q", got, want)
	}
	h.primary.stats.ActiveStreams = 0
	h.secondary.stats.ActiveStreams = config.H3UpgradeIdleMaxStreams + 1
	{
		got, want := h.tr.runner.probeIdleBlock(), "client busy: h3 active streams above 64"
		require.Equal(t, want, got, "h3 stream busy reason = %q, want %q", got, want)
	}
	h.secondary.stats.ActiveStreams = 0
	h.tr.runner.probeSpeed = func() (int64, int64) {
		return config.H3UpgradeIdleMaxUploadBPS, config.H3UpgradeIdleMaxDownloadBPS
	}
	{
		got := h.tr.runner.probeIdleBlock()
		require.Empty(t, got, "idle block at the speed limits = %q", got)
	}
	h.tr.runner.probeSpeed = func() (int64, int64) { return config.H3UpgradeIdleMaxUploadBPS + 1, 0 }
	{
		got, want := h.tr.runner.probeIdleBlock(), "client busy: upload above 64 KiB/s"
		require.Equal(t, want, got, "upload busy reason = %q, want %q", got, want)
	}
	h.tr.runner.probeSpeed = func() (int64, int64) { return 0, config.H3UpgradeIdleMaxDownloadBPS + 1 }
	{
		got, want := h.tr.runner.probeIdleBlock(), "client busy: download above 256 KiB/s"
		require.Equal(t, want, got, "download busy reason = %q, want %q", got, want)
	}
}

// blocked_reason 要把空闲门控显示为当前阻塞原因，并随门控条件实时变化；恢复空闲后回到等待探针证据。
func TestUpgradeBlockedReasonShowsProbeIdleGate(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.advertise()
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.startupProbePending = false
	h.tr.ctl.st.nextProbeAt = time.Time{}
	h.tr.ctl.mu.Unlock()
	h.primary.stats.ActiveStreams = config.H3UpgradeIdleMaxStreams + 1
	h.tr.ctl.upgradeTick(base.Add(time.Second))

	up := h.tr.Stats().H3Upgrade
	require.False(t, up == nil || up.BlockedReason != "client busy: h2 active streams above 64", "blocked reason with busy h2 = %+v", up)
	require.False(t, up.ProbeIdleSkips != 1 || up.NextProbeAt != nil, "idle-gated stats = %+v, want one skip and no future schedule", up)
	h.primary.stats.ActiveStreams = 0
	h.tr.runner.probeSpeed = func() (int64, int64) { return config.H3UpgradeIdleMaxUploadBPS + 1, 0 }
	{
		got := h.tr.Stats().H3Upgrade.BlockedReason
		require.Equal(t, "client busy: upload above 64 KiB/s", got, "blocked reason after gate changes to upload = %q", got)
	}
	h.tr.runner.probeSpeed = func() (int64, int64) { return 0, 0 }
	{
		got := h.tr.Stats().H3Upgrade.BlockedReason
		require.Equal(t, "waiting for a fresh h2 probe", got, "blocked reason once idle = %q, want waiting for a fresh h2 probe", got)
	}
}

// h2 判死会终止升级相位，沿用原有 h3 救援路径。
func TestH2DownAbortsUpgrade(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startRepairTrial(t, time.Now())
	h.tr.ctl.markH2Down(errors.New("tcp blocked"))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeOff, phase, "phase = %v, want off after h2 down", phase)
	}
	{
		state := h.tr.Stats().H3State
		require.Equal(t, diag.H3StateActive, state, "H3State = %q, want active (rescue)", state)
	}
	before := h.secondary.opened.Load()
	stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open during h2 down")
	_ = stream.Close()
	require.Equal(t, before+1, h.secondary.opened.Load(), "h2 down must route new streams through the h3 rescue path")
}

// 只有 h2/h3 都相对空闲才发起探针：活跃流或隧道速度超阈值时等待下个判定周期重试。
func TestProbeLaunchWaitsForIdle(t *testing.T) {
	h := newUpgradeHarness(t)
	h.tr.ctl.updateState(func(s *state) { s.startupProbePending = false }) // 启动首轮的强制探针见 TestStartupProbeBypassesIdleGateOnce
	h.advertise()
	h.tr.ctl.updateState(func(s *state) { s.nextProbeAt = time.Time{} })
	var calls atomic.Int32
	h.tr.runner.probeFn = func(context.Context, transport.Transport) probeOutcome {
		calls.Add(1)
		return outcomeOK(1<<20, 60*time.Millisecond)
	}

	h.primary.stats.ActiveStreams = config.H3UpgradeIdleMaxStreams + 1
	h.tr.ctl.upgradeTick(time.Now())
	require.EqualValues(t, 0, calls.Load(), "probe launched with busy h2: calls=%d", calls.Load())
	h.primary.stats.ActiveStreams = 0
	{
		_, err := h.tr.secondaryTransport()
		require.NoError(t, err, "secondaryTransport")
	}
	h.secondary.stats.ActiveStreams = config.H3UpgradeIdleMaxStreams + 1
	h.tr.ctl.upgradeTick(time.Now())
	require.EqualValues(t, 0, calls.Load(), "probe launched with busy h3: calls=%d", calls.Load())
	h.secondary.stats.ActiveStreams = 0
	h.tr.runner.probeSpeed = func() (int64, int64) {
		return 0, config.H3UpgradeIdleMaxDownloadBPS + 1
	}
	h.tr.ctl.upgradeTick(time.Now())
	require.EqualValues(t, 0, calls.Load(), "probe launched with busy download: calls=%d", calls.Load())
	h.tr.runner.probeSpeed = func() (int64, int64) {
		return config.H3UpgradeIdleMaxUploadBPS + 1, 0
	}
	h.tr.ctl.upgradeTick(time.Now())
	require.EqualValues(t, 0, calls.Load(), "probe launched with busy upload: calls=%d", calls.Load())
	up := h.tr.Stats().H3Upgrade
	require.False(t, up == nil || up.ProbeIdleSkips != 4 || up.ProbeFloorBPS != int64(config.H3UpgradeMinGoodput), "idle-skip/floor stats = %+v, want 4 skips and floor %d", up, config.H3UpgradeMinGoodput)

	h.tr.runner.probeSpeed = func() (int64, int64) { return 0, 0 }
	h.tr.ctl.upgradeTick(time.Now())
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		h.tr.ctl.mu.Lock()
		inFlight := h.tr.ctl.st.probeInFlight
		h.tr.ctl.mu.Unlock()
		got := calls.Load()
		assert.False(c, inFlight, "probe still in flight")
		assert.EqualValues(c, 1, got, "probe calls = %d, want one h2-only round once idle", got)
	}, 3*time.Second, 5*time.Millisecond)
}

// 探针期间开始有真实流量：整轮作废、不写入质量状态，并留待下个判定周期重试。
func TestProbeRoundDiscardedWhenBusyStarts(t *testing.T) {
	h := newUpgradeHarness(t)
	h.tr.ctl.updateState(func(s *state) { s.startupProbePending = false }) // 这里验证常规空闲门控，不触发启动首轮的强制探针
	h.advertise()
	h.tr.ctl.updateState(func(s *state) { s.nextProbeAt = time.Time{} })
	var calls atomic.Int32
	var busy atomic.Bool
	h.tr.runner.probeSpeed = func() (int64, int64) {
		if busy.Load() {
			return 0, config.H3UpgradeIdleMaxDownloadBPS + 1
		}
		return 0, 0
	}
	h.tr.runner.probeFn = func(context.Context, transport.Transport) probeOutcome {
		if calls.Add(1) == 1 {
			busy.Store(true)
		}
		return outcomeOK(1<<20, 60*time.Millisecond)
	}

	h.tr.ctl.upgradeTick(time.Now())
	require.Eventually(t, func() bool {
		h.tr.ctl.mu.Lock()
		defer h.tr.ctl.mu.Unlock()
		return !h.tr.ctl.st.probeInFlight
	}, 3*time.Second, 5*time.Millisecond, "probe round did not finish after being discarded as busy")
	{
		got := calls.Load()
		require.EqualValues(t, 1, got, "probe calls = %d, want the round aborted after the first path", got)
	}
	h.tr.ctl.mu.Lock()
	defer h.tr.ctl.mu.Unlock()
	require.False(t, h.tr.ctl.st.probeInFlight, "probeInFlight still set after discarded round")
	require.False(t, h.tr.ctl.st.quality.h2.probe.valid || h.tr.ctl.st.quality.h3.probe.valid ||
		h.tr.ctl.st.quality.h2.probe.round != 0 || h.tr.ctl.st.quality.h3.probe.round != 0, "busy round polluted quality: h2=%+v h3=%+v", h.tr.ctl.st.quality.h2.probe, h.tr.ctl.st.quality.h3.probe)
	require.True(t, h.tr.ctl.st.nextProbeAt.IsZero(), "discarded round must retry next tick, nextProbeAt=%v", h.tr.ctl.st.nextProbeAt)
	require.EqualValues(t, 1, h.tr.ctl.st.probeIdleSkips, "probeIdleSkips = %d, want 1 for a discarded busy round", h.tr.ctl.st.probeIdleSkips)
}

// 两条路径都不足测速下限时不启动机会型/修复型升级。
func TestQualitySwitchBelowProbeFloorIsIgnored(t *testing.T) {
	base := time.Now()
	h := newUpgradeHarness(t)
	h.prime(base)
	h.advertise()
	start := base.Add(time.Second)
	h.injectProbe(start, outcomeOK(100<<10, 60*time.Millisecond), outcomeOK(200<<10, 60*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeOff, phase, "phase = %v, want off below probe floor even when h3 is faster", phase)
	}

	repair := newUpgradeHarness(t)
	repair.prime(base)
	repair.advertise()
	repair.injectProbe(start, outcomeFailed(), outcomeOK(200<<10, 80*time.Millisecond))
	{
		phase := phaseOf(repair.tr)
		require.Equal(t, upgradeOff, phase, "phase = %v, want off for repair target below probe floor", phase)
	}
}

// 修复型 trial 中 h3 探针低于测速下限时不计入确认轮次；达到下限后首次确认即晋升。
func TestRepairTrialBelowFloorDoesNotConfirm(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	start := h.startRepairTrial(t, base)
	for i := 1; i <= config.H3UpgradeRevertSamples; i++ {
		at := start.Add(time.Duration(i*15) * time.Second)
		h.injectProbe(at, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(200<<10, 80*time.Millisecond))
	}
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase = %v, want trial; below-floor h3 must not confirm", phase)
	}
	{
		up := h.tr.Stats().H3Upgrade
		require.False(t, up == nil || up.TrialConfirm != 0 || up.TrialReject != 0, "upgrade stats after below-floor probes = %+v, want no verdicts", up)
	}
	at := start.Add(time.Duration(3*15) * time.Second)
	h.injectProbe(at, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeUpgraded, phase, "phase = %v, want upgraded after the first above-floor confirmation", phase)
	}
}

// 已升级 h3 时，h2 探针不足 256 KiB/s 下限不回退；h2 达到 256 KiB/s 下限且 h3 不再更优才回退。
func TestUpgradedDoesNotRevertWhenH2ReachesFloor(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	start := h.startRepairTrial(t, base)
	at := start.Add(time.Second)
	h.injectProbe(at, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeUpgraded, phase, "phase = %v, want upgraded", phase)
	}
	for range 2 {
		at = at.Add(10 * time.Second)
		h.injectProbe(at, outcomeOK(config.H3UpgradeMinGoodput-1, 60*time.Millisecond), outcomeOK(150<<10, 80*time.Millisecond))
	}
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeUpgraded, phase, "phase = %v, want upgraded while h2 probe is below the floor", phase)
	}
	for range 2 {
		at = at.Add(10 * time.Second)
		h.injectProbe(at, outcomeOK(config.H3UpgradeMinGoodput, 60*time.Millisecond), outcomeOK(150<<10, 80*time.Millisecond))
	}
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeUpgraded, phase, "phase = %v, want upgraded; h2 recovery alone must not trigger a switch", phase)
	}
}

// h2 探针 inconclusive 不能抹掉此前的劣化证据；否则修复型 trial 会误判 h2 已恢复并退出，
// 而不是用健康的 h3 样本完成升级确认。
func TestRepairTrialInconclusiveProbeDoesNotLookHealthy(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	start := h.startRepairTrial(t, base)
	h.injectProbe(start.Add(15*time.Second), probeOutcome{status: probeInconclusive},
		outcomeOK(400<<10, 80*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeUpgraded, phase, "phase = %v, want upgraded; inconclusive h2 probe must not clear degradation evidence", phase)
	}
}

// 旧 epoch/已 off 相位的 h3 开流失败不能撤销当前 trial，也不能重新设置冷却。
func TestStaleEpochAbandonDoesNotAffectCurrentPhase(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startRepairTrial(t, time.Now())
	current := h.tr.ctl.stateSnapshot().upgradeEpoch
	h.tr.ctl.abandonUpgrade(current-1, "stale")
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase = %v, want trial after stale abandon", phase)
	}
	h.secondary.openErr = errors.New("old open failure")
	stale := routeDecision{target: routeSecondary, stamp: routeStamp{
		h2Gen: h.tr.ctl.stateSnapshot().h2DownGen, upgradeEpoch: current - 1, phase: upgradeTrial, reason: reasonRepair,
	}}
	stream, err := h.tr.openSecondary(context.Background(), transport.OpenRequest{}, stale)
	require.NoError(t, err, "openUpgraded with stale epoch must fall back to h2")
	_ = stream.Close()
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase = %v, want trial after stale h3 open failure", phase)
	}
	h.tr.ctl.revertUpgrade(time.Now(), "test abort", 0)
	h.tr.ctl.abandonUpgrade(current, "late stale")
	h.tr.ctl.mu.Lock()
	cool := h.tr.ctl.st.cooldownUntil
	h.tr.ctl.mu.Unlock()
	require.True(t, cool.IsZero(), "stale abandon set cooldown while off: %v", cool)
}

// /stats 诊断快照暴露探针状态、配对、下限以及退出原因/冷却，而不是把旧样本当成当前证据。
func TestUpgradeStatsObservability(t *testing.T) {
	base := time.Now()
	h := newUpgradeHarness(t)
	start := h.startRepairTrial(t, base)
	up := h.tr.Stats().H3Upgrade
	require.NotNil(t, up, "upgrade stats missing while enabled")
	require.False(t, up.Phase != "trial" || up.H2ProbeStatus != "ok" || up.H3ProbeStatus != "ok" ||
		!up.ProbePaired || up.ProbeFloorBPS != int64(config.H3UpgradeMinGoodput), "initial upgrade stats = %+v", up)
	require.False(t, up.ProbeIdleSkips != 0 || up.CooldownMS != 0 || up.LastExitReason != "", "unexpected initial exit/idle stats = %+v", up)

	h.injectProbe(start.Add(15*time.Second), probeOutcome{status: probeInconclusive},
		outcomeOK(400<<10, 80*time.Millisecond))
	up = h.tr.Stats().H3Upgrade
	require.False(t, up.H2ProbeStatus != "inconclusive" || up.H3ProbeStatus != "ok" || up.ProbePaired, "stats after inconclusive probe = %+v", up)

	exited := newUpgradeHarness(t)
	exited.startRepairTrial(t, base)
	at := base.Add(2 * time.Second)
	exited.injectProbe(at, outcomeOK(20<<10, 60*time.Millisecond), outcomeFailed())
	exited.injectProbe(at.Add(15*time.Second), outcomeOK(20<<10, 60*time.Millisecond), outcomeFailed())
	up = exited.tr.Stats().H3Upgrade
	require.False(t, up == nil || up.Phase != "off" || up.LastExitReason == "" || up.CooldownMS <= 0 ||
		up.H3ProbeStatus != "failed" || up.ProbePaired, "stats after failed exit = %+v", up)
}

// trial 的开始时间与确认/拒绝计数在退出后仍保留到下一次 trial；探针轮次随每轮推进。
func TestUpgradeStatsTrialDiagnosticsPersistAfterExit(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	start := h.startRepairTrial(t, base)
	up := h.tr.Stats().H3Upgrade
	require.False(t, up == nil || up.TrialStartedAt == nil || !up.TrialStartedAt.Equal(start) ||
		up.TrialConfirm != 0 || up.TrialReject != 0 || up.ProbeRound != 1, "initial trial diagnostics = %+v", up)

	at := start.Add(15 * time.Second)
	h.injectProbe(at, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 650*time.Millisecond))
	up = h.tr.Stats().H3Upgrade
	require.False(t, up.TrialConfirm != 0 || up.TrialReject != 1 || up.ProbeRound != 2, "trial diagnostics after one reject = %+v", up)

	h.injectProbe(at.Add(15*time.Second), outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
	up = h.tr.Stats().H3Upgrade
	require.False(t, up.Phase != "upgraded" || up.TrialConfirm != 1 || up.TrialReject != 1 ||
		up.TrialStartedAt == nil || !up.TrialStartedAt.Equal(start) || up.ProbeRound != 3, "trial diagnostics after promotion = %+v", up)

	timeout := newUpgradeHarness(t)
	timeoutStart := timeout.startRepairTrial(t, base)
	timeout.tr.ctl.upgradeTick(timeoutStart.Add(config.H3UpgradeTrialTimeout + time.Second))
	up = timeout.tr.Stats().H3Upgrade
	require.False(t, up.Phase != "off" || up.LastExitReason != "trial ended without enough evidence" ||
		up.TrialStartedAt == nil || !up.TrialStartedAt.Equal(timeoutStart) ||
		up.TrialConfirm != 0 || up.TrialReject != 0 || up.ProbeRound != 1, "trial diagnostics after timeout = %+v", up)
}

// 探针端点不可用不再永久禁用升级：冷却结束后重新探测，服务端恢复即可重新进入 trial。
func TestProbeUnsupportedRetriesAfterCooldown(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.advertise()
	start := base.Add(time.Second)
	h.injectProbe(start, probeOutcome{status: probeUnsupported}, probeOutcome{status: probeUnsupported})
	require.True(t, h.tr.ctl.probeEndpointUnsupported(start.Add(time.Second)), "unsupported endpoint must enter cooldown")
	after := start.Add(config.H3UpgradeProbeUnsupportedCooldown + time.Second)
	require.False(t, h.tr.ctl.probeEndpointUnsupported(after), "unsupported cooldown must expire")
	h.injectProbe(after, outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase = %v, want trial after endpoint recovers and cooldown expires", phase)
	}
	{
		up := h.tr.Stats().H3Upgrade
		require.False(t, up == nil || up.ProbeUnsupported, "stats probe_unsupported = %+v, want false after recovery", up)
	}
}

// 探针连续失败不能连带暂停 h3 救援：探针冷却期内 h2 判死仍走 h3。
func TestH3ProbeFailureDoesNotBlockRescue(t *testing.T) {
	h := newUpgradeHarness(t)
	start := h.startRepairTrial(t, time.Now())
	at := start.Add(time.Second)
	h.injectProbe(at, outcomeOK(20<<10, 60*time.Millisecond), outcomeFailed())
	h.injectProbe(at.Add(15*time.Second), outcomeOK(20<<10, 60*time.Millisecond), outcomeFailed())
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeOff, phase, "phase = %v, want off after failing h3 probes", phase)
	}
	require.True(t, h.tr.ctl.h3ProbeCoolingDown(time.Now()), "failing h3 probes must pause quality probes")
	require.False(t, h.tr.ctl.h3CoolingDown(), "probe failures must not set the rescue cooldown")
	h.tr.ctl.markH2Down(errors.New("tcp blocked"))
	before := h.secondary.opened.Load()
	stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open after h2 down during probe cooldown")
	_ = stream.Close()
	require.Equal(t, before+1, h.secondary.opened.Load(), "h3 rescue must stay available during probe cooldown")
}

// trial 确认探针豁免空闲门控：持续繁忙时也能完成成对测量并在首轮确认后升级；
// 升级后的 tick 不再发起周期复核，也不会累计空转跳过。
func TestTrialProbesBypassIdleGate(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.startOpportunityTrial(t, base)
	h.tr.ctl.updateState(func(s *state) { s.startupProbePending = false })
	h.primary.stats.ActiveStreams = config.H3UpgradeIdleMaxStreams + 1
	h.secondary.stats.ActiveStreams = config.H3UpgradeIdleMaxStreams + 1
	h.tr.runner.probeSpeed = func() (int64, int64) {
		return config.H3UpgradeIdleMaxUploadBPS + 1, config.H3UpgradeIdleMaxDownloadBPS + 1
	}
	var calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(1<<20, 60*time.Millisecond)
		}
		return outcomeOK(2<<20, 60*time.Millisecond)
	}

	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = time.Now().Add(-time.Second)
	h.tr.ctl.mu.Unlock()
	h.tr.ctl.upgradeTick(time.Now())
	h.waitProbeCalls(t, &calls, 2)
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeUpgraded, phase, "phase = %v, want upgraded after busy trial probes confirm", phase)
	}
	{
		up := h.tr.Stats().H3Upgrade
		require.False(t, up == nil || up.ProbeIdleSkips != 0 || up.TrialConfirm != 1, "upgrade stats after busy trial = %+v, want one confirmation and no idle skips", up)
	}

	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = time.Now().Add(-time.Second)
	h.tr.ctl.mu.Unlock()
	h.tr.ctl.upgradeTick(time.Now())
	{
		got := calls.Load()
		require.EqualValues(t, 2, got, "probe calls after upgrade while busy = %d, want no new round", got)
	}
	{
		up := h.tr.Stats().H3Upgrade
		require.False(t, up == nil || up.ProbeIdleSkips != 0, "upgrade stats after busy tick = %+v, want no periodic review attempt", up)
	}
}

// trial 超时进入冷却后，下一次质量探针排在冷却结束，而不是被 60 分钟常态间隔覆盖；
// 冷却未结束前不发起，结束后繁忙流量下也会豁免一次空闲门控发起重试，之后恢复常态门控。
func TestUpgradeCooldownRetryScheduledAtCooldownEnd(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	start := h.startRepairTrial(t, base)
	h.tr.ctl.updateState(func(s *state) { s.startupProbePending = false })
	timeoutAt := start.Add(config.H3UpgradeTrialTimeout + time.Second)
	h.tr.ctl.upgradeTick(timeoutAt)
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeOff, phase, "phase = %v, want off after trial timeout", phase)
	}
	cooldownEnd := timeoutAt.Add(config.H3UpgradeCooldown)
	h.tr.ctl.mu.Lock()
	next := h.tr.ctl.st.nextProbeAt
	cooldown := h.tr.ctl.st.cooldownUntil
	h.tr.ctl.mu.Unlock()
	require.True(t, cooldown.Equal(cooldownEnd), "cooldown until = %v, want %v", cooldown, cooldownEnd)
	require.True(t, next.Equal(cooldownEnd), "next probe = %v, want cooldown end %v", next, cooldownEnd)

	h.tr.runner.probeSpeed = func() (int64, int64) {
		return config.H3UpgradeIdleMaxUploadBPS + 1, 0
	}
	var calls atomic.Int32
	h.tr.runner.probeFn = func(context.Context, transport.Transport) probeOutcome {
		calls.Add(1)
		return outcomeOK(1<<20, 60*time.Millisecond)
	}
	h.tr.ctl.upgradeTick(cooldownEnd.Add(-time.Millisecond))
	{
		got := calls.Load()
		require.EqualValues(t, 0, got, "probe calls before cooldown end = %d, want 0", got)
	}
	h.tr.ctl.upgradeTick(cooldownEnd)
	h.waitProbeCalls(t, &calls, 2)

	h.tr.ctl.mu.Lock()
	pending := h.tr.ctl.st.retryProbePending
	h.tr.ctl.st.nextProbeAt = cooldownEnd.Add(-time.Second)
	h.tr.ctl.mu.Unlock()
	require.False(t, pending, "retry idle exemption must be consumed after launch")
	h.tr.ctl.upgradeTick(cooldownEnd.Add(time.Second))
	{
		got := calls.Load()
		require.EqualValues(t, 2, got, "probe calls after consumed busy retry = %d, want 2", got)
	}
	{
		up := h.tr.Stats().H3Upgrade
		require.False(t, up == nil || up.ProbeIdleSkips != 1, "upgrade stats after consumed busy retry = %+v, want one idle skip", up)
	}
}

// 冷却只阻止进入 trial，不让常态探针节拍更慢：常态间隔短于冷却时仍按常态间隔排期。
func TestUpgradeCooldownRetryDoesNotDelayRegularCadence(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	start := h.startRepairTrial(t, base)
	h.tr.ctl.setTuning(func(c *controller) { c.probeInterval = time.Minute })
	at := start.Add(config.H3UpgradeTrialTimeout + time.Second)
	h.tr.ctl.upgradeTick(at)
	h.tr.ctl.mu.Lock()
	next := h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	{
		want := at.Add(time.Minute)
		require.True(t, next.Equal(want), "next probe = %v, want regular cadence %v", next, want)
	}
}

// off 相位发起的探针在飞行中进入 trial 时，本轮也按 trial 豁免空闲门控；
// 整轮 h2/h3 共用开始时的 trial 测量模式，不能一侧预热一侧不预热。
func TestInFlightOffProbeUsesTrialBypassAndMode(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.injectProbe(base.Add(time.Second),
		outcomeOK(20<<10, 60*time.Millisecond),
		outcomeOK(2<<20, 60*time.Millisecond))
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeOff, phase, "phase = %v, want off without Alt-Svc", phase)
	}
	h.advertise()
	h.tr.ctl.updateState(func(s *state) { s.startupProbePending = false })
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = time.Now().Add(-time.Second)
	h.tr.ctl.mu.Unlock()

	var busy atomic.Bool
	h.tr.runner.probeSpeed = func() (int64, int64) {
		if busy.Load() {
			return config.H3UpgradeIdleMaxUploadBPS + 1, 0
		}
		return 0, 0
	}
	started := make(chan struct{})
	release := make(chan struct{}, 1)
	t.Cleanup(func() {
		select {
		case release <- struct{}{}:
		default:
		}
	})
	var calls atomic.Int32
	var modes [2]probeRoundMode
	h.tr.runner.probeFn = func(ctx context.Context, tr transport.Transport) probeOutcome {
		n := calls.Add(1)
		mode, ok := ctx.Value(probeRoundModeKey{}).(probeRoundMode)
		assert.True(t, ok, "probe context is missing measurement mode")
		if n <= int32(len(modes)) {
			modes[n-1] = mode
		}
		if n == 1 {
			close(started)
			<-release
		}
		if tr == h.primary {
			return outcomeOK(20<<10, 60*time.Millisecond)
		}
		return outcomeOK(2<<20, 60*time.Millisecond)
	}

	h.tr.ctl.upgradeTick(time.Now())
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, phase, "phase after probe launch tick = %v, want trial", phase)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "off-phase probe did not start before phase transition")
	}
	busy.Store(true)
	release <- struct{}{}
	h.waitProbeCalls(t, &calls, 2)

	require.False(t, modes[0] != probeRoundTrial || modes[1] != probeRoundTrial, "probe modes = %v, want both trial", modes)
	{
		phase := phaseOf(h.tr)
		require.Equal(t, upgradeUpgraded, phase, "phase after in-flight trial probe = %v, want upgraded", phase)
	}
	{
		up := h.tr.Stats().H3Upgrade
		require.False(t, up == nil || up.ProbeIdleSkips != 0 || up.TrialConfirm != 1, "upgrade stats after in-flight trial probe = %+v, want one confirmation and no idle skips", up)
	}
}

// trial/upgraded 已证明 h3 能力，Alt-Svc 过期不应停掉后台质量探针。
func TestProbeDoesNotRequireAltSvcInUpgradePhase(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.startRepairTrial(t, base)
	h.altSvc.mu.Lock()
	h.altSvc.expires = time.Now().Add(-time.Minute)
	h.altSvc.mu.Unlock()
	h.tr.ctl.updateState(func(s *state) { s.nextProbeAt = time.Time{} })
	var calls atomic.Int32
	h.tr.runner.probeFn = func(context.Context, transport.Transport) probeOutcome {
		calls.Add(1)
		return outcomeOK(20<<10, 60*time.Millisecond)
	}

	h.tr.ctl.upgradeTick(time.Now())
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		h.tr.ctl.mu.Lock()
		inFlight := h.tr.ctl.st.probeInFlight
		h.tr.ctl.mu.Unlock()
		got := calls.Load()
		assert.False(c, inFlight, "probe still in flight")
		assert.EqualValues(c, 2, got, "probe calls = %d, want a pair even with expired Alt-Svc in trial", got)
	}, 3*time.Second, 5*time.Millisecond)
}

func newOffPhaseProbeHarness(t *testing.T) *upgradeHarness {
	t.Helper()
	h := newUpgradeHarness(t)
	h.prime(time.Now())
	h.advertise()
	h.tr.ctl.updateState(func(s *state) {
		s.startupProbePending = false
		s.h3Seen = true
		s.nextProbeAt = time.Now().Add(-time.Second)
	})
	return h
}

func TestOffPhaseH2FastSkipsH3(t *testing.T) {
	h := newOffPhaseProbeHarness(t)
	var h2Calls, h3Calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		if tr == h.primary {
			h2Calls.Add(1)
			return outcomeOK(1<<20, 60*time.Millisecond)
		}
		h3Calls.Add(1)
		return outcomeOK(2<<20, 60*time.Millisecond)
	}
	h.tr.ctl.upgradeTick(time.Now())
	require.Eventually(t, func() bool {
		h.tr.ctl.mu.Lock()
		defer h.tr.ctl.mu.Unlock()
		return !h.tr.ctl.st.probeInFlight && h2Calls.Load() == 1
	}, 3*time.Second, 5*time.Millisecond, "h2-only off probe did not finish")
	require.Zero(t, h3Calls.Load(), "h3 must not be probed when h2 is fast")
	h.tr.ctl.mu.Lock()
	defer h.tr.ctl.mu.Unlock()
	require.Zero(t, h.tr.ctl.st.quality.h3.probe.round, "h3 quality sample must stay untouched")
	require.Equal(t, upgradeOff, phaseOfLocked(h.tr), "phase = %v, want off", phaseOfLocked(h.tr))
}

func TestOffPhaseH2LowProbesH3AndUpgrades(t *testing.T) {
	h := newOffPhaseProbeHarness(t)
	var h2Calls, h3Calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		if tr == h.primary {
			h2Calls.Add(1)
			return outcomeOK(20<<10, 60*time.Millisecond)
		}
		h3Calls.Add(1)
		return outcomeOK(400<<10, 80*time.Millisecond)
	}
	h.tr.ctl.upgradeTick(time.Now())
	require.Eventually(t, func() bool {
		h.tr.ctl.mu.Lock()
		defer h.tr.ctl.mu.Unlock()
		return !h.tr.ctl.st.probeInFlight && phaseOfLocked(h.tr) == upgradeTrial
	}, 3*time.Second, 5*time.Millisecond, "h2-low conditional probe did not start a trial")
	require.EqualValues(t, 1, h2Calls.Load())
	require.EqualValues(t, 1, h3Calls.Load(), "h3 must be probed after h2 falls below 256KiB/s")

	h.tr.ctl.updateState(func(s *state) { s.nextProbeAt = time.Now().Add(-time.Second) })
	h.tr.ctl.upgradeTick(time.Now())
	require.Eventually(t, func() bool {
		h.tr.ctl.mu.Lock()
		defer h.tr.ctl.mu.Unlock()
		return !h.tr.ctl.st.probeInFlight && phaseOfLocked(h.tr) == upgradeUpgraded
	}, 3*time.Second, 5*time.Millisecond, "trial did not confirm after the h3 probe")
	require.EqualValues(t, 2, h2Calls.Load())
	require.EqualValues(t, 2, h3Calls.Load())
}

func TestOffPhaseH2FailureProbesH3(t *testing.T) {
	h := newOffPhaseProbeHarness(t)
	var h3Calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		if tr == h.primary {
			return outcomeFailed()
		}
		h3Calls.Add(1)
		return outcomeOK(400<<10, 80*time.Millisecond)
	}
	h.tr.ctl.upgradeTick(time.Now())
	require.Eventually(t, func() bool {
		h.tr.ctl.mu.Lock()
		defer h.tr.ctl.mu.Unlock()
		return !h.tr.ctl.st.probeInFlight && phaseOfLocked(h.tr) == upgradeTrial
	}, 3*time.Second, 5*time.Millisecond, "failed h2 probe did not probe h3 for repair")
	require.EqualValues(t, 1, h3Calls.Load(), "h3 must be probed after an h2 probe failure")
}

func TestOffPhaseH2PeriodicSurvivesH3Unavailable(t *testing.T) {
	h := newOffPhaseProbeHarness(t)
	h.tr.ctl.updateState(func(s *state) {
		s.h3Unsupported = true
		s.nextProbeAt = time.Now().Add(-time.Second)
	})
	var h2Calls, h3Calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		if tr == h.primary {
			h2Calls.Add(1)
			return outcomeOK(1<<20, 60*time.Millisecond)
		}
		h3Calls.Add(1)
		return outcomeOK(2<<20, 60*time.Millisecond)
	}
	h.tr.ctl.upgradeTick(time.Now())
	require.Eventually(t, func() bool {
		h.tr.ctl.mu.Lock()
		defer h.tr.ctl.mu.Unlock()
		return !h.tr.ctl.st.probeInFlight && h2Calls.Load() == 1
	}, 3*time.Second, 5*time.Millisecond, "h2 periodic probe did not run while h3 was unavailable")
	require.Zero(t, h3Calls.Load(), "h3 must not be probed when h3 is unavailable")
}

func TestH2NeedsH3Boundary(t *testing.T) {
	require.False(t, h2NeedsH3(outcomeOK(config.H3UpgradeH2SlowThreshold, 60*time.Millisecond)), "exactly 256KiB/s must not trigger h3")
	require.True(t, h2NeedsH3(outcomeOK(config.H3UpgradeH2SlowThreshold-1, 60*time.Millisecond)), "below 256KiB/s must trigger h3")
	require.True(t, h2NeedsH3(outcomeFailed()), "failed h2 probe must trigger h3")
	require.False(t, h2NeedsH3(probeOutcome{status: probeInconclusive}), "inconclusive h2 probe must not trigger h3")
}

func TestStartupH3RetryStillProbesH3WhenH2Healthy(t *testing.T) {
	h := newUpgradeHarness(t)
	h.advertise()
	h.tr.ctl.updateState(func(s *state) { s.nextProbeAt = time.Now().Add(-time.Second) })
	var h3Calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		if tr == h.primary {
			return outcomeOK(1<<20, 60*time.Millisecond)
		}
		h3Calls.Add(1)
		return probeOutcome{status: probeInconclusive}
	}
	waitDone := func(want int32) {
		t.Helper()
		require.Eventually(t, func() bool {
			h.tr.ctl.mu.Lock()
			defer h.tr.ctl.mu.Unlock()
			return !h.tr.ctl.st.probeInFlight && h3Calls.Load() == want
		}, 3*time.Second, 5*time.Millisecond, "h3 probe call %d did not finish", want)
	}

	h.tr.ctl.upgradeTick(time.Now())
	waitDone(1)
	h.tr.ctl.updateState(func(s *state) { s.nextProbeAt = time.Now().Add(-time.Second) })
	h.tr.ctl.upgradeTick(time.Now())
	waitDone(2)
}

func TestOffPhasePendingH3FlagsDropWhenUnavailable(t *testing.T) {
	t.Run("h3 unsupported clears heal", func(t *testing.T) {
		h := newOffPhaseProbeHarness(t)
		h.tr.ctl.updateState(func(s *state) {
			s.h3Unsupported = true
			s.healProbePending = true
			s.nextProbeAt = time.Now().Add(-time.Second)
		})
		var h2Calls, h3Calls atomic.Int32
		h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
			if tr == h.primary {
				h2Calls.Add(1)
				return outcomeOK(1<<20, 60*time.Millisecond)
			}
			h3Calls.Add(1)
			return outcomeOK(2<<20, 60*time.Millisecond)
		}
		h.tr.ctl.upgradeTick(time.Now())
		require.Eventually(t, func() bool {
			h.tr.ctl.mu.Lock()
			defer h.tr.ctl.mu.Unlock()
			return !h.tr.ctl.st.probeInFlight && h2Calls.Load() == 1
		}, 3*time.Second, 5*time.Millisecond, "h2 periodic probe did not run after h3 became unsupported")
		require.Zero(t, h3Calls.Load())
		h.tr.ctl.mu.Lock()
		defer h.tr.ctl.mu.Unlock()
		require.False(t, h.tr.ctl.st.healProbePending, "heal flag must be dropped while h3 is unavailable")
	})

	t.Run("retry clears when Alt-Svc disappears", func(t *testing.T) {
		h := newOffPhaseProbeHarness(t)
		h.altSvc.Observe(altSvcResponse("clear"))
		h.tr.ctl.updateState(func(s *state) {
			s.retryProbePending = true
			s.nextProbeAt = time.Now().Add(-time.Second)
		})
		var h2Calls, h3Calls atomic.Int32
		h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
			if tr == h.primary {
				h2Calls.Add(1)
				return outcomeOK(1<<20, 60*time.Millisecond)
			}
			h3Calls.Add(1)
			return outcomeOK(2<<20, 60*time.Millisecond)
		}
		h.tr.ctl.upgradeTick(time.Now())
		require.Eventually(t, func() bool {
			h.tr.ctl.mu.Lock()
			defer h.tr.ctl.mu.Unlock()
			return !h.tr.ctl.st.probeInFlight && h2Calls.Load() == 1
		}, 3*time.Second, 5*time.Millisecond, "h2 periodic probe did not run after Alt-Svc disappeared")
		require.Zero(t, h3Calls.Load())
		h.tr.ctl.mu.Lock()
		defer h.tr.ctl.mu.Unlock()
		require.False(t, h.tr.ctl.st.retryProbePending, "retry flag must be dropped while h3 is unavailable")
	})

	t.Run("startup and heal clear when Alt-Svc disappears", func(t *testing.T) {
		h := newOffPhaseProbeHarness(t)
		h.altSvc.Observe(altSvcResponse("clear"))
		h.tr.ctl.updateState(func(s *state) {
			s.startupProbePending = true
			s.healProbePending = true
			s.nextProbeAt = time.Now().Add(-time.Second)
		})
		var h2Calls, h3Calls atomic.Int32
		h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
			if tr == h.primary {
				h2Calls.Add(1)
				return outcomeOK(1<<20, 60*time.Millisecond)
			}
			h3Calls.Add(1)
			return outcomeOK(2<<20, 60*time.Millisecond)
		}
		h.tr.ctl.upgradeTick(time.Now())
		require.Eventually(t, func() bool {
			h.tr.ctl.mu.Lock()
			defer h.tr.ctl.mu.Unlock()
			return !h.tr.ctl.st.probeInFlight && h2Calls.Load() == 1
		}, 3*time.Second, 5*time.Millisecond, "h2 periodic probe did not run after startup pending was left behind")
		require.Zero(t, h3Calls.Load())
		h.tr.ctl.mu.Lock()
		defer h.tr.ctl.mu.Unlock()
		require.False(t, h.tr.ctl.st.startupProbePending, "startup flag must not block h2 after h3 was seen and became unavailable")
		require.False(t, h.tr.ctl.st.healProbePending, "heal flag must not block h2 after h3 became unavailable")
	})
}

func TestH2OnlySuccessResetsProbeBackoff(t *testing.T) {
	h := newOffPhaseProbeHarness(t)
	var seededBackoffUntil time.Time
	h.tr.ctl.updateState(func(s *state) {
		s.probeBackoff = config.H3UpgradeProbeInterval
		s.probeRetryCount = config.H3UpgradeProbeRetryLimit
		s.probeRetryQuality = true
		seededBackoffUntil = time.Now().Add(-time.Second)
		s.probeBackoffUntil = seededBackoffUntil
		s.nextProbeAt = time.Now().Add(-time.Second)
	})
	require.False(t, seededBackoffUntil.IsZero(), "test must seed a non-zero backoff deadline")
	var h2Calls, h3Calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		if tr == h.primary {
			h2Calls.Add(1)
			return outcomeOK(1<<20, 60*time.Millisecond)
		}
		h3Calls.Add(1)
		return outcomeOK(2<<20, 60*time.Millisecond)
	}
	h.tr.ctl.upgradeTick(time.Now())
	require.Eventually(t, func() bool {
		h.tr.ctl.mu.Lock()
		defer h.tr.ctl.mu.Unlock()
		return !h.tr.ctl.st.probeInFlight && h2Calls.Load() == 1
	}, 3*time.Second, 5*time.Millisecond, "h2-only probe did not finish")
	require.Zero(t, h3Calls.Load(), "exhausted retry budget must not force an h3 probe")
	h.tr.ctl.mu.Lock()
	defer h.tr.ctl.mu.Unlock()
	require.Zero(t, h.tr.ctl.st.probeBackoff, "successful h2-only probe must reset the rate-limit base")
	require.True(t, h.tr.ctl.st.probeBackoffUntil.IsZero(), "successful h2-only probe must clear the backoff deadline")
	require.False(t, h.tr.ctl.st.probeRetryQuality, "h2-only round must clear retained h3 retry state")
	require.Zero(t, h.tr.ctl.st.probeRetryCount, "h2-only round must clear retained h3 retry count")
}

func TestH3RetryBudgetEndsInH2OnlyPeriodic(t *testing.T) {
	h := newOffPhaseProbeHarness(t)
	h.tr.ctl.updateState(func(s *state) {
		s.probeRetryCount = config.H3UpgradeProbeRetryLimit
		s.probeRetryQuality = true
		s.h3RetryPending = true
	})
	h.injectProbe(time.Now(), outcomeOK(1<<20, 60*time.Millisecond), probeOutcome{status: probeInconclusive})
	h.tr.ctl.mu.Lock()
	pending := h.tr.ctl.st.h3RetryPending
	h.tr.ctl.mu.Unlock()
	require.False(t, pending, "exhausted retry budget must clear the paired-probe pending flag")

	var h3Calls atomic.Int32
	h.tr.runner.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		if tr == h.primary {
			return outcomeOK(1<<20, 60*time.Millisecond)
		}
		h3Calls.Add(1)
		return outcomeOK(2<<20, 60*time.Millisecond)
	}
	h.tr.ctl.updateState(func(s *state) { s.nextProbeAt = time.Now().Add(-time.Second) })
	h.tr.ctl.upgradeTick(time.Now())
	require.Eventually(t, func() bool {
		h.tr.ctl.mu.Lock()
		defer h.tr.ctl.mu.Unlock()
		return !h.tr.ctl.st.probeInFlight
	}, 3*time.Second, 5*time.Millisecond, "h2-only probe after retry budget did not finish")
	require.Zero(t, h3Calls.Load(), "retry budget exhaustion must return to h2-only periodic probing")
}
