package failover

import (
	"context"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func isConfirmCtx(ctx context.Context) bool {
	mode, _ := ctx.Value(probeRoundModeKey{}).(probeRoundMode)
	return mode == probeRoundConfirm
}

// off 相位周期探针先测得 h2 落在抖动带（200KiB/s），补测一轮 512KiB（不预热）后达到健康线
// （320KiB/s）：按较高 goodput 的样本判健康，不再追加 h3。
func TestH2BorderlineConfirmHealthySkipsH3(t *testing.T) {
	h := newOffPhaseProbeHarness(t)
	var h2Calls, h3Calls, confirmCalls atomic.Int32
	h.tr.runner.probeFn = func(ctx context.Context, tr transport.Transport) probeOutcome {
		if tr == h.primaryTransport() {
			if isConfirmCtx(ctx) {
				confirmCalls.Add(1)
				return outcomeOK(320<<10, 70*time.Millisecond)
			}
			h2Calls.Add(1)
			return outcomeOK(200<<10, 70*time.Millisecond)
		}
		h3Calls.Add(1)
		return outcomeOK(1<<20, 60*time.Millisecond)
	}
	h.tr.ctl.upgradeTick(time.Now())
	require.Eventually(t, func() bool {
		h.tr.ctl.mu.Lock()
		defer h.tr.ctl.mu.Unlock()
		return !h.tr.ctl.st.probeInFlight && confirmCalls.Load() == 1
	}, 3*time.Second, 5*time.Millisecond, "borderline h2 must trigger one 512KiB confirmation probe")
	require.EqualValues(t, 1, h2Calls.Load(), "h2 probe calls = %d, want 1 periodic h2 probe", h2Calls.Load())
	require.EqualValues(t, 1, confirmCalls.Load(), "confirmation calls = %d, want 1", confirmCalls.Load())
	require.Zero(t, h3Calls.Load(), "confirmed-healthy h2 must not append h3")
	require.Equal(t, upgradeOff, phaseOf(h.tr), "phase = %v, want off", phaseOf(h.tr))
}

// 抖动带补测后仍低于 256KiB/s（200KiB/s → 220KiB/s）：确认慢，继续追加 h3 并进入机会型 trial。
func TestH2BorderlineConfirmSlowKeepsH3AndTrial(t *testing.T) {
	h := newOffPhaseProbeHarness(t)
	var h2Calls, h3Calls, confirmCalls atomic.Int32
	h.tr.runner.probeFn = func(ctx context.Context, tr transport.Transport) probeOutcome {
		if tr == h.primaryTransport() {
			if isConfirmCtx(ctx) {
				confirmCalls.Add(1)
				return outcomeOK(220<<10, 70*time.Millisecond)
			}
			h2Calls.Add(1)
			return outcomeOK(200<<10, 70*time.Millisecond)
		}
		h3Calls.Add(1)
		return outcomeOK(400<<10, 80*time.Millisecond)
	}
	h.tr.ctl.upgradeTick(time.Now())
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		h.tr.ctl.mu.Lock()
		inFlight := h.tr.ctl.st.probeInFlight
		phase := h.tr.ctl.st.upgrade
		reason := h.tr.ctl.st.upgradeReason
		h.tr.ctl.mu.Unlock()
		assert.False(c, inFlight, "probe still in flight")
		assert.Equal(c, upgradeTrial, phase, "confirmed slow h2 must still enter trial")
		assert.Equal(c, reasonOpportunity, reason, "200-220KiB/s h2 vs 400KiB/s h3 stays an opportunity upgrade")
	}, 3*time.Second, 5*time.Millisecond, "confirmed-slow borderline h2 did not enter trial")
	require.EqualValues(t, 1, h2Calls.Load(), "h2 probe calls = %d, want 1 periodic h2 probe", h2Calls.Load())
	require.EqualValues(t, 1, confirmCalls.Load(), "confirmation calls = %d, want 1", confirmCalls.Load())
	require.EqualValues(t, 1, h3Calls.Load(), "h3 probe calls = %d, want 1", h3Calls.Load())
}

// 成对强制探针（suspect 触发）里 h2 首轮落在抖动带、补测回到 300KiB/s，h3 同为 300KiB/s：
// 按两轮较高的 h2 样本判健康，不应因单轮抖动而进入 trial。
func TestH2BorderlineConfirmHealthyInPairedRoundAvoidsTrial(t *testing.T) {
	h, primary := newSlowEvidenceHarness(t)
	h.advertise()
	var h2Calls, h3Calls, confirmCalls atomic.Int32
	h.tr.runner.probeFn = func(ctx context.Context, tr transport.Transport) probeOutcome {
		if tr == h.primaryTransport() {
			if isConfirmCtx(ctx) {
				confirmCalls.Add(1)
				return outcomeOK(300<<10, 70*time.Millisecond)
			}
			h2Calls.Add(1)
			return outcomeOK(200<<10, 70*time.Millisecond)
		}
		h3Calls.Add(1)
		return outcomeOK(300<<10, 70*time.Millisecond)
	}
	primary.notifySuspect()
	require.Eventually(t, func() bool {
		h.tr.ctl.mu.Lock()
		defer h.tr.ctl.mu.Unlock()
		return !h.tr.ctl.st.probeInFlight && confirmCalls.Load() == 1
	}, 3*time.Second, 5*time.Millisecond, "paired round with borderline h2 must run one confirmation probe")
	require.EqualValues(t, 1, h2Calls.Load(), "h2 probe calls = %d, want 1", h2Calls.Load())
	require.EqualValues(t, 1, h3Calls.Load(), "h3 probe calls = %d, want 1", h3Calls.Load())
	require.EqualValues(t, 1, confirmCalls.Load(), "confirmation calls = %d, want 1", confirmCalls.Load())
	require.Equal(t, upgradeOff, phaseOf(h.tr), "phase = %v, want off: equal 300KiB/s h2/h3 must not trial", phaseOf(h.tr))
}

// 抖动带之外不补测：明确慢（<180KiB/s）和明确快（>=256KiB/s）都只测一轮 h2。
func TestH2OutsideConfirmBandNeedsNoConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name string
		bps  float64
	}{
		{"clearly slow", 179 << 10},
		{"clearly fast", 256 << 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.False(t, h2SlowConfirmNeeded(outcomeOK(tc.bps, 60*time.Millisecond)), "bps=%v must not be in the confirmation band", tc.bps)
		})
	}
	require.True(t, h2SlowConfirmNeeded(outcomeOK(config.H2SlowConfirmFloorBPS, 60*time.Millisecond)), "lower boundary belongs to the band")
	require.True(t, h2SlowConfirmNeeded(outcomeOK(config.H3UpgradeH2SlowThreshold-1, 60*time.Millisecond)), "threshold-1KiB belongs to the band")
	require.False(t, h2SlowConfirmNeeded(outcomeFailed()), "failed probes use the existing failure classification, no confirmation band")
}

// 确认轮的默认探测函数必须走单次 512KiB 质量探针（不预热）：一次 Open、mult=4。
func TestConfirmRoundUsesSingleMeasureProbe(t *testing.T) {
	tr := &probeTestTransport{stream: &probeTestStream{data: make([]byte, config.H3UpgradeProbeMinBody+1024)}}
	ft := newTransport(Config{
		Primary:       tr,
		ProbeEndpoint: config.EndpointProbe,
		ProbeToken:    "token",
	}, time.Hour)
	t.Cleanup(func() { _ = ft.Close() })

	ctx := context.WithValue(context.Background(), probeRoundModeKey{}, probeRoundConfirm)
	out := ft.runner.probeFn(ctx, tr)
	require.Equal(t, probeOK, out.status, "probe status = %v, want OK", out.status)
	require.Equal(t, 1, tr.opens, "confirmation probe must use a single request (no warmup)")
	require.Equal(t, config.EndpointProbe+"?mult="+strconv.Itoa(config.H3UpgradeProbeMultiplier), tr.req.Endpoint, "confirmation probe endpoint = %q", tr.req.Endpoint)
}

// 一轮质量探针最坏 5 次单请求（h2 预热+测量、边界确认、h3 预热+测量），整轮预算必须按 5 次
// 单请求超时计：父 ctx 的截止时间距调用至少 5×H3UpgradeProbeTimeout，避免截断确认后的 h3。
func TestProbeRoundBudgetCoversFiveRequests(t *testing.T) {
	h := newOffPhaseProbeHarness(t)
	remainingCh := make(chan time.Duration, 1)
	h.tr.runner.probeFn = func(ctx context.Context, tr transport.Transport) probeOutcome {
		if tr == h.primaryTransport() {
			if deadline, ok := ctx.Deadline(); ok {
				select {
				case remainingCh <- time.Until(deadline):
				default:
				}
			}
		}
		return outcomeOK(1<<20, 60*time.Millisecond)
	}
	h.tr.ctl.upgradeTick(time.Now())
	select {
	case remaining := <-remainingCh:
		want := probeRoundMaxRequests * config.H3UpgradeProbeTimeout
		require.GreaterOrEqual(t, remaining, want-200*time.Millisecond, "probe round budget remaining = %v, want at least %v", remaining, want)
		require.LessOrEqual(t, remaining, want+time.Second, "probe round budget remaining = %v, want at most %v", remaining, want+time.Second)
	case <-time.After(3 * time.Second):
		require.FailNow(t, "probe did not run")
	}
}
