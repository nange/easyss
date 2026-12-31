package failover

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/require"
)

// 未进入 trial 时也必须能解释卡在哪一步，并随最新判定更新。
func TestUpgradeBlockedReasonFollowsDecision(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	{
		got := h.tr.Stats().H3Upgrade.BlockedReason
		require.Equal(t, "server does not advertise h3", got, "blocked reason without Alt-Svc = %q", got)
	}

	h.advertise()
	h.tr.ctl.upgradeTick(base.Add(time.Second))
	{
		got := h.tr.Stats().H3Upgrade.BlockedReason
		require.Equal(t, "waiting for a fresh h2 probe", got, "blocked reason before probes = %q", got)
	}

	at := base.Add(2 * time.Second)
	h.injectProbe(at, outcomeOK(20<<20, 60*time.Millisecond), outcomeOK(22<<20, 100*time.Millisecond))
	{
		got := h.tr.Stats().H3Upgrade.BlockedReason
		require.Equal(t, "h3 is not clearly better than h2", got, "blocked reason for a healthy but not-better h3 = %q", got)
	}

	h.injectProbe(at.Add(time.Second), outcomeOK(20<<20, 60*time.Millisecond), outcomeOK(200<<10, 60*time.Millisecond))
	{
		got := h.tr.Stats().H3Upgrade.BlockedReason
		require.Equal(t, "h3 probe below the quality floor", got, "blocked reason below quality floor = %q", got)
	}

	expired := time.Now().Add(-config.H3UpgradeProbeTTL - time.Second)
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.quality.h2.probe.at = expired
	h.tr.ctl.st.quality.h3.probe.at = expired
	h.tr.ctl.mu.Unlock()
	h.tr.ctl.upgradeTick(time.Now())
	{
		got := h.tr.Stats().H3Upgrade.BlockedReason
		require.Equal(t, "waiting for a fresh h2 probe", got, "blocked reason after probe expiry = %q", got)
	}
}

func TestUpgradeBlockedReasonForH3ProbeOutcomes(t *testing.T) {
	for _, tt := range []struct {
		name string
		h3   probeOutcome
		want string
	}{
		{name: "failed", h3: outcomeFailed(), want: "h3 probe failed"},
		{name: "inconclusive", h3: probeOutcome{status: probeInconclusive}, want: "h3 probe was inconclusive"},
		{name: "below floor", h3: outcomeOK(200<<10, 80*time.Millisecond), want: "h3 probe below the quality floor"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newUpgradeHarness(t)
			base := time.Now()
			h.prime(base)
			h.advertise()
			h.injectProbe(base.Add(time.Second), outcomeOK(20<<10, 60*time.Millisecond), tt.h3)
			{
				got := h.tr.Stats().H3Upgrade.BlockedReason
				require.Equal(t, tt.want, got, "blocked reason = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestUpgradeBlockedReasonClearedAfterTrialStarts(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.advertise()
	h.injectProbe(base.Add(time.Second), outcomeOK(20<<10, 60*time.Millisecond), outcomeOK(400<<10, 80*time.Millisecond))
	{
		got := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, got, "phase = %v, want trial", got)
	}
	{
		got := h.tr.Stats().H3Upgrade.BlockedReason
		require.Empty(t, got, "blocked reason after trial starts = %q, want empty", got)
	}
}

func TestUpgradeBlockedReasonCoversCooldown(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.advertise()
	h.injectProbe(base.Add(time.Second), outcomeFailed(), outcomeOK(400<<10, 80*time.Millisecond))
	{
		got := phaseOf(h.tr)
		require.Equal(t, upgradeTrial, got, "phase = %v, want trial", got)
	}
	h.tr.ctl.revertUpgrade(base.Add(2*time.Second), "test exit", config.H3UpgradeCooldown)
	h.tr.ctl.upgradeTick(base.Add(3 * time.Second))
	{
		got := h.tr.Stats().H3Upgrade.BlockedReason
		require.Equal(t, "waiting for upgrade cooldown", got, "blocked reason during cooldown = %q", got)
	}
}

// 退出 trial 后不等到下一个 tick，快照就应给出当前阻塞原因。
func TestUpgradeStatsBlockedReasonAfterTrialExit(t *testing.T) {
	base := time.Now()
	h := newUpgradeHarness(t)
	start := h.startRepairTrial(t, base)
	{
		up := h.tr.Stats().H3Upgrade
		require.False(t, up == nil || up.BlockedReason != "", "blocked reason in trial = %+v, want empty", up)
	}
	h.tr.ctl.revertUpgrade(start.Add(time.Second), "test exit", config.H3UpgradeCooldown)
	up := h.tr.Stats().H3Upgrade
	require.False(t, up == nil || up.Phase != "off", "upgrade stats right after exit = %+v, want phase off", up)
	require.Equal(t, "waiting for upgrade cooldown", up.BlockedReason, "blocked reason right after exit = %q, want waiting for upgrade cooldown", up.BlockedReason)
}

// blocked_reason 不能等下一次 tick 才反映外部条件变化。
func TestUpgradeStatsBlockedReasonFollowsCurrentGate(t *testing.T) {
	base := time.Now()
	h := newUpgradeHarness(t)
	h.prime(base)
	{
		up := h.tr.Stats().H3Upgrade
		require.False(t, up == nil || up.BlockedReason != "server does not advertise h3", "blocked reason before Alt-Svc = %+v", up)
	}
	h.advertise()
	{
		up := h.tr.Stats().H3Upgrade
		require.False(t, up == nil || up.BlockedReason != "waiting for a fresh h2 probe", "blocked reason after Alt-Svc without tick = %+v", up)
	}
}

// H2 判死且 H3 也不可用时不能宣称仍在走 H3 救援。
func TestUpgradeBlockedReasonWhenH2DownAndH3Unavailable(t *testing.T) {
	for _, tt := range []struct {
		name    string
		breakH3 func(h *upgradeHarness)
	}{
		{
			name:    "h3 unsupported",
			breakH3: func(h *upgradeHarness) { h.tr.ctl.markH3Unsupported(errors.New("h3 unsupported")) },
		},
		{
			name: "h3 cooling down",
			breakH3: func(h *upgradeHarness) {
				h.tr.ctl.updateState(func(s *state) { s.h3CooldownUntil = time.Unix(0, time.Now().Add(time.Minute).UnixNano()) })
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base := time.Now()
			h := newUpgradeHarness(t)
			h.prime(base)
			h.advertise()
			h.tr.ctl.markH2Down(errors.New("h2 failed"))
			tt.breakH3(h)
			up := h.tr.Stats().H3Upgrade
			require.False(t, up == nil || up.Phase != "off", "upgrade stats = %+v, want phase off", up)
			require.Equal(t, "h2 is down; h3 rescue unavailable", up.BlockedReason, "blocked reason = %q, want h2 is down; h3 rescue unavailable", up.BlockedReason)
		})
	}
}

func TestUpgradeStatsNextProbeAt(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	start := h.startRepairTrial(t, base)
	up := h.tr.Stats().H3Upgrade
	require.False(t, up == nil || up.NextProbeAt == nil, "upgrade stats next probe = %+v, want scheduled time", up)
	{
		want := start.Add(h.tr.ctl.trialProbeInterval)
		require.True(t, up.NextProbeAt.Equal(want), "next probe = %v, want %v", up.NextProbeAt, want)
	}

	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = time.Time{}
	h.tr.ctl.mu.Unlock()
	{
		up := h.tr.Stats().H3Upgrade
		require.False(t, up == nil || up.NextProbeAt != nil, "unset next probe must be omitted, got %+v", up)
	}
}

func TestProbeModeOfAndName(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(*state)
		want   probeMode
	}{
		{name: "off periodic", mutate: func(*state) {}, want: probeH2First},
		{name: "off urgent", mutate: func(s *state) { s.probeUrgentPending = true }, want: probeBoth},
		{name: "off startup", mutate: func(s *state) { s.startupProbePending = true }, want: probeBoth},
		{name: "off retry", mutate: func(s *state) { s.retryProbePending = true }, want: probeBoth},
		{name: "off heal", mutate: func(s *state) { s.healProbePending = true }, want: probeBoth},
		{name: "off slow evidence", mutate: func(s *state) { s.slowProbePending = true }, want: probeBoth},
		{name: "off h3 retry", mutate: func(s *state) { s.h3RetryPending = true }, want: probeBoth},
		{name: "trial", mutate: func(s *state) { s.upgrade = upgradeTrial }, want: probeBoth},
		{name: "upgraded", mutate: func(s *state) { s.upgrade = upgradeUpgraded }, want: probeBoth},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &state{upgrade: upgradeOff}
			tt.mutate(s)
			require.Equal(t, tt.want, probeModeOf(s), "probeModeOf = %v, want %v", probeModeOf(s), tt.want)
		})
	}
	require.Equal(t, "h2_only", probeModeName(probeH2First, false))
	require.Equal(t, "h2_then_h3_if_degraded", probeModeName(probeH2First, true))
	require.Equal(t, "h2_h3_paired", probeModeName(probeBoth, true))
	require.Equal(t, "h2_only", probeModeName(probeBoth, false))
}

// probe_mode 与 next_probe_at 同源：有未来排期时才输出，形态必须反映该轮是否会测 h3。
func TestUpgradeStatsProbeMode(t *testing.T) {
	base := time.Now()
	next := base.Add(30 * time.Minute)
	setOff := func(h *upgradeHarness, mutate func(*state)) {
		h.tr.ctl.updateState(func(s *state) {
			s.upgrade = upgradeOff
			s.startupProbePending = false
			s.retryProbePending = false
			s.healProbePending = false
			s.probeUrgentPending = false
			s.h3RetryPending = false
			s.h3Seen = true
			s.nextProbeAt = next
			if mutate != nil {
				mutate(s)
			}
		})
	}
	for _, tt := range []struct {
		name  string
		setup func(h *upgradeHarness)
		want  string
	}{
		{
			name:  "off periodic with h3 available",
			setup: func(h *upgradeHarness) { h.advertise(); setOff(h, nil) },
			want:  "h2_then_h3_if_degraded",
		},
		{
			name: "off periodic with Alt-Svc expired",
			setup: func(h *upgradeHarness) {
				h.advertise()
				setOff(h, nil)
				h.altSvc.mu.Lock()
				h.altSvc.expires = base.Add(-time.Second)
				h.altSvc.mu.Unlock()
			},
			want: "h2_only",
		},
		{
			name: "off periodic during h3 probe cooldown",
			setup: func(h *upgradeHarness) {
				h.advertise()
				setOff(h, func(s *state) { s.h3ProbeCooldownUntil = base.Add(time.Minute) })
			},
			want: "h2_only",
		},
		{
			name: "off startup pending",
			setup: func(h *upgradeHarness) {
				h.advertise()
				setOff(h, func(s *state) { s.startupProbePending = true })
			},
			want: "h2_h3_paired",
		},
		{
			name: "off retry pending",
			setup: func(h *upgradeHarness) {
				h.advertise()
				setOff(h, func(s *state) { s.retryProbePending = true })
			},
			want: "h2_h3_paired",
		},
		{
			name: "off h3 retry pending",
			setup: func(h *upgradeHarness) {
				h.advertise()
				setOff(h, func(s *state) { s.h3RetryPending = true })
			},
			want: "h2_h3_paired",
		},
		{
			name: "off h3 retry pending during h3 probe cooldown",
			setup: func(h *upgradeHarness) {
				h.advertise()
				setOff(h, func(s *state) {
					s.h3RetryPending = true
					s.h3ProbeCooldownUntil = base.Add(time.Minute)
				})
			},
			want: "h2_only",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newUpgradeHarness(t)
			tt.setup(h)
			up := h.tr.Stats().H3Upgrade
			require.NotNil(t, up, "upgrade stats missing")
			require.NotNil(t, up.NextProbeAt, "next probe missing: %+v", up)
			require.True(t, up.NextProbeAt.Equal(next), "next probe = %v, want %v", up.NextProbeAt, next)
			require.Equal(t, tt.want, up.ProbeMode, "probe mode = %q, want %q", up.ProbeMode, tt.want)
		})
	}
	t.Run("trial is paired", func(t *testing.T) {
		h := newUpgradeHarness(t)
		h.startRepairTrial(t, base)
		up := h.tr.Stats().H3Upgrade
		require.NotNil(t, up, "upgrade stats missing")
		require.Equal(t, "h2_h3_paired", up.ProbeMode, "trial probe mode = %q, want paired", up.ProbeMode)
	})
	t.Run("upgraded has no schedule", func(t *testing.T) {
		h := newUpgradeHarness(t)
		h.startUpgraded(t, base)
		up := h.tr.Stats().H3Upgrade
		require.NotNil(t, up, "upgrade stats missing")
		require.Nil(t, up.NextProbeAt, "upgraded next probe = %v, want nil", up.NextProbeAt)
		require.Empty(t, up.ProbeMode, "upgraded probe mode = %q, want empty", up.ProbeMode)
	})
	t.Run("due now hides both", func(t *testing.T) {
		h := newUpgradeHarness(t)
		h.advertise()
		setOff(h, func(s *state) { s.nextProbeAt = base.Add(-time.Minute) })
		up := h.tr.Stats().H3Upgrade
		require.NotNil(t, up, "upgrade stats missing")
		require.Nil(t, up.NextProbeAt, "due next probe = %v, want nil", up.NextProbeAt)
		require.Empty(t, up.ProbeMode, "due probe mode = %q, want empty", up.ProbeMode)
	})
}

// probe_mode 的 JSON 输出：有排期时给出形态，无排期的 upgraded 相位省略该字段。
func TestProbeModeJSONSerialization(t *testing.T) {
	base := time.Now()
	h := newUpgradeHarness(t)
	h.advertise()
	h.tr.ctl.updateState(func(s *state) {
		s.startupProbePending = false
		s.h3Seen = true
		s.nextProbeAt = base.Add(30 * time.Minute)
	})
	up := h.tr.Stats().H3Upgrade
	require.NotNil(t, up, "upgrade stats missing")
	raw, err := json.Marshal(up)
	require.NoError(t, err, "marshal upgrade stats")
	var decoded struct {
		NextProbeAt string `json:"next_probe_at"`
		ProbeMode   string `json:"probe_mode"`
	}
	require.NoError(t, json.Unmarshal(raw, &decoded), "unmarshal upgrade stats")
	require.Equal(t, "h2_then_h3_if_degraded", decoded.ProbeMode, "json probe_mode = %q, want h2_then_h3_if_degraded", decoded.ProbeMode)
	require.NotEmpty(t, decoded.NextProbeAt, "json next_probe_at missing: %s", raw)

	upgraded := newUpgradeHarness(t)
	upgraded.startUpgraded(t, base)
	raw, err = json.Marshal(upgraded.tr.Stats().H3Upgrade)
	require.NoError(t, err, "marshal upgraded stats")
	require.NotContains(t, string(raw), `"probe_mode"`, "upgraded stats without a schedule must omit probe_mode: %s", raw)
}

// 内部排期取 UTC 时间（模拟 Android 上 time.Local 为 UTC）时，导出的 /stats 字段也必须带 +08:00。
func TestUpgradeStatsNextProbeAtUsesChinaTimezone(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startRepairTrial(t, time.Now())
	want := time.Now().Add(time.Hour).UTC()
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = want
	h.tr.ctl.mu.Unlock()

	up := h.tr.Stats().H3Upgrade
	require.False(t, up == nil || up.NextProbeAt == nil, "upgrade stats next probe = %+v, want scheduled time", up)
	require.True(t, up.NextProbeAt.Equal(want), "next probe = %v, want same instant %v", up.NextProbeAt, want)
	{
		_, offset := up.NextProbeAt.Zone()
		require.Equal(t, 8*60*60, offset, "next probe offset = %d, want +08:00", offset)
	}

	raw, err := json.Marshal(up)
	require.NoError(t, err, "marshal upgrade stats")
	var decoded struct {
		NextProbeAt string `json:"next_probe_at"`
	}
	{
		err := json.Unmarshal(raw, &decoded)
		require.NoError(t, err, "unmarshal upgrade stats")
	}
	require.True(t, strings.HasSuffix(decoded.NextProbeAt, "+08:00"), "next_probe_at = %q, want +08:00 offset", decoded.NextProbeAt)
	{
		got, err := time.Parse(time.RFC3339Nano, decoded.NextProbeAt)
		require.NoError(t, err, "parse next_probe_at = %q, want %v", decoded.NextProbeAt, want)
		require.True(t, got.Equal(want), "parse next_probe_at = %v, want %v", got, want)
	}
}

// trial 诊断时间戳同样按中国标准时间导出，且最近探针时间与轮次对应同一轮调度。
func TestUpgradeStatsTrialDiagnosticsTimezoneAndProbeRound(t *testing.T) {
	h := newUpgradeHarness(t)
	start := time.Now().UTC()
	h.startRepairTrial(t, start.Add(-time.Second))
	probeAt := start.Add(time.Minute).UTC()
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.lastProbeAt = probeAt
	h.tr.ctl.st.probeRound = 7
	h.tr.ctl.mu.Unlock()

	up := h.tr.Stats().H3Upgrade
	require.False(t, up == nil || up.TrialStartedAt == nil || up.LastProbeAt == nil, "upgrade stats trial diagnostics = %+v, want trial_started_at and last_probe_at", up)
	require.False(t, !up.TrialStartedAt.Equal(start) || !up.LastProbeAt.Equal(probeAt), "trial diagnostics = %v / %v, want %v / %v", up.TrialStartedAt, up.LastProbeAt, start, probeAt)
	for name, at := range map[string]time.Time{"trial_started_at": *up.TrialStartedAt, "last_probe_at": *up.LastProbeAt} {
		{
			_, offset := at.Zone()
			require.Equal(t, 8*60*60, offset, "%s offset = %d, want +08:00", name, offset)
		}
	}
	require.EqualValues(t, 7, up.ProbeRound, "probe_round = %d, want 7", up.ProbeRound)

	raw, err := json.Marshal(up)
	require.NoError(t, err, "marshal upgrade stats")
	var decoded struct {
		TrialStartedAt string `json:"trial_started_at"`
		LastProbeAt    string `json:"last_probe_at"`
		ProbeRound     uint64 `json:"probe_round"`
	}
	{
		err := json.Unmarshal(raw, &decoded)
		require.NoError(t, err, "unmarshal upgrade stats")
	}
	for name, got := range map[string]string{"trial_started_at": decoded.TrialStartedAt, "last_probe_at": decoded.LastProbeAt} {
		require.True(t, strings.HasSuffix(got, "+08:00"), "%s = %q, want +08:00 offset", name, got)
	}
	{
		got, err := time.Parse(time.RFC3339Nano, decoded.TrialStartedAt)
		require.NoError(t, err, "parse trial_started_at = %q, want %v", decoded.TrialStartedAt, start)
		require.True(t, got.Equal(start), "parse trial_started_at = %v, want %v", got, start)
	}
	require.EqualValues(t, 7, decoded.ProbeRound, "json probe_round = %d, want 7", decoded.ProbeRound)
}

// 常态探针排期已到但空闲门控不通过时，旧时间点不再是未来排期，必须省略。
func TestUpgradeStatsNextProbeAtHiddenWhenProbeIdleGateBlocks(t *testing.T) {
	base := time.Now()
	h := newUpgradeHarness(t)
	h.prime(base)
	h.advertise()
	h.tr.ctl.updateState(func(s *state) { s.startupProbePending = false })
	h.tr.runner.probeSpeed = func() (int64, int64) {
		return config.H3UpgradeIdleMaxUploadBPS + 1, 0
	}
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = base.Add(-time.Minute)
	h.tr.ctl.mu.Unlock()

	h.tr.ctl.upgradeTick(base.Add(time.Second))
	up := h.tr.Stats().H3Upgrade
	require.False(t, up == nil || up.ProbeIdleSkips != 1, "upgrade stats after idle skip = %+v, want 1 idle skip", up)
	require.Nil(t, up.NextProbeAt, "next probe while idle-gated, want nil")
	require.Empty(t, up.ProbeMode, "probe mode while idle-gated, want empty")
}

// 探针执行中下一轮排期尚未确定，不能把内部节流点当作未来排期输出。
func TestUpgradeStatsNextProbeAtHiddenWhileProbeInFlight(t *testing.T) {
	base := time.Now()
	h := newUpgradeHarness(t)
	h.startRepairTrial(t, base)
	release := make(chan struct{})
	h.tr.runner.probeFn = func(context.Context, transport.Transport) probeOutcome {
		<-release
		return probeOutcome{status: probeInconclusive}
	}
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.nextProbeAt = time.Time{}
	h.tr.ctl.mu.Unlock()

	h.tr.ctl.upgradeTick(time.Now())
	h.tr.ctl.mu.Lock()
	inFlight := h.tr.ctl.st.probeInFlight
	next := h.tr.ctl.st.nextProbeAt
	h.tr.ctl.mu.Unlock()
	require.False(t, !inFlight || next.IsZero(), "test setup: inFlight=%v nextProbeAt=%v, want a running probe with an internal throttle", inFlight, next)
	{
		up := h.tr.Stats().H3Upgrade
		require.False(t, up == nil || up.NextProbeAt != nil, "next probe while a probe is running = %+v, want nil", up)
		require.Empty(t, up.ProbeMode, "probe mode while a probe is running, want empty")
	}

	close(release)
	require.Eventually(t, func() bool {
		h.tr.ctl.mu.Lock()
		defer h.tr.ctl.mu.Unlock()
		return !h.tr.ctl.st.probeInFlight
	}, 3*time.Second, 5*time.Millisecond, "probe round did not finish")
}

// 探针被门禁挡住时必须省略 next_probe_at，不能继续暴露内部节流时间。
func TestUpgradeStatsNextProbeAtHiddenWhenProbeBlocked(t *testing.T) {
	for _, tt := range []struct {
		name           string
		block          func(h *upgradeHarness, base time.Time)
		wantBlocked    string
		wantH2Schedule bool
	}{
		{
			name: "alt-svc cleared",
			block: func(h *upgradeHarness, base time.Time) {
				h.altSvc.Observe(altSvcResponse("clear"))
			},
			wantBlocked: "server does not advertise h3",
		},
		{
			name: "alt-svc expired",
			block: func(h *upgradeHarness, base time.Time) {
				h.altSvc.mu.Lock()
				h.altSvc.expires = base.Add(-time.Second)
				h.altSvc.mu.Unlock()
			},
			wantBlocked: "server does not advertise h3",
		},
		{
			name: "h2 down",
			block: func(h *upgradeHarness, base time.Time) {
				h.tr.ctl.markH2Down(errors.New("h2 failed"))
			},
			wantBlocked: "h2 is down; using h3 rescue",
		},
		{
			name: "h3 unsupported",
			block: func(h *upgradeHarness, base time.Time) {
				h.tr.ctl.markH3Unsupported(errors.New("h3 unsupported"))
			},
			wantBlocked:    "h3 is unavailable",
			wantH2Schedule: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base := time.Now()
			h := newUpgradeHarness(t)
			h.prime(base)
			h.advertise()
			h.tr.ctl.mu.Lock()
			h.tr.ctl.st.nextProbeAt = base.Add(time.Hour)
			h.tr.ctl.mu.Unlock()
			tt.block(h, base)
			h.tr.ctl.upgradeTick(base.Add(time.Second))
			up := h.tr.Stats().H3Upgrade
			require.NotNil(t, up, "upgrade stats missing")
			require.Equal(t, tt.wantBlocked, up.BlockedReason, "blocked reason = %q, want %q", up.BlockedReason, tt.wantBlocked)
			if tt.wantH2Schedule {
				require.NotNil(t, up.NextProbeAt, "h2 periodic probe must remain scheduled when only h3 is unsupported")
				require.Equal(t, "h2_only", up.ProbeMode, "probe mode with h3 unsupported = %q, want h2_only", up.ProbeMode)
			} else {
				require.Nil(t, up.NextProbeAt, "next probe while blocked, want nil")
				require.Empty(t, up.ProbeMode, "probe mode while blocked = %q, want empty", up.ProbeMode)
			}
		})
	}
}

// 缺少探针配置时调度器不会发起探针，不能暴露残留的节流时间。
func TestUpgradeStatsNextProbeAtRequiresProbeConfig(t *testing.T) {
	tr := newTransport(Config{
		Primary:        &fakeTransport{stream: &fakeStream{}},
		BuildSecondary: func() (transport.Transport, error) { return &fakeTransport{stream: &fakeStream{}}, nil },
		ProbeEndpoint:  "/v3/probe",
		AltSvc:         NewAltSvc(443),
	}, time.Hour)
	tr.ctl.setTuning(func(c *controller) { c.probeInterval = time.Hour })
	tr.ctl.setTuning(func(c *controller) { c.trialProbeInterval = time.Hour })
	tr.runner.probeSpeed = func() (int64, int64) { return 0, 0 }
	t.Cleanup(func() { _ = tr.Close() })

	base := time.Now()
	tr.cfg.AltSvc.Observe(altSvcResponse(`h3=":443"; ma=3600`))
	tr.ctl.mu.Lock()
	tr.ctl.st.nextProbeAt = base.Add(time.Hour)
	tr.ctl.mu.Unlock()
	tr.ctl.upgradeTick(base.Add(time.Second))
	up := tr.Stats().H3Upgrade
	require.NotNil(t, up, "upgrade stats missing")
	require.Nil(t, up.NextProbeAt, "next probe without probe config, want nil")
}

// off 相位的对外时间取 h2 内部排期/退避与端点冷却的较晚者；h3 冷却不拖住 h2 探测。
func TestUpgradeStatsNextProbeAtUsesOffPhaseDeadlines(t *testing.T) {
	for _, tt := range []struct {
		name     string
		throttle time.Duration
		deadline time.Duration
		want     time.Duration
		set      func(tr *Transport, until time.Time)
	}{
		{
			name: "endpoint cooldown later than throttle", throttle: 10 * time.Minute, deadline: 30 * time.Minute, want: 30 * time.Minute,
			set: func(tr *Transport, until time.Time) {
				tr.ctl.updateState(func(s *state) { s.probeUnsupportedUntil = time.Unix(0, until.UnixNano()) })
			},
		},
		{
			name: "throttle later than endpoint cooldown", throttle: 40 * time.Minute, deadline: 30 * time.Minute, want: 40 * time.Minute,
			set: func(tr *Transport, until time.Time) {
				tr.ctl.updateState(func(s *state) { s.probeUnsupportedUntil = time.Unix(0, until.UnixNano()) })
			},
		},
		{
			name: "endpoint cooldown without throttle", throttle: 0, deadline: 30 * time.Minute, want: 30 * time.Minute,
			set: func(tr *Transport, until time.Time) {
				tr.ctl.updateState(func(s *state) { s.probeUnsupportedUntil = time.Unix(0, until.UnixNano()) })
			},
		},
		{
			name: "h3 rescue cooldown ignored", throttle: 0, deadline: 2 * time.Minute, want: 0,
			set: func(tr *Transport, until time.Time) {
				tr.ctl.updateState(func(s *state) { s.h3CooldownUntil = time.Unix(0, until.UnixNano()) })
			},
		},
		{
			name: "h3 probe cooldown ignored", throttle: time.Minute, deadline: 5 * time.Minute, want: time.Minute,
			set: func(tr *Transport, until time.Time) {
				tr.ctl.updateState(func(s *state) { s.h3ProbeCooldownUntil = time.Unix(0, until.UnixNano()) })
			},
		},
		{
			name: "expired cooldown without throttle", throttle: 0, deadline: -time.Minute, want: 0,
			set: func(tr *Transport, until time.Time) {
				tr.ctl.updateState(func(s *state) { s.probeUnsupportedUntil = time.Unix(0, until.UnixNano()) })
			},
		},
		{
			name: "expired cooldown keeps throttle", throttle: 10 * time.Minute, deadline: -time.Minute, want: 10 * time.Minute,
			set: func(tr *Transport, until time.Time) {
				tr.ctl.updateState(func(s *state) { s.probeUnsupportedUntil = time.Unix(0, until.UnixNano()) })
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base := time.Now()
			h := newUpgradeHarness(t)
			h.prime(base)
			h.advertise()
			h.tr.ctl.updateState(func(s *state) {
				s.startupProbePending = false
				s.h3Seen = true
			})
			h.tr.ctl.mu.Lock()
			h.tr.ctl.st.nextProbeAt = time.Time{}
			if tt.throttle > 0 {
				h.tr.ctl.st.nextProbeAt = base.Add(tt.throttle)
			}
			h.tr.ctl.mu.Unlock()
			tt.set(h.tr, base.Add(tt.deadline))
			up := h.tr.Stats().H3Upgrade
			require.NotNil(t, up, "upgrade stats missing")
			if tt.want == 0 {
				require.Nil(t, up.NextProbeAt, "next probe, want nil")
				return
			}
			{
				want := base.Add(tt.want)
				require.False(t, up.NextProbeAt == nil || !up.NextProbeAt.Equal(want), "next probe = %v, want %v", up.NextProbeAt, want)
			}
		})
	}
}

// trial 的确认探针不依赖 Alt-Svc；upgraded 不再排期周期复核，next_probe_at 恒为空。
func TestUpgradeStatsNextProbeAtStaysInUpgradePhasesWithoutAltSvc(t *testing.T) {
	for _, tt := range []struct {
		name      string
		start     func(h *upgradeHarness, base time.Time) time.Time
		wantPhase upgradePhase
		wantNil   bool
	}{
		{
			name:      "trial",
			start:     func(h *upgradeHarness, base time.Time) time.Time { return h.startRepairTrial(t, base) },
			wantPhase: upgradeTrial,
		},
		{
			name:      "upgraded",
			start:     func(h *upgradeHarness, base time.Time) time.Time { return h.startUpgraded(t, base) },
			wantPhase: upgradeUpgraded,
			wantNil:   true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base := time.Now()
			h := newUpgradeHarness(t)
			tt.start(h, base)
			before := h.tr.Stats().H3Upgrade
			require.NotNil(t, before, "upgrade stats missing")
			if tt.wantNil {
				require.Nil(t, before.NextProbeAt, "upgraded must not schedule a periodic review")
			} else {
				require.NotNil(t, before.NextProbeAt, "trial next probe before Alt-Svc expiry = %+v, want scheduled time", before)
			}
			h.altSvc.mu.Lock()
			h.altSvc.expires = base.Add(-time.Minute)
			h.altSvc.mu.Unlock()
			after := h.tr.Stats().H3Upgrade
			{
				phase := phaseOf(h.tr)
				require.Equal(t, tt.wantPhase, phase, "phase = %v, want %v", phase, tt.wantPhase)
			}
			require.NotNil(t, after, "upgrade stats missing")
			if tt.wantNil {
				require.Nil(t, after.NextProbeAt, "upgraded must not schedule a periodic review after Alt-Svc expiry")
			} else {
				require.NotNil(t, after.NextProbeAt, "trial next probe after Alt-Svc expiry = %+v, want %v", after, *before.NextProbeAt)
				require.True(t, after.NextProbeAt.Equal(*before.NextProbeAt), "trial next probe after Alt-Svc expiry = %v, want %v", after.NextProbeAt, *before.NextProbeAt)
			}
		})
	}
}

// upgrade 冷却只阻止进入 trial，质量探针照常调度，next_probe_at 不应被隐藏。
func TestUpgradeStatsNextProbeAtSurvivesUpgradeCooldown(t *testing.T) {
	base := time.Now()
	h := newUpgradeHarness(t)
	start := h.startRepairTrial(t, base)
	at := start.Add(time.Second)
	h.tr.ctl.revertUpgrade(at, "test exit", config.H3UpgradeCooldown)
	want := h.tr.ctl.stateSnapshot().nextProbeAt
	h.tr.ctl.upgradeTick(at.Add(time.Second))
	up := h.tr.Stats().H3Upgrade
	require.NotNil(t, up, "upgrade stats missing")
	require.Equal(t, "waiting for upgrade cooldown", up.BlockedReason, "blocked reason = %q, want waiting for upgrade cooldown", up.BlockedReason)
	require.False(t, up.NextProbeAt == nil || !up.NextProbeAt.Equal(want), "next probe during upgrade cooldown = %v, want %v", up.NextProbeAt, want)
}
