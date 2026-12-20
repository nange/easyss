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
)

// 未进入 trial 时也必须能解释卡在哪一步，并随最新判定更新。
func TestUpgradeBlockedReasonFollowsDecision(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	if got := h.tr.Stats().H3Upgrade.BlockedReason; got != "server does not advertise h3" {
		t.Fatalf("blocked reason without Alt-Svc = %q", got)
	}

	h.advertise()
	h.tr.upgradeTick(base.Add(time.Second))
	if got := h.tr.Stats().H3Upgrade.BlockedReason; got != "waiting for a fresh h2 probe" {
		t.Fatalf("blocked reason before probes = %q", got)
	}

	at := base.Add(2 * time.Second)
	h.injectProbe(at, outcomeOK(20<<20, 60*time.Millisecond), outcomeOK(22<<20, 100*time.Millisecond))
	if got := h.tr.Stats().H3Upgrade.BlockedReason; got != "h3 is not clearly better than h2" {
		t.Fatalf("blocked reason for a healthy but not-better h3 = %q", got)
	}

	h.injectProbe(at.Add(time.Second), outcomeOK(20<<20, 60*time.Millisecond), outcomeOK(200<<10, 60*time.Millisecond))
	if got := h.tr.Stats().H3Upgrade.BlockedReason; got != "h3 probe below the quality floor" {
		t.Fatalf("blocked reason below quality floor = %q", got)
	}

	expired := time.Now().Add(-config.H3UpgradeProbeTTL - time.Second)
	h.tr.stateMu.Lock()
	h.tr.quality.h2.probe.at = expired
	h.tr.quality.h3.probe.at = expired
	h.tr.stateMu.Unlock()
	h.tr.upgradeTick(time.Now())
	if got := h.tr.Stats().H3Upgrade.BlockedReason; got != "waiting for a fresh h2 probe" {
		t.Fatalf("blocked reason after probe expiry = %q", got)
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
			if got := h.tr.Stats().H3Upgrade.BlockedReason; got != tt.want {
				t.Fatalf("blocked reason = %q, want %q", got, tt.want)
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
	if got := phaseOf(h.tr); got != upgradeTrial {
		t.Fatalf("phase = %v, want trial", got)
	}
	if got := h.tr.Stats().H3Upgrade.BlockedReason; got != "" {
		t.Fatalf("blocked reason after trial starts = %q, want empty", got)
	}
}

func TestUpgradeBlockedReasonCoversCooldown(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	h.prime(base)
	h.advertise()
	h.injectProbe(base.Add(time.Second), outcomeFailed(), outcomeOK(400<<10, 80*time.Millisecond))
	if got := phaseOf(h.tr); got != upgradeTrial {
		t.Fatalf("phase = %v, want trial", got)
	}
	h.tr.stateMu.Lock()
	h.tr.revertUpgradeLocked(base.Add(2*time.Second), "test exit", config.H3UpgradeCooldown)
	h.tr.stateMu.Unlock()
	h.tr.upgradeTick(base.Add(3 * time.Second))
	if got := h.tr.Stats().H3Upgrade.BlockedReason; got != "waiting for upgrade cooldown" {
		t.Fatalf("blocked reason during cooldown = %q", got)
	}
}

// 退出 trial 后不等到下一个 tick，快照就应给出当前阻塞原因。
func TestUpgradeStatsBlockedReasonAfterTrialExit(t *testing.T) {
	base := time.Now()
	h := newUpgradeHarness(t)
	start := h.startRepairTrial(t, base)
	if up := h.tr.Stats().H3Upgrade; up == nil || up.BlockedReason != "" {
		t.Fatalf("blocked reason in trial = %+v, want empty", up)
	}
	h.tr.stateMu.Lock()
	h.tr.revertUpgradeLocked(start.Add(time.Second), "test exit", config.H3UpgradeCooldown)
	h.tr.stateMu.Unlock()
	up := h.tr.Stats().H3Upgrade
	if up == nil || up.Phase != "off" {
		t.Fatalf("upgrade stats right after exit = %+v, want phase off", up)
	}
	if up.BlockedReason != "waiting for upgrade cooldown" {
		t.Fatalf("blocked reason right after exit = %q, want waiting for upgrade cooldown", up.BlockedReason)
	}
}

// blocked_reason 不能等下一次 tick 才反映外部条件变化。
func TestUpgradeStatsBlockedReasonFollowsCurrentGate(t *testing.T) {
	base := time.Now()
	h := newUpgradeHarness(t)
	h.prime(base)
	if up := h.tr.Stats().H3Upgrade; up == nil || up.BlockedReason != "server does not advertise h3" {
		t.Fatalf("blocked reason before Alt-Svc = %+v", up)
	}
	h.advertise()
	if up := h.tr.Stats().H3Upgrade; up == nil || up.BlockedReason != "waiting for a fresh h2 probe" {
		t.Fatalf("blocked reason after Alt-Svc without tick = %+v", up)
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
			breakH3: func(h *upgradeHarness) { h.tr.markH3Unsupported(errors.New("h3 unsupported")) },
		},
		{
			name: "h3 cooling down",
			breakH3: func(h *upgradeHarness) {
				h.tr.h3CooldownUntil.Store(time.Now().Add(time.Minute).UnixNano())
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base := time.Now()
			h := newUpgradeHarness(t)
			h.prime(base)
			h.advertise()
			h.tr.markH2Down(errors.New("h2 failed"))
			tt.breakH3(h)
			up := h.tr.Stats().H3Upgrade
			if up == nil || up.Phase != "off" {
				t.Fatalf("upgrade stats = %+v, want phase off", up)
			}
			if up.BlockedReason != "h2 is down; h3 rescue unavailable" {
				t.Fatalf("blocked reason = %q, want h2 is down; h3 rescue unavailable", up.BlockedReason)
			}
		})
	}
}

func TestUpgradeStatsNextProbeAt(t *testing.T) {
	h := newUpgradeHarness(t)
	base := time.Now()
	start := h.startRepairTrial(t, base)
	up := h.tr.Stats().H3Upgrade
	if up == nil || up.NextProbeAt == nil {
		t.Fatalf("upgrade stats next probe = %+v, want scheduled time", up)
	}
	if want := start.Add(h.tr.trialProbeInterval); !up.NextProbeAt.Equal(want) {
		t.Fatalf("next probe = %v, want %v", up.NextProbeAt, want)
	}

	h.tr.stateMu.Lock()
	h.tr.nextProbeAt = time.Time{}
	h.tr.stateMu.Unlock()
	if up := h.tr.Stats().H3Upgrade; up == nil || up.NextProbeAt != nil {
		t.Fatalf("unset next probe must be omitted, got %+v", up)
	}
}

// 内部排期取 UTC 时间（模拟 Android 上 time.Local 为 UTC）时，导出的 /stats 字段也必须带 +08:00。
func TestUpgradeStatsNextProbeAtUsesChinaTimezone(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startRepairTrial(t, time.Now())
	want := time.Now().Add(time.Hour).UTC()
	h.tr.stateMu.Lock()
	h.tr.nextProbeAt = want
	h.tr.stateMu.Unlock()

	up := h.tr.Stats().H3Upgrade
	if up == nil || up.NextProbeAt == nil {
		t.Fatalf("upgrade stats next probe = %+v, want scheduled time", up)
	}
	if !up.NextProbeAt.Equal(want) {
		t.Fatalf("next probe = %v, want same instant %v", up.NextProbeAt, want)
	}
	if _, offset := up.NextProbeAt.Zone(); offset != 8*60*60 {
		t.Fatalf("next probe offset = %d, want +08:00", offset)
	}

	raw, err := json.Marshal(up)
	if err != nil {
		t.Fatalf("marshal upgrade stats: %v", err)
	}
	var decoded struct {
		NextProbeAt string `json:"next_probe_at"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal upgrade stats: %v", err)
	}
	if !strings.HasSuffix(decoded.NextProbeAt, "+08:00") {
		t.Fatalf("next_probe_at = %q, want +08:00 offset", decoded.NextProbeAt)
	}
	if got, err := time.Parse(time.RFC3339Nano, decoded.NextProbeAt); err != nil || !got.Equal(want) {
		t.Fatalf("parse next_probe_at = %v, err = %v, want %v", got, err, want)
	}
}

// trial 诊断时间戳同样按中国标准时间导出，且最近探针时间与轮次对应同一轮调度。
func TestUpgradeStatsTrialDiagnosticsTimezoneAndProbeRound(t *testing.T) {
	h := newUpgradeHarness(t)
	start := time.Now().UTC()
	h.startRepairTrial(t, start.Add(-time.Second))
	probeAt := start.Add(time.Minute).UTC()
	h.tr.stateMu.Lock()
	h.tr.lastProbeAt = probeAt
	h.tr.probeRound = 7
	h.tr.stateMu.Unlock()

	up := h.tr.Stats().H3Upgrade
	if up == nil || up.TrialStartedAt == nil || up.LastProbeAt == nil {
		t.Fatalf("upgrade stats trial diagnostics = %+v, want trial_started_at and last_probe_at", up)
	}
	if !up.TrialStartedAt.Equal(start) || !up.LastProbeAt.Equal(probeAt) {
		t.Fatalf("trial diagnostics = %v / %v, want %v / %v", up.TrialStartedAt, up.LastProbeAt, start, probeAt)
	}
	for name, at := range map[string]time.Time{"trial_started_at": *up.TrialStartedAt, "last_probe_at": *up.LastProbeAt} {
		if _, offset := at.Zone(); offset != 8*60*60 {
			t.Fatalf("%s offset = %d, want +08:00", name, offset)
		}
	}
	if up.ProbeRound != 7 {
		t.Fatalf("probe_round = %d, want 7", up.ProbeRound)
	}

	raw, err := json.Marshal(up)
	if err != nil {
		t.Fatalf("marshal upgrade stats: %v", err)
	}
	var decoded struct {
		TrialStartedAt string `json:"trial_started_at"`
		LastProbeAt    string `json:"last_probe_at"`
		ProbeRound     uint64 `json:"probe_round"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal upgrade stats: %v", err)
	}
	for name, got := range map[string]string{"trial_started_at": decoded.TrialStartedAt, "last_probe_at": decoded.LastProbeAt} {
		if !strings.HasSuffix(got, "+08:00") {
			t.Fatalf("%s = %q, want +08:00 offset", name, got)
		}
	}
	if got, err := time.Parse(time.RFC3339Nano, decoded.TrialStartedAt); err != nil || !got.Equal(start) {
		t.Fatalf("parse trial_started_at = %v, err = %v, want %v", got, err, start)
	}
	if decoded.ProbeRound != 7 {
		t.Fatalf("json probe_round = %d, want 7", decoded.ProbeRound)
	}
}

// 常态探针排期已到但空闲门控不通过时，旧时间点不再是未来排期，必须省略。
func TestUpgradeStatsNextProbeAtHiddenWhenProbeIdleGateBlocks(t *testing.T) {
	base := time.Now()
	h := newUpgradeHarness(t)
	h.prime(base)
	h.advertise()
	h.tr.startupProbePending = false
	h.tr.probeSpeed = func() (int64, int64) {
		return config.H3UpgradeIdleMaxUploadBPS + 1, 0
	}
	h.tr.stateMu.Lock()
	h.tr.nextProbeAt = base.Add(-time.Minute)
	h.tr.stateMu.Unlock()

	h.tr.upgradeTick(base.Add(time.Second))
	up := h.tr.Stats().H3Upgrade
	if up == nil || up.ProbeIdleSkips != 1 {
		t.Fatalf("upgrade stats after idle skip = %+v, want 1 idle skip", up)
	}
	if up.NextProbeAt != nil {
		t.Fatalf("next probe while idle-gated = %v, want nil", *up.NextProbeAt)
	}
}

// 探针执行中下一轮排期尚未确定，不能把内部节流点当作未来排期输出。
func TestUpgradeStatsNextProbeAtHiddenWhileProbeInFlight(t *testing.T) {
	base := time.Now()
	h := newUpgradeHarness(t)
	h.startRepairTrial(t, base)
	release := make(chan struct{})
	h.tr.probeFn = func(context.Context, transport.Transport) probeOutcome {
		<-release
		return probeOutcome{status: probeInconclusive}
	}
	h.tr.stateMu.Lock()
	h.tr.nextProbeAt = time.Time{}
	h.tr.stateMu.Unlock()

	h.tr.upgradeTick(time.Now())
	h.tr.stateMu.Lock()
	inFlight := h.tr.probeInFlight
	next := h.tr.nextProbeAt
	h.tr.stateMu.Unlock()
	if !inFlight || next.IsZero() {
		t.Fatalf("test setup: inFlight=%v nextProbeAt=%v, want a running probe with an internal throttle", inFlight, next)
	}
	if up := h.tr.Stats().H3Upgrade; up == nil || up.NextProbeAt != nil {
		t.Fatalf("next probe while a probe is running = %+v, want nil", up)
	}

	close(release)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		h.tr.stateMu.Lock()
		done := !h.tr.probeInFlight
		h.tr.stateMu.Unlock()
		if done {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("probe round did not finish")
}

// 探针被门禁挡住时必须省略 next_probe_at，不能继续暴露内部节流时间。
func TestUpgradeStatsNextProbeAtHiddenWhenProbeBlocked(t *testing.T) {
	for _, tt := range []struct {
		name        string
		block       func(h *upgradeHarness, base time.Time)
		wantBlocked string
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
				h.tr.markH2Down(errors.New("h2 failed"))
			},
			wantBlocked: "h2 is down; using h3 rescue",
		},
		{
			name: "h3 unsupported",
			block: func(h *upgradeHarness, base time.Time) {
				h.tr.markH3Unsupported(errors.New("h3 unsupported"))
			},
			wantBlocked: "h3 is unavailable",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base := time.Now()
			h := newUpgradeHarness(t)
			h.prime(base)
			h.advertise()
			h.tr.stateMu.Lock()
			h.tr.nextProbeAt = base.Add(time.Hour)
			h.tr.stateMu.Unlock()
			tt.block(h, base)
			h.tr.upgradeTick(base.Add(time.Second))
			up := h.tr.Stats().H3Upgrade
			if up == nil {
				t.Fatal("upgrade stats missing")
			}
			if up.BlockedReason != tt.wantBlocked {
				t.Fatalf("blocked reason = %q, want %q", up.BlockedReason, tt.wantBlocked)
			}
			if up.NextProbeAt != nil {
				t.Fatalf("next probe while blocked = %v, want nil", *up.NextProbeAt)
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
	tr.probeInterval = time.Hour
	tr.trialProbeInterval = time.Hour
	tr.probeSpeed = func() (int64, int64) { return 0, 0 }
	t.Cleanup(func() { _ = tr.Close() })

	base := time.Now()
	tr.cfg.AltSvc.Observe(altSvcResponse(`h3=":443"; ma=3600`))
	tr.stateMu.Lock()
	tr.nextProbeAt = base.Add(time.Hour)
	tr.stateMu.Unlock()
	tr.upgradeTick(base.Add(time.Second))
	up := tr.Stats().H3Upgrade
	if up == nil {
		t.Fatal("upgrade stats missing")
	}
	if up.NextProbeAt != nil {
		t.Fatalf("next probe without probe config = %v, want nil", *up.NextProbeAt)
	}
}

// 冷却门禁下对外时间取内部节流点与冷却截止时间的较晚者；冷却过期后不再计入。
func TestUpgradeStatsNextProbeAtUsesProbeCooldownDeadline(t *testing.T) {
	for _, tt := range []struct {
		name     string
		throttle time.Duration
		deadline time.Duration
		want     time.Duration
		set      func(tr *Transport, until time.Time)
	}{
		{
			name: "endpoint cooldown later than throttle", throttle: 10 * time.Minute, deadline: 30 * time.Minute, want: 30 * time.Minute,
			set: func(tr *Transport, until time.Time) { tr.probeUnsupportedUntil.Store(until.UnixNano()) },
		},
		{
			name: "throttle later than endpoint cooldown", throttle: 40 * time.Minute, deadline: 30 * time.Minute, want: 40 * time.Minute,
			set: func(tr *Transport, until time.Time) { tr.probeUnsupportedUntil.Store(until.UnixNano()) },
		},
		{
			name: "endpoint cooldown without throttle", throttle: 0, deadline: 30 * time.Minute, want: 30 * time.Minute,
			set: func(tr *Transport, until time.Time) { tr.probeUnsupportedUntil.Store(until.UnixNano()) },
		},
		{
			name: "h3 rescue cooldown", throttle: 0, deadline: 2 * time.Minute, want: 2 * time.Minute,
			set: func(tr *Transport, until time.Time) { tr.h3CooldownUntil.Store(until.UnixNano()) },
		},
		{
			name: "h3 probe cooldown", throttle: time.Minute, deadline: 5 * time.Minute, want: 5 * time.Minute,
			set: func(tr *Transport, until time.Time) { tr.h3ProbeCooldownUntil.Store(until.UnixNano()) },
		},
		{
			name: "expired cooldown without throttle", throttle: 0, deadline: -time.Minute, want: 0,
			set: func(tr *Transport, until time.Time) { tr.probeUnsupportedUntil.Store(until.UnixNano()) },
		},
		{
			name: "expired cooldown keeps throttle", throttle: 10 * time.Minute, deadline: -time.Minute, want: 10 * time.Minute,
			set: func(tr *Transport, until time.Time) { tr.probeUnsupportedUntil.Store(until.UnixNano()) },
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base := time.Now()
			h := newUpgradeHarness(t)
			h.prime(base)
			h.advertise()
			h.tr.stateMu.Lock()
			h.tr.nextProbeAt = time.Time{}
			if tt.throttle > 0 {
				h.tr.nextProbeAt = base.Add(tt.throttle)
			}
			h.tr.stateMu.Unlock()
			tt.set(h.tr, base.Add(tt.deadline))
			up := h.tr.Stats().H3Upgrade
			if up == nil {
				t.Fatal("upgrade stats missing")
			}
			if tt.want == 0 {
				if up.NextProbeAt != nil {
					t.Fatalf("next probe = %v, want nil", *up.NextProbeAt)
				}
				return
			}
			if want := base.Add(tt.want); up.NextProbeAt == nil || !up.NextProbeAt.Equal(want) {
				t.Fatalf("next probe = %v, want %v", up.NextProbeAt, want)
			}
		})
	}
}

// trial/upgraded 的复核探针不依赖 Alt-Svc，宣告失效时 next_probe_at 仍应保留。
func TestUpgradeStatsNextProbeAtStaysInUpgradePhasesWithoutAltSvc(t *testing.T) {
	for _, tt := range []struct {
		name      string
		start     func(h *upgradeHarness, base time.Time) time.Time
		wantPhase upgradePhase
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
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base := time.Now()
			h := newUpgradeHarness(t)
			tt.start(h, base)
			before := h.tr.Stats().H3Upgrade
			if before == nil || before.NextProbeAt == nil {
				t.Fatalf("next probe before Alt-Svc expiry = %+v, want scheduled time", before)
			}
			h.altSvc.mu.Lock()
			h.altSvc.expires = base.Add(-time.Minute)
			h.altSvc.mu.Unlock()
			after := h.tr.Stats().H3Upgrade
			if phase := phaseOf(h.tr); phase != tt.wantPhase {
				t.Fatalf("phase = %v, want %v", phase, tt.wantPhase)
			}
			if after == nil || after.NextProbeAt == nil || !after.NextProbeAt.Equal(*before.NextProbeAt) {
				t.Fatalf("next probe after Alt-Svc expiry = %+v, want %v", after, *before.NextProbeAt)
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
	h.tr.stateMu.Lock()
	h.tr.revertUpgradeLocked(at, "test exit", config.H3UpgradeCooldown)
	want := h.tr.nextProbeAt
	h.tr.stateMu.Unlock()
	h.tr.upgradeTick(at.Add(time.Second))
	up := h.tr.Stats().H3Upgrade
	if up == nil {
		t.Fatal("upgrade stats missing")
	}
	if up.BlockedReason != "waiting for upgrade cooldown" {
		t.Fatalf("blocked reason = %q, want waiting for upgrade cooldown", up.BlockedReason)
	}
	if up.NextProbeAt == nil || !up.NextProbeAt.Equal(want) {
		t.Fatalf("next probe during upgrade cooldown = %v, want %v", up.NextProbeAt, want)
	}
}
