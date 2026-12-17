package failover

import (
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
)

// 未进入 trial 时也必须能解释卡在哪一步，并随最新判定更新。
func TestUpgradeBlockedReasonFollowsDecision(t *testing.T) {
	h := newUpgradeHarness(t, true)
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

	h.tr.upgradeTick(at.Add(time.Second + config.H3UpgradeProbeTTL + time.Second))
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
			h := newUpgradeHarness(t, true)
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
	h := newUpgradeHarness(t, true)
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
	h := newUpgradeHarness(t, true)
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

func TestUpgradeStatsNextProbeAt(t *testing.T) {
	h := newUpgradeHarness(t, true)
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
