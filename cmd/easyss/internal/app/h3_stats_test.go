package app

import (
	"testing"
	"time"

	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport/diag"
	"github.com/stretchr/testify/require"
)

func attrsMap(attrs []any) map[string]any {
	got := make(map[string]any, len(attrs)/2)
	for i := 0; i+1 < len(attrs); i += 2 {
		key, ok := attrs[i].(string)
		if !ok {
			continue
		}
		got[key] = attrs[i+1]
	}
	return got
}

func TestH3StatsAttrsUpgradeDiagnostics(t *testing.T) {
	// 输入故意用 UTC（模拟 time.Local 为 UTC 的平台），日志字段必须显式转成中国标准时间。
	nextProbeAt := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	trialStartedAt := time.Date(2026, 12, 17, 10, 30, 0, 0, time.UTC)
	lastProbeAt := time.Date(2026, 12, 17, 10, 50, 0, 0, time.UTC)
	snap := stats.Snapshot{
		H3State: "trial",
		H3Upgrade: &diag.H3UpgradeStats{
			Phase: "trial", Reason: "repair",
			H2GoodputBPS: 2 << 20, H3GoodputBPS: 4 << 20,
			H2RTTMs: 10, H3RTTMs: 20,
			ProbeIdleSkips: 3, CooldownMS: 1500, LastExitReason: "old exit",
			BlockedReason:  "h3 probe below the quality floor",
			NextProbeAt:    &nextProbeAt,
			TrialStartedAt: &trialStartedAt, TrialConfirm: 1, TrialReject: 0,
			LastProbeAt: &lastProbeAt, ProbeRound: 4,
		},
	}
	got := attrsMap(h3StatsAttrs(snap))
	for key, want := range map[string]any{
		"h3_state":                    "trial",
		"h3_upgrade_phase":            "trial",
		"h3_upgrade_reason":           "repair",
		"h2_goodput_kb_s":             int64(2048),
		"h3_goodput_kb_s":             int64(4096),
		"h3_upgrade_idle_skips":       uint64(3),
		"h3_upgrade_cooldown_ms":      int64(1500),
		"h3_upgrade_last_exit":        "old exit",
		"h3_upgrade_blocked_reason":   "h3 probe below the quality floor",
		"h3_upgrade_next_probe_at":    "2026-12-17T19:00:00+08:00",
		"h3_upgrade_trial_started_at": "2026-12-17T18:30:00+08:00",
		"h3_upgrade_trial_confirm":    1,
		"h3_upgrade_last_probe_at":    "2026-12-17T18:50:00+08:00",
		"h3_upgrade_probe_round":      uint64(4),
	} {
		require.Equal(t, want, got[key], "%s = %v, want %v (attrs=%v)", key, got[key], want, got)
	}

	off := stats.Snapshot{
		H3Upgrade: &diag.H3UpgradeStats{
			Phase: "off", LastExitReason: "h3 did not meet the quality threshold", CooldownMS: 300000,
		},
	}
	got = attrsMap(h3StatsAttrs(off))
	require.Equal(t, "off", got["h3_upgrade_phase"], "off phase diagnostics missing: %v", got)
	require.Equal(t, "h3 did not meet the quality threshold", got["h3_upgrade_last_exit"], "off phase diagnostics missing: %v", got)
	require.Equal(t, int64(300000), got["h3_upgrade_cooldown_ms"], "off phase diagnostics missing: %v", got)
	require.NotContains(t, got, "h2_goodput_kb_s", "off phase must not log quality values: %v", got)

	disabled := stats.Snapshot{}
	attrs := h3StatsAttrs(disabled)
	require.Empty(t, attrs, "disabled upgrade must not add attrs: %v", attrs)

	withStatus := stats.Snapshot{
		H3State:       "upgraded",
		H3ConnsStatus: "[0:2:active, 1:0:idle]",
	}
	got = attrsMap(h3StatsAttrs(withStatus))
	require.Equal(t, "[0:2:active, 1:0:idle]", got["h3_conns_status"], "h3 slot status missing from periodic stats: %v", got)
	require.NotContains(t, got, "h3_expiring_targets", "no expiring targets means no attribute: %v", got)

	withTargets := stats.Snapshot{
		H3State:           "upgraded",
		H3ConnsStatus:     "[0:1:expiring]",
		H3ExpiringTargets: "[0:example.com:443]",
	}
	got = attrsMap(h3StatsAttrs(withTargets))
	require.Equal(t, "[0:example.com:443]", got["h3_expiring_targets"], "expiring targets missing from periodic stats: %v", got)
}

func TestH2StatsAttrsExpiringTargets(t *testing.T) {
	require.Empty(t, h2StatsAttrs(stats.Snapshot{}), "no h2 expiring targets means no attrs")
	got := attrsMap(h2StatsAttrs(stats.Snapshot{H2ExpiringTargets: "[priority:0:example.com:443]"}))
	require.Equal(t, "[priority:0:example.com:443]", got["h2_expiring_targets"],
		"h2 expiring targets missing from periodic stats: %v", got)
}
