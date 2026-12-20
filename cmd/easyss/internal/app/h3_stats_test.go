package app

import (
	"testing"
	"time"

	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport"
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
		H3Upgrade: &transport.H3UpgradeStats{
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
		if got[key] != want {
			t.Fatalf("%s = %v, want %v (attrs=%v)", key, got[key], want, got)
		}
	}

	off := stats.Snapshot{
		H3Upgrade: &transport.H3UpgradeStats{
			Phase: "off", LastExitReason: "h3 did not meet the quality threshold", CooldownMS: 300000,
		},
	}
	got = attrsMap(h3StatsAttrs(off))
	if got["h3_upgrade_phase"] != "off" || got["h3_upgrade_last_exit"] != "h3 did not meet the quality threshold" ||
		got["h3_upgrade_cooldown_ms"] != int64(300000) {
		t.Fatalf("off phase diagnostics missing: %v", got)
	}
	if _, ok := got["h2_goodput_kb_s"]; ok {
		t.Fatalf("off phase must not log quality values: %v", got)
	}

	disabled := stats.Snapshot{}
	if attrs := h3StatsAttrs(disabled); len(attrs) != 0 {
		t.Fatalf("disabled upgrade must not add attrs: %v", attrs)
	}

	withStatus := stats.Snapshot{
		H3State:       "upgraded",
		H3ConnsStatus: "[0:2:active, 1:0:idle]",
	}
	if got := attrsMap(h3StatsAttrs(withStatus)); got["h3_conns_status"] != "[0:2:active, 1:0:idle]" {
		t.Fatalf("h3 slot status missing from periodic stats: %v", got)
	}
}
