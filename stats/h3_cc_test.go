package stats

import (
	"encoding/json"
	"testing"

	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/diag"
)

// /stats 的 h3 拥塞快照是运维查询的契约：h3_congestion 以对象形式平铺进快照，
// 含 auto 判 RTT 膨胀用的最近窗口基准 rtt_base_ms。
func TestSnapshotJSONCarriesH3Congestion(t *testing.T) {
	snap := Collect()
	snap.TransportStats = transport.TransportStats{
		H3Conns: 1,
		H3State: "active",
		H3Congestion: &diag.CongestionStats{
			Mode:         "auto",
			Active:       "brutal",
			TargetBPS:    1_000_000,
			DeliveredBPS: 250_000,
			RTTBaseMs:    361,
		},
	}

	body, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	cc, ok := decoded["h3_congestion"].(map[string]any)
	if !ok {
		t.Fatalf("h3_congestion missing from the payload: %v", decoded["h3_congestion"])
	}
	if cc["mode"] != "auto" || cc["active"] != "brutal" {
		t.Fatalf("congestion snapshot = %v", cc)
	}
	if cc["target_bps"] != float64(1_000_000) {
		t.Fatalf("target_bps = %v", cc["target_bps"])
	}
	if cc["delivered_bps"] != float64(250_000) {
		t.Fatalf("delivered_bps = %v", cc["delivered_bps"])
	}
	if cc["rtt_base_ms"] != float64(361) {
		t.Fatalf("rtt_base_ms = %v", cc["rtt_base_ms"])
	}
}

// 切换是事件而不是采样：两个分档计数器之和必须等于总数。
func TestRecordH3CCSwitchCounters(t *testing.T) {
	ResetCounters()
	t.Cleanup(ResetCounters)

	RecordH3CCSwitchToBrutal()
	RecordH3CCSwitchToBBR()

	snap := Collect()
	if snap.H3CCSwitches != 2 || snap.H3CCSwitchToBrutal != 1 || snap.H3CCSwitchToBBR != 1 {
		t.Fatalf("switches = %d (brutal %d, bbr %d), want 2 (1, 1)",
			snap.H3CCSwitches, snap.H3CCSwitchToBrutal, snap.H3CCSwitchToBBR)
	}
}
