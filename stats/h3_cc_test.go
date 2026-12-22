package stats

import (
	"encoding/json"
	"testing"

	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/diag"
	"github.com/stretchr/testify/require"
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
	require.NoError(t, err, "marshal")
	var decoded map[string]any
	{
		err := json.Unmarshal(body, &decoded)
		require.NoError(t, err, "unmarshal")
	}
	cc, ok := decoded["h3_congestion"].(map[string]any)
	require.True(t, ok, "h3_congestion missing from the payload: %v", decoded["h3_congestion"])
	require.False(t, cc["mode"] != "auto" || cc["active"] != "brutal", "congestion snapshot = %v", cc)
	require.InDelta(t, float64(1_000_000), cc["target_bps"], 0, "target_bps = %v", cc["target_bps"])
	require.InDelta(t, float64(250_000), cc["delivered_bps"], 0, "delivered_bps = %v", cc["delivered_bps"])
	require.InDelta(t, float64(361), cc["rtt_base_ms"], 0, "rtt_base_ms = %v", cc["rtt_base_ms"])
}

// 切换是事件而不是采样：两个分档计数器之和必须等于总数。
func TestRecordH3CCSwitchCounters(t *testing.T) {
	ResetCounters()
	t.Cleanup(ResetCounters)

	RecordH3CCSwitchToBrutal()
	RecordH3CCSwitchToBBR()

	snap := Collect()
	require.False(t, snap.H3CCSwitches != 2 || snap.H3CCSwitchToBrutal != 1 || snap.H3CCSwitchToBBR != 1, "switches = %d (brutal %d, bbr %d), want 2 (1, 1)", snap.H3CCSwitches, snap.H3CCSwitchToBrutal, snap.H3CCSwitchToBBR)
}
