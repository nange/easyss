package http3

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport/http3/congestion"
)

// /stats 的 h3_congestion 来自池当前连接的控制器快照：没有当前连接时必须显式报 false，
// 否则调用方会把零值当成真实算法。
func TestCongestionStatsReportsSnapshot(t *testing.T) {
	t.Parallel()

	f, err := congestion.New(congestion.Config{Mode: congestion.ModeAuto, MaxTxBPS: config.MbpsToBPS(30)})
	require.NoError(t, err)
	p := newCongestionTestPool(t)
	m := addCongestionTestConn(t, p, "primary", f.NewConn())

	cs, ok := p.CongestionStats()
	require.True(t, ok)
	require.Equal(t, "auto", cs.Mode)
	require.Equal(t, "bbr", cs.Active)
	require.Equal(t, config.MbpsToBPS(30), cs.TargetBPS)

	require.NoError(t, m.Close())
	_, ok = p.CongestionStats()
	require.False(t, ok, "a closed current connection must not leave stats behind")

	_, ok = (&quicPool{}).CongestionStats()
	require.False(t, ok, "a pool without a connection has nothing to report")
}
