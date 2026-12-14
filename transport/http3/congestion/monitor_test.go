package congestion

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
)

// 服务端没有 /stats：Monitor 是 30s 周期日志的唯一数据源，关闭的连接必须自己退场。
func TestMonitorDropsClosedConnections(t *testing.T) {
	t.Parallel()

	f, err := New(Config{Mode: ModeAuto, MaxTxBPS: config.MbpsToBPS(50)})
	require.NoError(t, err)

	m := NewMonitor()
	liveCtx, cancelLive := context.WithCancel(context.Background())
	defer cancelLive()
	m.Track(liveCtx, f.NewConn())

	deadCtx, cancelDead := context.WithCancel(context.Background())
	m.Track(deadCtx, f.NewConn())
	cancelDead()

	snaps := m.Snapshots()
	require.Len(t, snaps, 1)
	require.Equal(t, string(ModeAuto), snaps[0].Mode)

	cancelLive()
	require.Empty(t, m.Snapshots(), "连接关闭后必须从快照里消失")
}

// nil Monitor 不得 panic：h3 未启用时 statsLoop 照样在跑。
func TestMonitorNilIsInert(t *testing.T) {
	t.Parallel()

	var m *Monitor
	m.Track(context.Background(), nil)
	require.Empty(t, m.Snapshots())
}
