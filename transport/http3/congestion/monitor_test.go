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
	live := f.NewConn()
	live.obs.store(Snapshot{Samples: 5})
	liveCtx, cancelLive := context.WithCancel(context.Background())
	defer cancelLive()
	m.Track(liveCtx, live)

	dead := f.NewConn()
	dead.obs.store(Snapshot{Samples: 5})
	deadCtx, cancelDead := context.WithCancel(context.Background())
	m.Track(deadCtx, dead)
	cancelDead()

	snaps, elided := m.Snapshots(8)
	require.Len(t, snaps, 1)
	require.Zero(t, elided)
	require.Equal(t, string(ModeAuto), snaps[0].Mode)

	cancelLive()
	snaps, elided = m.Snapshots(8)
	require.Empty(t, snaps, "连接关闭后必须从快照里消失")
	require.Zero(t, elided)
}

// 握手后没发过数据的连接（样本为 0）不出日志且不占名额；超过上限只报数量。
func TestMonitorSkipsQuietAndCapsOutput(t *testing.T) {
	t.Parallel()

	f, err := New(Config{Mode: ModeAuto, MaxTxBPS: config.MbpsToBPS(50)})
	require.NoError(t, err)
	m := NewMonitor()
	ctx := context.Background()

	quiet := f.NewConn()
	quiet.obs.store(Snapshot{Samples: 0})
	m.Track(ctx, quiet)

	for i := range 3 {
		c := f.NewConn()
		c.obs.store(Snapshot{Samples: uint64(i + 1)})
		m.Track(ctx, c)
	}

	snaps, elided := m.Snapshots(2)
	require.Len(t, snaps, 2, "没有样本的连接不得占名额")
	require.Equal(t, 1, elided)
	for _, s := range snaps {
		require.NotZero(t, s.Samples)
	}

	all, elided := m.Snapshots(0)
	require.Len(t, all, 3)
	require.Zero(t, elided)
}

// nil Monitor 不得 panic：h3 未启用时 statsLoop 照样在跑。
func TestMonitorNilIsInert(t *testing.T) {
	t.Parallel()

	var m *Monitor
	m.Track(context.Background(), nil)
	snaps, elided := m.Snapshots(8)
	require.Nil(t, snaps)
	require.Zero(t, elided)
}
