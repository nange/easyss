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

// 握手后没发过数据的连接（样本为 0）不出日志且不占名额；超过上限只报数量，出线顺序稳定。
func TestMonitorSkipsQuietAndCapsOutput(t *testing.T) {
	t.Parallel()

	f, err := New(Config{Mode: ModeAuto, MaxTxBPS: config.MbpsToBPS(50)})
	require.NoError(t, err)
	m := NewMonitor()
	ctx := context.Background()

	quiet := f.NewConn()
	quiet.obs.store(Snapshot{Samples: 0})
	m.Track(ctx, quiet)

	// 切过算法的优先出线，其次样本多的：三者的活跃度与切换次数都不同，顺序是确定的。
	for _, tc := range []struct{ samples, switches uint64 }{{10, 0}, {20, 2}, {30, 1}} {
		c := f.NewConn()
		c.obs.store(Snapshot{Samples: tc.samples})
		for range tc.switches {
			c.obs.recordSwitch("random_loss")
		}
		m.Track(ctx, c)
	}

	snaps, elided := m.Snapshots(2)
	require.Len(t, snaps, 2, "没有样本的连接不得占名额")
	require.Equal(t, 1, elided)
	require.Equal(t, uint64(2), snaps[0].Switches, "切换过的连接优先")
	require.Equal(t, uint64(1), snaps[1].Switches)

	all, elided := m.Snapshots(0)
	require.Len(t, all, 3)
	require.Zero(t, elided)
}

// 同分（切换次数与样本都相同）时按连接指针定序：每周期输出必须一致，不能随 map 迭代抖动。
func TestMonitorStableOrderOnTies(t *testing.T) {
	t.Parallel()

	f, err := New(Config{Mode: ModeAuto, MaxTxBPS: config.MbpsToBPS(50)})
	require.NoError(t, err)
	ctx := context.Background()

	first := f.NewConn()
	first.obs.store(Snapshot{Samples: 7, Cwnd: 111})
	second := f.NewConn()
	second.obs.store(Snapshot{Samples: 7, Cwnd: 222})
	m := NewMonitor()
	m.Track(ctx, first)
	m.Track(ctx, second)

	want, _ := m.Snapshots(2)
	for range 8 {
		got, _ := m.Snapshots(2)
		require.Equal(t, want[0].Cwnd, got[0].Cwnd)
		require.Equal(t, want[1].Cwnd, got[1].Cwnd)
	}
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

// 连接数封顶：未认证的握手连接不能按速率吃内存；腾位置先清已关闭的，再丢没样本的，
// 有样本的活跃连接不会被挤掉。
func TestMonitorCapsTrackedConnections(t *testing.T) {
	t.Parallel()

	f, err := New(Config{Mode: ModeAuto, MaxTxBPS: config.MbpsToBPS(50)})
	require.NoError(t, err)
	ctx := context.Background()

	// 活跃连接 + 一堆只有握手的连接：新来的有样本连接必须挤掉零样本的那条。
	m := NewMonitor()
	active := f.NewConn()
	active.obs.store(Snapshot{Samples: 9})
	m.Track(ctx, active)
	for range maxTracked - 1 {
		quiet := f.NewConn()
		quiet.obs.store(Snapshot{Samples: 0})
		m.Track(ctx, quiet)
	}
	require.Len(t, m.tracked, maxTracked)

	late := f.NewConn()
	late.obs.store(Snapshot{Samples: 3})
	m.Track(ctx, late)
	require.Len(t, m.tracked, maxTracked, "上限必须生效")
	require.Contains(t, m.tracked, late, "有样本的连接要进得来")
	require.Contains(t, m.tracked, active, "原有活跃连接不得被挤掉")

	// 全部都有样本时不再接纳新连接。
	full := NewMonitor()
	for range maxTracked {
		c := f.NewConn()
		c.obs.store(Snapshot{Samples: 1})
		full.Track(ctx, c)
	}
	require.Len(t, full.tracked, maxTracked)
	extra := f.NewConn()
	extra.obs.store(Snapshot{Samples: 1})
	full.Track(ctx, extra)
	require.Len(t, full.tracked, maxTracked)
	require.NotContains(t, full.tracked, extra, "没有可腾的位置时不接纳")

	// 已关闭的连接先被清掉：腾出的位置给新连接，不必等 30s 的统计周期。
	recycle := NewMonitor()
	dead := f.NewConn()
	dead.obs.store(Snapshot{Samples: 1})
	deadCtx, cancelDead := context.WithCancel(context.Background())
	recycle.Track(deadCtx, dead)
	for range maxTracked - 1 {
		c := f.NewConn()
		c.obs.store(Snapshot{Samples: 1})
		recycle.Track(ctx, c)
	}
	require.Len(t, recycle.tracked, maxTracked)
	cancelDead()
	fresh := f.NewConn()
	fresh.obs.store(Snapshot{Samples: 1})
	recycle.Track(ctx, fresh)
	require.Len(t, recycle.tracked, maxTracked)
	require.Contains(t, recycle.tracked, fresh)
	require.NotContains(t, recycle.tracked, dead)
}
