//go:build windows

package util

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDefaultRouteCandidates(t *testing.T) {
	// easyss TUN 路由（1.0.0.0/8 …，外加旧版 Linux 脚本遗留的 1.0.0.0/7，
	// 以及 netsh 添加到 TUN 设备上的 0.0.0.0/0）加上两条
	// metric 不同的物理默认路由。
	rows := []mibIpforwardrow{
		{dest: 0x01000000, mask: 0xFE000000, ifIndex: 10, metric1: 5},                      // 残留的 TUN 1.0.0.0/7
		{dest: 0x80000000, mask: 0x80000000, ifIndex: 10, metric1: 5},                      // TUN 128.0.0.0/1
		{dest: 0x00000000, mask: 0x00000000, ifIndex: 10, metric1: 6, nextHop: 0x010214AC}, // TUN 默认路由（netsh 添加）
		{dest: 0x00000000, mask: 0x00000000, ifIndex: 5, metric1: 35, nextHop: 0xC0A80101}, // 物理默认路由
		{dest: 0x00000000, mask: 0x00000000, ifIndex: 9, metric1: 25, nextHop: 0xC0A80101}, // 物理默认路由，metric 更低
	}
	cands := defaultRouteCandidates(rows)
	require.Len(t, cands, 3, "candidates = %d, want 3 (TUN + 2 physical)", len(cands))
	// 按 metric 排序：TUN (6)、物理 (25)、物理 (35)。
	require.False(t, cands[0].index != 10 || cands[0].metric != 6, "cands[0] = %+v, want TUN index 10 metric 6", cands[0])
	require.False(t, cands[1].index != 9 || cands[1].metric != 25, "cands[1] = %+v, want index 9 metric 25", cands[1])
	require.False(t, cands[2].index != 5 || cands[2].metric != 35, "cands[2] = %+v, want index 5 metric 35", cands[2])
}

func TestDefaultRouteCandidatesNone(t *testing.T) {
	// 只包含 easyss TUN 路由的表（完全没有 0.0.0.0/0 条目）。
	rows := []mibIpforwardrow{
		{dest: 0x01000000, mask: 0xFE000000, ifIndex: 10, metric1: 5},
		{dest: 0x80000000, mask: 0x80000000, ifIndex: 10, metric1: 5},
	}
	{
		cands := defaultRouteCandidates(rows)
		require.Empty(t, cands, "candidates = %d, want 0", len(cands))
	}
}

func TestIPFromUint32(t *testing.T) {
	ip := ipFromUint32(0xC0A80101)
	require.True(t, ip.Equal(net.ParseIP("192.168.1.1")), "ipFromUint32 = %v, want 192.168.1.1", ip)
}
