//go:build !headless && (darwin || linux)

package app

import (
	"testing"

	clientconfig "github.com/nange/easyss/v3/client/config"
	"github.com/nange/easyss/v3/cmd/easyss/internal/tunhelper"
	"github.com/stretchr/testify/require"
)

// TestNonRootTunStartClearsPreference 固定“跳过 TUN 必须落状态”：非 root 启动
// 无法直接创建设备，若只提示而不清 EnableTun2socks，托盘会按 currentConfig
// 勾选“系统全局流量”，实际却没有 tunMgr；第一次点击还会走关闭分支。
func TestNonRootTunStartClearsPreference(t *testing.T) {
	if tunhelper.IsRoot() {
		t.Skip("running as root: the non-root TUN branch is not taken")
	}

	a := New(&clientconfig.ClientConfig{}, "")
	stubRunCore(a)
	a.updateConfig(func(c *clientconfig.ClientConfig) { c.Local.EnableTun2socks = true })

	err := a.Start()
	require.NoError(t, err, "Start")
	t.Cleanup(a.Stop)

	got := a.currentConfig().Local.EnableTun2socks
	require.False(t, got, "EnableTun2socks must be cleared when TUN is skipped for lack of root")
}
