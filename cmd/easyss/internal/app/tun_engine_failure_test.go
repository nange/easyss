package app

import (
	"errors"
	"testing"

	clientconfig "github.com/nange/easyss/v3/client/config"
	"github.com/nange/easyss/v3/client/tun"
	"github.com/stretchr/testify/require"
)

// noTouchTunManager 构建一个不接触设备与路由的 manager：测试只关心失败回调
// 之后的会话状态，真实的 Stop 在从未 Start 时是空操作。
func noTouchTunManager() *tun.Manager {
	return tun.New(tun.Config{Device: "utun9", Interface: "lo0", LocalGateway: "127.0.0.1"})
}

// TestTunEngineFailureTearsDownTunnel 固定读侧失效后的行为：路由必须立刻拆掉、
// 菜单回到未勾选、用户收到提示；否则全机流量会被送进没人读的设备。
func TestTunEngineFailureTearsDownTunnel(t *testing.T) {
	a := New(&clientconfig.ClientConfig{}, "")
	ui := newStubAppUI()
	a.ui = ui
	stubPlatformTeardown(a.sess)

	mgr := noTouchTunManager()
	a.sess.adoptTunManager(mgr, nil, tun.OwnerHelper)
	ui.tunChecked.Store(true)

	a.sess.onTunEngineFailure(mgr, errors.New("read: bad file descriptor"))

	require.Nil(t, a.sess.tunMgr, "失效的引擎必须被摘掉")
	require.False(t, a.currentConfig().Local.EnableTun2socks,
		"偏好必须落回 false，否则下次启动会命中\"已设置\"保护")
	require.False(t, ui.tunChecked.Load(), "菜单必须回到未勾选")

	select {
	case msg := <-ui.notices:
		require.Contains(t, msg, "系统全局流量已停止")
	default:
		require.Fail(t, "engine failure must notify the user")
	}
}

// TestLateEngineFailureKeepsTheNewSession 防止迟到的回调拆掉用户刚重建的 TUN：
// 失败上报是异步的，期间托盘可能已经开了新会话。
func TestLateEngineFailureKeepsTheNewSession(t *testing.T) {
	a := New(&clientconfig.ClientConfig{}, "")
	ui := newStubAppUI()
	a.ui = ui
	stubPlatformTeardown(a.sess)

	stale := noTouchTunManager()
	a.sess.adoptTunManager(stale, nil, tun.OwnerHelper)

	current := noTouchTunManager()
	a.updateConfig(func(c *clientconfig.ClientConfig) { c.Local.EnableTun2socks = true })
	a.sess.adoptTunManager(current, nil, tun.OwnerHelper)
	ui.tunChecked.Store(true)

	a.sess.onTunEngineFailure(stale, errors.New("read: connection reset"))

	require.Same(t, current, a.sess.tunMgr, "新会话不能被上一次会话的回调拆掉")
	require.True(t, a.currentConfig().Local.EnableTun2socks)
	require.True(t, ui.tunChecked.Load(), "迟到回调不能取消新会话的菜单勾选")
}
