package proxy

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// closeSyncBudget 是单次 Close 允许消耗的同步时间上限。现在的实现只是"关几个
// socket"，远小于该值；这个上限的唯一作用是把"永久挂住"变成一次快速失败。
const closeSyncBudget = 15 * time.Second

// closeFastReleaseBudget 是 Close 返回后等待监听器释放的预算。Close 直接关闭自己
// 持有的监听器，因此端口应当立刻不可用。
const closeFastReleaseBudget = 2 * time.Second

// TestSocks5CloseRacingStart 守住 Close 与 Start 的竞争窗口（由 Socks5Server.listenerMu
// 裁决）：Close 必须在有界时间内返回，且迟到的 Start 必须自行释放监听器，否则端口被永久占住。
func TestSocks5CloseRacingStart(t *testing.T) {
	old := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(old)

	for i := range 5 {
		addr := reserveLoopbackAddr(t)

		srv := newTestSocks5Server(t, addr)
		go srv.Start() //nolint:errcheck

		// Close 在预算内必须返回：拿不到返回值就是回归。
		closeDone := make(chan error, 1)
		go func() { closeDone <- srv.Close() }()
		select {
		case err := <-closeDone:
			require.NoError(t, err, "iteration #%d: Close", i)
		case <-time.After(closeSyncBudget):
			require.Failf(t, "Close did not return within budget", "iteration #%d: budget %s", i, closeSyncBudget)
		}

		waitListenerGone(t, addr, closeFastReleaseBudget, fmt.Sprintf("iteration #%d", i))
	}
}

// TestSocks5CloseBeforeStartReleasesListener 守住"Close 先于 Start"：迟到的 Start 必须释放
// 自己创建的监听器。runner 在 goroutine 里派发 Start，核心可能随即被停，端口泄漏会让重启失败。
func TestSocks5CloseBeforeStartReleasesListener(t *testing.T) {
	addr := reserveLoopbackAddr(t)

	srv := newTestSocks5Server(t, addr)

	// Close 先于 Start：没有任何监听器需要释放，必须安全且快速。
	start := time.Now()
	{
		err := srv.Close()
		require.NoError(t, err, "Close before Start")
	}
	{
		elapsed := time.Since(start)
		require.LessOrEqual(t, elapsed, closeSyncBudget, "Close took %s, want <= %s", elapsed, closeSyncBudget)
	}

	// 服务器现在才真正起来：它必须自己退出并把监听器释放掉。
	startDone := make(chan error, 1)
	go func() { startDone <- srv.Start() }()
	select {
	case err := <-startDone:
		require.NoError(t, err, "Start after Close")
	case <-time.After(closeSyncBudget):
		require.Fail(t, "Start after Close kept serving (listener leaked, port held forever)")
	}

	waitListenerGone(t, addr, closeFastReleaseBudget, "")
}

// waitListenerGone 等待 addr 彻底不再接受 TCP 连接，报告监听器是否在预算内释放。
func waitListenerGone(t *testing.T, addr string, budget time.Duration, detail string) {
	t.Helper()
	msg := fmt.Sprintf("socks5 listener on %s is still up after %s", addr, budget)
	if detail != "" {
		msg += ": " + detail
	}
	require.Eventually(t, func() bool {
		c, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err != nil {
			return true
		}
		_ = c.Close()
		return false
	}, budget, 50*time.Millisecond, msg)
}

// reserveLoopbackAddr 返回一个刚被释放的回环地址，供"先探测再绑定"的测试使用。
func reserveLoopbackAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "listen")
	addr := l.Addr().String()
	{
		err := l.Close()
		require.False(t, err != nil && !errors.Is(err, net.ErrClosed), "close reserved listener: %v", err)
	}
	return addr
}
