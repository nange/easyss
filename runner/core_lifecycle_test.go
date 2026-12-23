package runner

import (
	"net"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// coreStopBudget 是单次 Stop 允许消耗的同步时间上限。正常路径只是"取消后台
// 任务 + 逐个关闭组件"，远小于该值；这个上限的唯一作用是把"重复 Stop 又走一遍
// 拆除流程"变成一次快速失败。
const coreStopBudget = time.Second

// listenerReleaseBudget 是 Stop 返回后等待监听端口释放的预算。
const listenerReleaseBudget = 10 * time.Second

// waitPortBindable 等待 127.0.0.1:port 在预算内可以重新绑定。
func waitPortBindable(t *testing.T, port int, msgAndArgs ...any) {
	t.Helper()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	require.Eventually(t, func() bool {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return false
		}
		_ = l.Close()
		return true
	}, listenerReleaseBudget, 20*time.Millisecond, msgAndArgs...)
}

// TestCoreStopReleasesAllListeners 守住端口不泄漏：本地代理在 goroutine 里派发，核心可能
// 随即停止，若其 Close 早于 Start 的 Listen 就变成空操作，端口被永久占住。GOMAXPROCS(1) 放大该窗口。
func TestCoreStopReleasesAllListeners(t *testing.T) {
	old := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(old)

	for i := range 3 {
		cfg := testConfig()
		var socksPort, httpPort int
		core := startRetrying(t, func() (*Core, error) {
			socksPort, httpPort = freePortPair(t)
			cfg.Local.SocksPort, cfg.Local.HTTPPort = socksPort, httpPort
			return Run(cfg)
		})
		core.Stop()

		for name, port := range map[string]int{"socks5": socksPort, "http": httpPort} {
			waitPortBindable(t, port, "iteration #%d: %s port %d is still held after Stop", i, name, port)
		}
	}
}

// TestCoreStopIsIdempotent 守住 Stop 幂等：托盘关闭与更新重启会对同一核心各调一次，
// 重复拆除会让关闭路径白等一次 accept 探测。
func TestCoreStopIsIdempotent(t *testing.T) {
	cfg := testConfig()
	cfg.Local.HTTPPort = 0

	core := startRetrying(t, func() (*Core, error) {
		cfg.Local.SocksPort = freePort(t)
		return Run(cfg)
	})
	core.Stop()

	start := time.Now()
	core.Stop()
	{
		elapsed := time.Since(start)
		require.LessOrEqual(t, elapsed, coreStopBudget, "second Stop took %s, want an immediate no-op", elapsed)
	}
}

// TestRunFailureReleasesBoundListeners 守住 Run 的统一清理路径：SOCKS5 已绑定而后续步骤
// 失败时端口必须随错误一起释放，新增资源或错误分支漏接会让重试启动一直失败。
func TestRunFailureReleasesBoundListeners(t *testing.T) {
	t.Run("http port conflict", func(t *testing.T) {
		_, httpPort := occupyTCPPort(t)

		cfg := testConfig()
		cfg.Local.HTTPPort = httpPort

		var socksPort int
		runExpectingListenError(t, "http proxy server listen", func() (*Core, error) {
			socksPort = freePort(t)
			cfg.Local.SocksPort = socksPort
			return Run(cfg)
		})
		waitPortBindable(t, socksPort, "socks5 port %d leaked after a failed Run", socksPort)
	})

	t.Run("forward dns port conflict", func(t *testing.T) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err, "listen packet")
		defer pc.Close() //nolint:errcheck

		addr := pc.LocalAddr().String()
		opts := defaultOptions()
		opts.forwardDNSListenAddr = addr

		cfg := testConfig()
		cfg.Local.HTTPPort = 0
		cfg.Local.EnableForwardDNS = true

		var socksPort int
		runExpectingListenError(t, "dns forward server listen", func() (*Core, error) {
			socksPort = freePort(t)
			cfg.Local.SocksPort = socksPort
			return runWithOptions(cfg, opts)
		})
		waitPortBindable(t, socksPort, "socks5 port %d leaked after a failed Run", socksPort)
	})
}
