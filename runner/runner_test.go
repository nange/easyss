package runner

import (
	"context"
	"errors"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	clientconfig "github.com/nange/easyss/v3/client/config"
	easydns "github.com/nange/easyss/v3/client/dns"
	"github.com/nange/easyss/v3/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testConfig() *clientconfig.ClientConfig {
	// 字面 IP 让 resolveServerDomain 与 client.New 的 IPv6 解析直接跳过，测试因此
	// 不会发出真实 DNS 查询。
	cfg, err := clientconfig.BuildSimpleConfig(&config.SimpleConfig{
		Server:   "127.0.0.1",
		Password: "test-password",
	})
	if err != nil {
		panic(err)
	}
	// 跳过客户端初始化期间通过直连 DNS 服务器进行的 IPv6 解析，
	// 否则测试中每次查询都会阻塞数秒。
	cfg.Routing.IPV6Rule = "disable"
	return cfg
}

// TestStopImmediatelyAfterRun 守住 Socks5Server.Close 与 Start 的 accept 循环初始化
// 之间的死锁：GOMAXPROCS(1) 让主 goroutine 先跑到 Shutdown，确定性地暴露该竞争。
func TestStopImmediatelyAfterRun(t *testing.T) {
	old := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(old)

	for range 5 {
		cfg := testConfig()
		cfg.Local.HTTPPort = 0

		core := startRetrying(t, func() (*Core, error) {
			cfg.Local.SocksPort = freePort(t)
			return Run(cfg)
		})
		core.Stop()
	}
}

// occupyTCPPort 返回一个绑定到随机 127.0.0.1 端口的监听器，它在整个测试期间
// 保持打开，因此该端口不可用。
func occupyTCPPort(t *testing.T) (net.Listener, int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "listen")
	t.Cleanup(func() { l.Close() }) //nolint:errcheck
	return l, l.Addr().(*net.TCPAddr).Port
}

// freePort 返回一个当前可用于绑定的端口。
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "listen")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close() //nolint:errcheck
	return port
}

// freePortPair 同时占住两个端口再一起释放：分两次 freePort 时第一个监听器已经
// 关闭，内核可能把同一个端口再分回来，而 Run 要用它们分别 bind SOCKS 与 HTTP。
func freePortPair(t *testing.T) (int, int) {
	t.Helper()

	first, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "listen")
	defer first.Close() //nolint:errcheck

	second, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "listen")
	defer second.Close() //nolint:errcheck

	return first.Addr().(*net.TCPAddr).Port, second.Addr().(*net.TCPAddr).Port
}

// listenRetries 是临时端口被同机其它测试抢走时的重试上限。
const listenRetries = 3

// isListenError 报告错误是否来自本地端点绑定（端口占用、fd 耗尽等）。
func isListenError(err error) bool {
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "listen"
}

// startRetrying 反复用新端口启动，直到不再撞上"探测后被抢走"的临时端口：freePort
// 只保证探测那一刻可绑定，到 Run 真正 bind 之间隔着 client.New 的初始化。启动失败
// 返回的 Run 已自行释放监听器，因此换一组端口重试是安全的。
func startRetrying(t *testing.T, start func() (*Core, error)) *Core {
	t.Helper()

	for attempt := 1; ; attempt++ {
		core, err := start()
		if err == nil {
			return core
		}
		require.False(t, !isListenError(err) || attempt == listenRetries, "Run failed after %d attempt(s): %v", attempt, err)
	}
}

// runExpectingListenError 用于"某个端口被占住、Run 必须失败"的用例：另一个由
// freePort 挑出的端口可能先被抢走，让 Run 报出无关的监听错误，此时换端口重试。
// 期望的冲突一直存在，真正的回归会稳定复现。
func runExpectingListenError(t *testing.T, want string, start func() (*Core, error)) {
	t.Helper()

	for attempt := 1; ; attempt++ {
		core, err := start()
		if err == nil {
			core.Stop()
			require.Failf(t, "Run succeeded, want a listen error", "containing %q", want)
		}
		if strings.Contains(err.Error(), want) {
			return
		}
		require.False(t, !isListenError(err) || attempt == listenRetries, "Run failed with %v, want a listen error containing %q", err, want)
	}
}

func TestRunFailsFastOnSocksPortConflict(t *testing.T) {
	_, port := occupyTCPPort(t)
	cfg := testConfig()
	cfg.Local.SocksPort = port
	cfg.Local.HTTPPort = 0

	core, err := Run(cfg)
	if err == nil {
		core.Stop()
		require.Failf(t, "Run succeeded", "expected error when socks port %d is occupied", port)
	}
	require.ErrorContains(t, err, "socks5 server listen", "unexpected error: %v", err)
}

func TestRunFailsFastOnHTTPPortConflict(t *testing.T) {
	_, httpPort := occupyTCPPort(t)
	cfg := testConfig()
	cfg.Local.HTTPPort = httpPort

	runExpectingListenError(t, "http proxy server listen", func() (*Core, error) {
		cfg.Local.SocksPort = freePort(t)
		return Run(cfg)
	})
}

// TestRunValidatesHTTPWithoutSocksBeforeBinding 守住"先校验后绑定"：HTTP 需要 SOCKS5
// 是配置错误，必须在任何监听器绑定之前返回。两个子用例分别占用 HTTP/DNS 端口，校验若
// 被挪到对应绑定之后，错误会变成绑定失败而不是 ErrSocksRequired。
func TestRunValidatesHTTPWithoutSocksBeforeBinding(t *testing.T) {
	t.Run("http port occupied", func(t *testing.T) {
		_, httpPort := occupyTCPPort(t)
		cfg := testConfig()
		cfg.Local.SocksPort = 0
		cfg.Local.HTTPPort = httpPort

		core, err := Run(cfg)
		if core != nil {
			core.Stop()
			require.Fail(t, "expected no core when socks_port is disabled")
		}
		require.ErrorIs(t, err, ErrSocksRequired, "expected ErrSocksRequired before binding, got: %v", err)
	})

	t.Run("forward dns port occupied", func(t *testing.T) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err, "listen packet")
		defer pc.Close() //nolint:errcheck

		opts := defaultOptions()
		opts.forwardDNSListenAddr = pc.LocalAddr().String()

		cfg := testConfig()
		cfg.Local.SocksPort = 0
		cfg.Local.HTTPPort = freePort(t)
		cfg.Local.EnableForwardDNS = true

		core, err := runWithOptions(cfg, opts)
		if core != nil {
			core.Stop()
			require.Fail(t, "expected no core when socks_port is disabled")
		}
		require.ErrorIs(t, err, ErrSocksRequired, "expected ErrSocksRequired before binding, got: %v", err)
	})
}

// TestRunRejectsForwardDNSWithoutSocks 守住启动前提：forward DNS 的上游查询要靠 TUN 回到
// 本机 socks5 的 DNS 拦截分流，缺本地入口就没有这条路，必须拒绝启动而不是降级。
// 占住 forward DNS 端口，校验若被挪到绑定之后会变成绑定错误。
//
// 刻意不校验 enable_tun2socks：托盘重启核心时会临时把它置 false（见 App.restartServiceInSequence），
// 按它校验会把正常重启打成配置错误；TUN 未生效由 ForwardServer 逐条查询拒答。
func TestRunRejectsForwardDNSWithoutSocks(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err, "listen packet")
	defer pc.Close() //nolint:errcheck

	opts := defaultOptions()
	opts.forwardDNSListenAddr = pc.LocalAddr().String()

	cfg := testConfig()
	cfg.Local.HTTPPort = 0
	cfg.Local.EnableForwardDNS = true
	cfg.Local.SocksPort = 0
	cfg.Local.EnableTun2socks = true // 即使 TUN 开着，没有 socks5 入口也不能启动

	core, err := runWithOptions(cfg, opts)
	if core != nil {
		core.Stop()
		require.Fail(t, "expected no core when the local socks5 endpoint is missing")
	}
	require.ErrorIs(t, err, ErrForwardDNSRequiresSocks, "expected ErrForwardDNSRequiresSocks before binding, got: %v", err)
}

// TestRunFailsFastOnForwardDNSConflict 守住 forward DNS 绑定失败同样中止 Run（与
// SOCKS5/HTTP 一样在 Run 里同步绑定）；注入回环临时端口是因为绑定 :53 需要 root。
func TestRunFailsFastOnForwardDNSConflict(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err, "listen packet")
	defer pc.Close() //nolint:errcheck

	addr := pc.LocalAddr().String()
	opts := defaultOptions()
	opts.forwardDNSListenAddr = addr

	cfg := testConfig()
	cfg.Local.HTTPPort = 0
	cfg.Local.EnableForwardDNS = true

	runExpectingListenError(t, "dns forward server listen", func() (*Core, error) {
		cfg.Local.SocksPort = freePort(t)
		return runWithOptions(cfg, opts)
	})
}

// TestRunServesForwardDNSOnInjectedAddr 覆盖成功路径：Run 同步绑定的 UDP
// socket 真的被交给 ForwardServer 并开始应答，而不是绑定后无人接管。用例不启用
// TUN，因此应答必须是闸门的 REFUSED——顺带钉住 runner 把运行期状态注入了转发器。
func TestRunServesForwardDNSOnInjectedAddr(t *testing.T) {
	opts := defaultOptions()

	cfg := testConfig()
	cfg.Local.HTTPPort = 0
	cfg.Local.EnableForwardDNS = true

	var addr string
	core := startRetrying(t, func() (*Core, error) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err, "listen packet")
		addr = pc.LocalAddr().String()
		_ = pc.Close() // 让 Run 去绑定同一个地址
		opts.forwardDNSListenAddr = addr
		cfg.Local.SocksPort = freePort(t)
		return runWithOptions(cfg, opts)
	})
	t.Cleanup(core.Stop)

	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	client := &dns.Client{Timeout: 2 * time.Second}
	var gotRcode int
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		resp, _, err := client.Exchange(msg, addr)
		if !assert.NoError(collect, err, "exchange with injected forward dns socket") {
			return
		}
		if !assert.NotNil(collect, resp, "forward dns returned no response") {
			return
		}
		gotRcode = resp.Rcode
	}, 3*time.Second, 20*time.Millisecond, "the injected forward dns socket never answered")
	require.Equal(t, dns.RcodeRefused, gotRcode, "rcode = %s, want REFUSED while the tun is inactive", dns.RcodeToString[gotRcode])
}

// TestForwardDNSListenAddr 钉住 forward DNS 必须监听所有网卡的 53 端口：只监听回环会让
// LAN 设备（DNS 指向路由器）连不上。只断言地址，不去真的绑定 53。
func TestForwardDNSListenAddr(t *testing.T) {
	t.Parallel()

	addr := defaultOptions().forwardDNSListenAddr
	require.Equal(t, ":53", addr, "forwardDNSListenAddr = %q, want \":53\"", addr)

	host, port, err := net.SplitHostPort(addr)
	require.NoError(t, err, "SplitHostPort(%q)", addr)
	// 通配地址：空 host 等价于 0.0.0.0，绝不能被写成某个具体网卡地址。
	assert.Empty(t, host, "forward dns must listen on all interfaces, got host %q", host)
	assert.Equal(t, "53", port, "forward dns must listen on port 53, got %q", port)
}

// TestForwardDNSListenErrorMentionsPortConflict 验证 53 端口冲突的错误信息
// 带上排查方向：路由器上最常见的占用者是 dnsmasq/systemd-resolved，用户只看
// 到裸的 "address already in use" 无法知道下一步该做什么。
func TestForwardDNSListenErrorMentionsPortConflict(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("bind: address already in use")
	err := forwardDNSListenError(":53", sentinel)

	for _, want := range []string{":53", "dnsmasq", "systemd-resolved", "enable_forward_dns"} {
		assert.Contains(t, err.Error(), want, "error %q must mention %q", err, want)
	}
	require.ErrorIs(t, err, sentinel, "error must wrap the original bind error, got %v", err)
}

func TestRunOKWhenPortsAreFree(t *testing.T) {
	cfg := testConfig()
	core := startRetrying(t, func() (*Core, error) {
		cfg.Local.SocksPort, cfg.Local.HTTPPort = freePortPair(t)
		return Run(cfg)
	})
	core.Stop()
}

// TestResolveServerDomain 覆盖启动期解析的各条早退与失败路径，全程不发真实 DNS 查询。
func TestResolveServerDomain(t *testing.T) {
	newCore := func(opts options) *Core {
		return &Core{dnsCache: easydns.NewCache(""), opts: opts}
	}

	// 字面 IP 无需解析：不触碰 DNS 直接跳过。
	cfgIP := testConfig() // Host 是 127.0.0.1
	attempts := 0
	opts := testOptions()
	opts.prePopulate = func(*easydns.Cache, context.Context, string, []string, bool) error {
		attempts++
		return nil
	}
	{
		err := newCore(opts).resolveServerDomain(cfgIP)
		require.NoError(t, err, "IP address should not resolve")
	}
	require.Equal(t, 0, attempts, "IP address should not query DNS, got %d attempts", attempts)

	// 没有默认服务器：跳过。
	cfgNone := testConfig()
	cfgNone.Servers = nil
	{
		err := newCore(opts).resolveServerDomain(cfgNone)
		require.NoError(t, err, "no server should not resolve")
	}

	// 没有本地 socks5 服务：没有可预填充的 DNS 缓存，跳过。
	cfgDomain := testConfig()
	cfgDomain.Servers[0].Host = "proxy.example.com"
	{
		err := newCore(opts).resolveServerDomain(cfgDomain)
		require.NoError(t, err, "no socks5 server should not resolve")
	}

	// 非 TUN 模式失败：仅一次有界尝试，返回错误。
	cfgDomain.Local.EnableTun2socks = false
	opts.prePopulate = func(*easydns.Cache, context.Context, string, []string, bool) error {
		attempts++
		return errors.New("dns boom")
	}
	attempts = 0
	err := newCore(opts).resolveServerDomain(cfgDomain)
	require.Error(t, err, "expected error on resolution failure")
	require.Contains(t, err.Error(), "resolution failed", "unexpected error text: %v", err)
	require.Equal(t, 1, attempts, "non-TUN should attempt once, got %d", attempts)

	// TUN 模式失败同样只尝试一次：重试由 Run 派发到后台，不再阻塞启动。
	cfgTun := testConfig()
	cfgTun.Servers[0].Host = "proxy.example.com"
	cfgTun.Local.EnableTun2socks = true
	attempts = 0
	{
		err := newCore(opts).resolveServerDomain(cfgTun)
		require.Error(t, err, "expected error on TUN resolution failure")
	}
	require.Equal(t, 1, attempts, "TUN should attempt once (retries happen in the background), got %d", attempts)

	// 成功：无错误。
	opts.prePopulate = func(*easydns.Cache, context.Context, string, []string, bool) error {
		attempts++
		return nil
	}
	attempts = 0
	{
		err := newCore(opts).resolveServerDomain(cfgDomain)
		require.NoError(t, err, "unexpected error")
	}
	require.Equal(t, 1, attempts, "expected a single successful attempt, got %d", attempts)

	// 未配置 DNS 服务器：直接返回错误且不尝试。
	oldDirect := clientconfig.DirectDNSServers
	clientconfig.DirectDNSServers = nil
	t.Cleanup(func() { clientconfig.DirectDNSServers = oldDirect })
	attempts = 0
	{
		err := newCore(opts).resolveServerDomain(cfgDomain)
		require.Error(t, err, "expected error when no dns servers configured")
	}
	require.Equal(t, 0, attempts, "no dns servers should short-circuit without attempts, got %d", attempts)
}

// testOptions 把后台重试的时序缩到测试尺度；DNS 包的熔断/系统 DNS 缓存是进程级
// 状态，测试里不触碰它。
func testOptions() options {
	o := defaultOptions()
	o.startupResolveTimeout = 50 * time.Millisecond
	o.retryBase = 10 * time.Millisecond
	o.retryMax = 20 * time.Millisecond
	o.reset = func() {}
	return o
}

// TestRunDegradesWhenServerDomainUnresolved 验证服务器域名解析失败不再中止
// 启动：Run 正常返回核心，警告带上专用哨兵，后台重试成功后关闭就绪通道。
func TestRunDegradesWhenServerDomainUnresolved(t *testing.T) {
	opts := testOptions()

	var (
		mu       sync.Mutex
		attempts int
		resets   int
	)
	opts.prePopulate = func(*easydns.Cache, context.Context, string, []string, bool) error {
		mu.Lock()
		defer mu.Unlock()
		attempts++
		if attempts < 3 {
			return errors.New("dns boom")
		}
		return nil
	}
	opts.reset = func() {
		mu.Lock()
		defer mu.Unlock()
		resets++
	}

	cfg := testConfig()
	cfg.Servers[0].Host = "proxy.example.com"
	cfg.Local.HTTPPort = 0

	core := startRetrying(t, func() (*Core, error) {
		cfg.Local.SocksPort = freePort(t)
		return runWithOptions(cfg, opts)
	})
	defer core.Stop()

	require.ErrorIs(t, core.StartupWarn, ErrServerDomainUnresolved, "StartupWarn = %v, want ErrServerDomainUnresolved", core.StartupWarn)
	select {
	case <-core.ServerDomainReady():
		require.Fail(t, "ready channel must stay open while the domain is unresolved")
	default:
	}

	select {
	case <-core.ServerDomainReady():
	case <-time.After(5 * time.Second):
		require.Fail(t, "ready channel was not closed after the background retry succeeded")
	}

	mu.Lock()
	gotAttempts, gotResets := attempts, resets
	mu.Unlock()
	require.GreaterOrEqual(t, gotAttempts, 3, "attempts = %d, want >= 3", gotAttempts)
	// 前台那次尝试不清缓存；此后每次后台尝试都先清一次。
	require.Equal(t, gotAttempts-1, gotResets, "resolve-state resets = %d, want one per background attempt (%d)", gotResets, gotAttempts-1)
}

// TestRunServerDomainReadyImmediately 验证无需解析（字面 IP）时启动即就绪，
// 且不会派发任何后台解析尝试。
func TestRunServerDomainReadyImmediately(t *testing.T) {
	opts := testOptions()

	var attempts atomic.Int64
	opts.prePopulate = func(*easydns.Cache, context.Context, string, []string, bool) error {
		attempts.Add(1)
		return nil
	}

	cfg := testConfig() // Host 是字面 IP
	cfg.Local.HTTPPort = 0

	core := startRetrying(t, func() (*Core, error) {
		cfg.Local.SocksPort = freePort(t)
		return runWithOptions(cfg, opts)
	})
	defer core.Stop()

	require.NoError(t, core.StartupWarn, "StartupWarn = %v, want nil", core.StartupWarn)
	select {
	case <-core.ServerDomainReady():
	default:
		require.Fail(t, "ready channel must be closed for a literal server IP")
	}

	// 字面 IP 不会启动后台解析；保持原 5*retryMax 观察窗口，确认期间尝试计数始终为 0。
	require.Never(t, func() bool {
		return attempts.Load() != 0
	}, 5*opts.retryMax, time.Millisecond, "literal IP must not trigger resolution attempts")
	got := attempts.Load()
	require.Zero(t, got, "literal IP must not trigger resolution attempts, got %d", got)
}

// TestServerDomainRetryStopsOnStop 验证核心停止后后台重试不再发起新的解析。
func TestServerDomainRetryStopsOnStop(t *testing.T) {
	opts := testOptions()

	var attempts atomic.Int64
	opts.prePopulate = func(*easydns.Cache, context.Context, string, []string, bool) error {
		attempts.Add(1)
		return errors.New("dns boom")
	}

	cfg := testConfig()
	cfg.Servers[0].Host = "proxy.example.com"
	cfg.Local.HTTPPort = 0

	core := startRetrying(t, func() (*Core, error) {
		cfg.Local.SocksPort = freePort(t)
		return runWithOptions(cfg, opts)
	})

	// 等到后台确实在重试。
	require.Eventually(t, func() bool {
		return attempts.Load() >= 2
	}, 5*time.Second, 2*time.Millisecond, "background retry never started")

	core.Stop()

	// Stop 取消进行中的尝试并让重试 goroutine 退出；退出后在原观察窗口内确认计数不再增长。
	select {
	case <-core.retryDone:
	case <-time.After(3 * opts.startupResolveTimeout):
		require.Fail(t, "background retry did not stop after Stop")
	}
	settled := attempts.Load()
	require.Never(t, func() bool {
		return attempts.Load() != settled
	}, 5*opts.retryMax, time.Millisecond, "retry kept running after Stop: before=%d", settled)
	got := attempts.Load()
	require.Equal(t, settled, got, "retry kept running after Stop: %d -> %d", settled, got)
}
