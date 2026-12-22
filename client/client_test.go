package client

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	clientconfig "github.com/nange/easyss/v3/client/config"
	easydns "github.com/nange/easyss/v3/client/dns"
	"github.com/nange/easyss/v3/client/router"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// startLocalDNSServer 启动一个本地 UDP DNS 服务器，对 "test.local." 的 AAAA 查询
// 以 ::1 应答（与 client/dns/lookup_test.go 中的做法一致）。
func startLocalDNSServer(t *testing.T) (string, func()) {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0") // 随机可用端口
	require.NoError(t, err)

	server := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			for _, q := range r.Question {
				if q.Qtype == dns.TypeAAAA {
					m.Answer = append(m.Answer, &dns.AAAA{
						Hdr: dns.RR_Header{
							Name:   q.Name,
							Rrtype: dns.TypeAAAA,
							Class:  dns.ClassINET,
							Ttl:    60,
						},
						AAAA: net.ParseIP("::1"),
					})
				}
			}
			_ = w.WriteMsg(m)
		}),
	}

	go func() {
		_ = server.ActivateAndServe()
	}()

	return pc.LocalAddr().String(), func() {
		_ = server.Shutdown()
	}
}

func TestResolveServerIPV6IPServer(t *testing.T) {
	t.Parallel()

	cfg := &clientconfig.ClientConfig{
		Servers: []*clientconfig.ServerProfile{{Host: "2001:db8::1", Default: true}},
	}
	assert.Equal(t, "2001:db8::1", resolveServerIPV6(context.Background(), cfg))

	cfg = &clientconfig.ClientConfig{
		Servers: []*clientconfig.ServerProfile{{Host: "1.2.3.4", Default: true}},
	}
	assert.Equal(t, "", resolveServerIPV6(context.Background(), cfg))
}

// 预解析地址为空时 serverUDPAddrs 退回系统解析，同样必须受拨号 ctx 约束，
// 否则 h3 Close 取消在途拨号后仍可能被 DNS 卡住。
func TestServerUDPAddrsHonorsCanceledContext(t *testing.T) {
	t.Parallel()

	cfg := &clientconfig.ClientConfig{
		Servers: []*clientconfig.ServerProfile{{Host: "localhost", Port: 443, Default: true}},
	}
	c := &Client{cfg: cfg}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if addrs, err := c.serverUDPAddrs(ctx); err == nil {
		t.Fatalf("serverUDPAddrs returned %v for a canceled context, want an error", addrs)
	}
}

func TestResolveServerIPV6BoundedByContext(t *testing.T) {
	// 黑洞直连 DNS 服务器会让每次解析都失败；上下文截止时间必须约束整个解析过程，
	// 而不是让每次查询 5 秒的超时拖慢启动。
	old := clientconfig.DirectDNSServers
	clientconfig.DirectDNSServers = []string{"127.0.0.1:1"}
	defer func() { clientconfig.DirectDNSServers = old }()
	easydns.MarkBuiltinDNSAvailable()

	cfg := &clientconfig.ClientConfig{
		Servers: []*clientconfig.ServerProfile{{Host: "proxy.example.com", Default: true}},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	got := resolveServerIPV6(ctx, cfg)
	assert.Equal(t, "", got)
	assert.Less(t, time.Since(start), 2*time.Second)
}

func TestResolveServerIPV6WithLocalDNS(t *testing.T) {
	addr, shutdown := startLocalDNSServer(t)
	defer shutdown()

	old := clientconfig.DirectDNSServers
	clientconfig.DirectDNSServers = []string{addr}
	defer func() { clientconfig.DirectDNSServers = old }()
	easydns.MarkBuiltinDNSAvailable()

	cfg := &clientconfig.ClientConfig{
		Servers: []*clientconfig.ServerProfile{{Host: "test.local", Default: true}},
	}
	got := resolveServerIPV6(context.Background(), cfg)
	assert.Equal(t, net.ParseIP("::1").String(), got)
}

// TestRefreshServerIPV6 覆盖 RefreshServerIPV6 的短路路径与"降级启动后重新
// 解析"的正向路径：只有当前值为空、服务器是域名且 IPv6 规则未禁用时才查询。
func TestRefreshServerIPV6(t *testing.T) {
	newClient := func(t *testing.T, cfg *clientconfig.ClientConfig) *Client {
		t.Helper()
		rt, err := router.New(router.Config{
			ProxyRule: router.ParseProxyRule(cfg.Routing.ProxyRule),
			IPV6Rule:  router.ParseIPV6Rule(cfg.Routing.IPV6Rule),
		})
		require.NoError(t, err)
		return &Client{cfg: cfg, router: rt}
	}
	domainCfg := func(rule string) *clientconfig.ClientConfig {
		return &clientconfig.ClientConfig{
			Servers: []*clientconfig.ServerProfile{{Host: "proxy.example.com", Default: true}},
			Routing: clientconfig.RoutingConfig{IPV6Rule: rule},
		}
	}

	// nil 客户端安全返回空串。
	var nilClient *Client
	assert.Equal(t, "", nilClient.RefreshServerIPV6())

	// 已有解析结果：不重新查询，但仍刷新本机 IPv6 出口。
	c := newClient(t, domainCfg("auto"))
	c.router.SetIPV6Info(false, "2001:db8::1")
	assert.Equal(t, "2001:db8::1", c.RefreshServerIPV6())
	assert.Equal(t, "2001:db8::1", c.router.ServerIPV6())

	// 服务器是字面 IPv4：无需解析。
	c = newClient(t, &clientconfig.ClientConfig{
		Servers: []*clientconfig.ServerProfile{{Host: "1.2.3.4", Default: true}},
		Routing: clientconfig.RoutingConfig{IPV6Rule: "auto"},
	})
	assert.Equal(t, "", c.RefreshServerIPV6())

	// IPv6 规则禁用：不解析。
	c = newClient(t, domainCfg("disable"))
	assert.Equal(t, "", c.RefreshServerIPV6())

	// 正向路径：本地 DNS 应答 AAAA ::1，结果写回路由引擎。
	addr, shutdown := startLocalDNSServer(t)
	defer shutdown()

	old := clientconfig.DirectDNSServers
	clientconfig.DirectDNSServers = []string{addr}
	defer func() { clientconfig.DirectDNSServers = old }()
	easydns.MarkBuiltinDNSAvailable()

	cfg := &clientconfig.ClientConfig{
		Servers: []*clientconfig.ServerProfile{{Host: "test.local", Default: true}},
		Routing: clientconfig.RoutingConfig{IPV6Rule: "auto"},
	}
	c = newClient(t, cfg)
	assert.Equal(t, net.ParseIP("::1").String(), c.RefreshServerIPV6())
	assert.Equal(t, net.ParseIP("::1").String(), c.router.ServerIPV6())
}

// TestRefreshServerIPV6ReprobesNetworking 固定"开 TUN 前重测本机 IPv6 出口"：networking 是
// 启动快照，换网后再开 TUN 若不刷新，auto 策略与 TUN 的 IPv6 接管会继续沿用旧网络。
func TestRefreshServerIPV6ReprobesNetworking(t *testing.T) {
	t.Parallel()

	rt, err := router.New(router.Config{IPV6Rule: router.IPV6RuleAuto})
	require.NoError(t, err)
	rt.SetIPV6Info(false, "2001:db8::1")
	require.True(t, rt.ShouldIPV6Disable())

	c := &Client{
		cfg: &clientconfig.ClientConfig{
			Servers: []*clientconfig.ServerProfile{{Host: "proxy.example.com", Default: true}},
			Routing: clientconfig.RoutingConfig{IPV6Rule: "auto"},
		},
		router: rt,
	}

	c.sys.ipv6Networking = func() bool { return true }
	assert.Equal(t, "2001:db8::1", c.RefreshServerIPV6())
	assert.False(t, rt.ShouldIPV6Disable())

	c.sys.ipv6Networking = func() bool { return false }
	assert.Equal(t, "2001:db8::1", c.RefreshServerIPV6())
	assert.True(t, rt.ShouldIPV6Disable())
}

// newDialTestClient 构造一个用于拨号测试的客户端：TUN 关闭（走普通 net.Dialer），
// 服务端域名与 IPv6 规则由调用方指定。
func newDialTestClient(t *testing.T, ipv6Rule, serverAddr string) *Client {
	t.Helper()
	rt, err := router.New(router.Config{IPV6Rule: router.ParseIPV6Rule(ipv6Rule)})
	require.NoError(t, err)
	return &Client{
		cfg: &clientconfig.ClientConfig{
			Servers: []*clientconfig.ServerProfile{{Host: serverAddr, Default: true}},
			Routing: clientconfig.RoutingConfig{IPV6Rule: ipv6Rule},
		},
		router:       rt,
		serverDomain: serverAddr,
	}
}

// TestDialWithConfigUsesServerIPs 验证 DNS pinning：服务端域名无法通过系统解析器
// 解析时，传输层仍然能连上——它拨的是预解析注入的字面 IP（而 TLS 的 SNI 仍来自
// addr 里的域名）。
func TestDialWithConfigUsesServerIPs(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	_, port, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)

	// server.invalid 在公网 DNS 里不存在（RFC 6761 保留），系统解析器必然失败。
	c := newDialTestClient(t, "disable", "server.invalid")
	c.SetServerIPs([]string{"127.0.0.1"})

	conn, err := c.dialWithConfig(context.Background(), "tcp", net.JoinHostPort("server.invalid", port))
	require.NoError(t, err, "server.invalid is not resolvable; the dial must use the pre-resolved ip")
	defer conn.Close() //nolint:errcheck
	assert.Equal(t, ln.Addr().String(), conn.RemoteAddr().String())
}

// TestDialWithConfigFallsBackWhenServerIPsFail 验证预解析地址拨不通时，本次回退到
// 域名拨号（系统解析器），但预解析结果本身保留。
func TestDialWithConfigFallsBackWhenServerIPsFail(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	_, port, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)

	// localhost 可由系统解析器（/etc/hosts）解析；注入的 127.0.0.2 上没有监听者，
	// 连接会被立即拒绝（而不是等超时），于是回退路径被触发。
	c := newDialTestClient(t, "disable", "localhost")
	c.SetServerIPs([]string{"127.0.0.2"})

	conn, err := c.dialWithConfig(context.Background(), "tcp", net.JoinHostPort("localhost", port))
	require.NoError(t, err, "the domain dial must take over after the stale ip fails")
	defer conn.Close() //nolint:errcheck

	// 失败不丢弃：一次失败可能只是瞬态，丢了它此后就只剩下系统解析器。
	require.NotNil(t, c.serverIPs.Load(), "a failed dial must not drop the pre-resolved ips")
	assert.Equal(t, []string{"127.0.0.2"}, *c.serverIPs.Load())
}

// TestDialWithConfigKeepsServerIPsAcrossFailures 验证失败后**下一次**拨号仍然优先
// 尝试预解析的字面地址，而不是已经永久退化成系统解析器：后者正是原实现在一次瞬态
// 失败（网络切换、接口绑定过期）之后的行为。
func TestDialWithConfigKeepsServerIPsAcrossFailures(t *testing.T) {
	t.Parallel()

	c := newTestClient(t, true) // TUN 模式：dialAddr 走可注入的绑定拨号
	c.serverDomain = "server.invalid"
	c.SetServerIPs([]string{"10.255.255.1"})

	var pinnedDials, domainDials int
	c.sys.dialBound = func(_ *Client, _ context.Context, _ string, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if host == "10.255.255.1" {
			pinnedDials++
			return nil, errors.New("pinned address is stale")
		}
		domainDials++
		return &net.TCPConn{}, nil
	}

	for i := 1; i <= 2; i++ {
		conn, err := c.dialWithConfig(context.Background(), "tcp", "server.invalid:443")
		require.NoError(t, err, "dial %d: the domain fallback must still succeed", i)
		require.NotNil(t, conn)
	}

	assert.Equal(t, 2, pinnedDials, "every dial must still try the pre-resolved ip first")
	assert.Equal(t, 2, domainDials)
	require.NotNil(t, c.serverIPs.Load(), "a failed dial must not drop the pre-resolved ips")
	assert.Equal(t, []string{"10.255.255.1"}, *c.serverIPs.Load())
}

// TestWithDomainFallbackReserve 验证 pin 阶段总预算的切分：只有在总预算大于一次
// 拨号预算（serverIPDialTimeout）时才提前扣掉它，保证域名回退至少有一次机会。
func TestWithDomainFallbackReserve(t *testing.T) {
	t.Parallel()

	t.Run("no deadline is left untouched", func(t *testing.T) {
		ctx, cancel := withDomainFallbackReserve(context.Background())
		defer cancel()
		if _, ok := ctx.Deadline(); ok {
			t.Fatal("a context without a deadline must not gain one")
		}
	})

	t.Run("reserves one dial budget", func(t *testing.T) {
		parent, cancelParent := context.WithTimeout(context.Background(), 3*serverIPDialTimeout)
		defer cancelParent()

		ctx, cancel := withDomainFallbackReserve(parent)
		defer cancel()

		got, ok := ctx.Deadline()
		require.True(t, ok, "expected a reserved deadline")
		want, _ := parent.Deadline()
		want = want.Add(-serverIPDialTimeout)
		if diff := got.Sub(want); diff > 50*time.Millisecond || diff < -50*time.Millisecond {
			t.Fatalf("reserved deadline = %v, want %v (±50ms)", got, want)
		}
	})

	t.Run("budget too small is left untouched", func(t *testing.T) {
		parent, cancelParent := context.WithTimeout(context.Background(), serverIPDialTimeout/2)
		defer cancelParent()

		ctx, cancel := withDomainFallbackReserve(parent)
		defer cancel()

		got, _ := ctx.Deadline()
		want, _ := parent.Deadline()
		if !got.Equal(want) {
			t.Fatalf("deadline = %v, want the parent deadline %v untouched", got, want)
		}
	})
}

// TestDialWithConfigReservesBudgetForDomainFallback 覆盖 F1(b)：预解析的字面地址
// 是黑洞（拨号一直等到预算耗尽）时，pin 阶段必须只吃掉总预算里除一次拨号预算以外
// 的部分，域名回退才有机会成功。没有这层预留，域名回退会复用同一个已过期的
// context 在毫秒内失败——即使操作系统解析器完全可用。
func TestDialWithConfigReservesBudgetForDomainFallback(t *testing.T) {
	t.Parallel()

	c := newTestClient(t, true) // TUN 模式：dialAddr 走可注入的绑定拨号
	c.serverDomain = "server.invalid"
	c.SetServerIPs([]string{"10.255.255.1"})

	var domainDials int
	pinnedBudget := make(chan error, 1)
	c.sys.dialBound = func(_ *Client, ctx context.Context, _ string, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if host == "10.255.255.1" {
			<-ctx.Done() // 黑洞：只收不回，一直等到 pin 阶段预算耗尽
			pinnedBudget <- ctx.Err()
			return nil, ctx.Err()
		}
		domainDials++
		return &net.TCPConn{}, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), serverIPDialTimeout+200*time.Millisecond)
	defer cancel()

	start := time.Now()
	conn, err := c.dialWithConfig(ctx, "tcp", "server.invalid:443")
	require.NoError(t, err, "the domain fallback must still have budget after the pinned attempt")
	require.NotNil(t, conn)
	if domainDials != 1 {
		t.Fatalf("domain dials = %d, want 1", domainDials)
	}
	if elapsed := time.Since(start); elapsed > serverIPDialTimeout/2 {
		t.Fatalf("pinned phase took %v, want it cut short by the reserve", elapsed)
	}
	if err := <-pinnedBudget; err == nil {
		t.Fatal("the pinned dial must have failed on an exhausted budget")
	}
	require.NotNil(t, c.serverIPs.Load(), "a failed dial must not drop the pre-resolved ips")
	assert.Equal(t, []string{"10.255.255.1"}, *c.serverIPs.Load())
}

// TestDialServerIPsStopsWhenBudgetExhausted 验证 pin 阶段预算耗尽后不再逐个尝试
// 剩余字面地址：它们只会各记一次瞬时失败，剩余预算要留给域名回退。
func TestDialServerIPsStopsWhenBudgetExhausted(t *testing.T) {
	t.Parallel()

	c := newTestClient(t, true)
	var calls int
	c.sys.dialBound = func(_ *Client, _ context.Context, _, _ string) (net.Conn, error) {
		calls++
		return nil, errors.New("unreachable")
	}

	expired, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := c.dialServerIPs(expired, "tcp4", []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}, "443")
	if err == nil {
		t.Fatal("expected the exhausted budget to be reported")
	}
	if calls != 0 {
		t.Fatalf("dial calls = %d, want 0 after the budget was exhausted", calls)
	}
}
