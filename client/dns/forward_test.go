package dns

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// alwaysTunActive 让不关心 TUN 前提的用例照常解析；TUN 未生效时的拒答由
// TestForwardServerRefusesWithoutTun 单独覆盖。
func alwaysTunActive() bool { return true }

// writeTestAddressAnswer 返回 A/AAAA 各一条固定地址（TTL 600s），供测试 DNS 服务器复用。
func writeTestAddressAnswer(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	q := r.Question[0]
	switch q.Qtype {
	case dns.TypeA:
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 600},
			A:   net.ParseIP("1.2.3.4"),
		})
	case dns.TypeAAAA:
		m.Answer = append(m.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 600},
			AAAA: net.ParseIP("2001:db8::1"),
		})
	}
	_ = w.WriteMsg(m)
}

// startTestDNSServer 在随机端口上启动一个本地 UDP DNS 服务器。当 fail 为
// true 时，它对每个查询都回复 SERVFAIL；否则正常应答 A/AAAA 记录。返回
// 服务器地址并注册清理函数。
func startTestDNSServer(t *testing.T, fail bool) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if fail {
			m.Rcode = dns.RcodeServerFailure
			_ = w.WriteMsg(m)
			return
		}
		writeTestAddressAnswer(w, r)
	})}
	go func() {
		_ = srv.ActivateAndServe()
	}()
	t.Cleanup(func() {
		_ = srv.Shutdown()
	})
	return pc.LocalAddr().String()
}

// startBlackholeDNSServer 模拟"黑洞"上游：只收不回，客户端只能等到自己的截止时间
// （区别于 SERVFAIL/RST 那种立即失败）。
func startBlackholeDNSServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = pc.Close()
		<-done
	})
	return pc.LocalAddr().String()
}

// startSlowTestDNSServer 启动一个本地 UDP DNS 服务器，对每个查询都延迟 delay
// 后才应答 A/AAAA 记录。这里的延迟是刻意的计时语义：NXDOMAIN 竞速用例需要慢但会
// 成功的正应答；A/AAAA 并发性由 startBarrierTestDNSServer 的显式屏障判定。
func startSlowTestDNSServer(t *testing.T, delay time.Duration) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(delay)
		writeTestAddressAnswer(w, r)
	})}
	go func() {
		_ = srv.ActivateAndServe()
	}()
	t.Cleanup(func() {
		_ = srv.Shutdown()
	})
	return pc.LocalAddr().String()
}

// startBarrierTestDNSServer 等 A 与 AAAA 两种查询都到达服务端后才一起应答：串行实现发不出
// 第二个查询，只能等到调用方的条目预算耗尽；并发实现立即被放行，不依赖真实延迟。
func startBarrierTestDNSServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	var (
		arrived  atomic.Int32
		released atomic.Bool
	)
	release := make(chan struct{})
	stop := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if arrived.Add(1) >= 2 && released.CompareAndSwap(false, true) {
			close(release)
		}
		select {
		case <-release:
		case <-stop:
			return
		}
		writeTestAddressAnswer(w, r)
	})}
	go func() {
		_ = srv.ActivateAndServe()
	}()
	t.Cleanup(func() {
		close(stop)
		_ = srv.Shutdown()
	})
	return pc.LocalAddr().String()
}

// startTestDNSHandler 在随机端口上启动一个本地 UDP DNS 服务器，把收到的每个
// 查询交给 handler，返回服务器地址并注册清理函数。
func startTestDNSHandler(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &dns.Server{PacketConn: pc, Handler: handler}
	go func() {
		_ = srv.ActivateAndServe()
	}()
	t.Cleanup(func() {
		_ = srv.Shutdown()
	})
	return pc.LocalAddr().String()
}

// startCorruptEDNS0DNSServer 复现家用路由器常见的畸形 EDNS0 应答：OPT 被放进 ANSWER
// 段，Go 标准库解析器只看到一条 41 类型记录、拿不到地址，表现为解析失败。
func startCorruptEDNS0DNSServer(t *testing.T) string {
	t.Helper()
	return startTestDNSHandler(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		q := r.Question[0]
		m := new(dns.Msg)
		m.SetReply(r)

		opt := new(dns.OPT)
		opt.Hdr = dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 1232}
		m.Answer = append(m.Answer, opt)

		switch q.Qtype {
		case dns.TypeA:
			m.Extra = append(m.Extra, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 600},
				A:   net.ParseIP("1.2.3.4"),
			})
		case dns.TypeAAAA:
			m.Extra = append(m.Extra, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 600},
				AAAA: net.ParseIP("2001:db8::1"),
			})
		}
		_ = w.WriteMsg(m)
	}))
}

// startNODATADNSServer 返回一个对任何查询都回 NOERROR 但没有任何记录的解析器。
func startNODATADNSServer(t *testing.T) string {
	t.Helper()
	return startTestDNSHandler(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		_ = w.WriteMsg(m)
	}))
}

// startNXDOMAINDNSServer 返回一个对所有查询都回 NXDOMAIN 的健康解析器。
func startNXDOMAINDNSServer(t *testing.T) string {
	t.Helper()
	return startTestDNSHandler(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = dns.RcodeNameError
		_ = w.WriteMsg(m)
	}))
}

func TestForwardQueryFallsBackToSystemDNS(t *testing.T) {
	sysAddr := startTestDNSServer(t, false)
	sysServers := systemServersFunc(func() []string {
		return []string{sysAddr}
	})
	t.Cleanup(resetBuiltinDNSCircuit)

	fs := NewForwardServer("127.0.0.1:0", false, alwaysTunActive)
	fs.system = sysServers
	fs.client = &dns.Client{Timeout: 200 * time.Millisecond}
	// 不可达的本地地址强制走回退路径
	fs.dnsServers = []string{"127.0.0.1:1"}

	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	reply, err := fs.forwardQuery(msg)
	require.NoError(t, err, "forwardQuery error")
	require.Len(t, reply.Answer, 1, "expected 1 answer, got %d", len(reply.Answer))
	a, ok := reply.Answer[0].(*dns.A)
	require.True(t, ok, "expected A record, got %T", reply.Answer[0])
	assert.Equal(t, "1.2.3.4", a.A.String(), "unexpected answer: %s", a.A.String())
}

func TestForwardQueryAllServersUnavailable(t *testing.T) {
	sysServers := systemServersFunc(func() []string {
		return nil
	})
	t.Cleanup(resetBuiltinDNSCircuit)

	fs := NewForwardServer("127.0.0.1:0", false, alwaysTunActive)
	fs.system = sysServers
	fs.client = &dns.Client{Timeout: 200 * time.Millisecond}
	fs.dnsServers = []string{"127.0.0.1:1"}

	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	reply, err := fs.forwardQuery(msg)
	require.Error(t, err, "expected error")
	require.Nil(t, reply, "expected nil reply, got %v", reply)
}

// TestForwardQueryInvalidatesStaleSystemDNS 守住换 WAN 后的恢复路径：缓存的系统 DNS
// 整份不可达时必须被作废，否则路由器上整个 LAN 的解析要等 5 分钟缓存过期。
func TestForwardQueryInvalidatesStaleSystemDNS(t *testing.T) {
	t.Cleanup(resetBuiltinDNSCircuit)

	liveAddr := startTestDNSServer(t, false)
	sys := &switchingSystemServers{servers: []string{"127.0.0.1:1"}} // 换网前的旧解析器

	fs := NewForwardServer("127.0.0.1:0", false, alwaysTunActive)
	fs.system = sys
	fs.client = &dns.Client{Timeout: 100 * time.Millisecond}
	fs.dnsServers = []string{"127.0.0.1:1"}

	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	{
		_, err := fs.forwardQuery(msg)
		require.Error(t, err, "expected the stale system dns to fail")
	}
	require.Equal(t, 1, sys.invalidated, "a fully failed system dns list must be invalidated once, got %d", sys.invalidated)

	// 作废后重新发现到的列表生效：下一条查询走新地址。
	sys.servers = []string{liveAddr}
	reply, err := fs.forwardQuery(msg)
	require.NoError(t, err, "forwardQuery after invalidation")
	require.Len(t, reply.Answer, 1, "expected 1 answer, got %d", len(reply.Answer))
}

type switchingSystemServers struct {
	servers     []string
	invalidated int
}

func (s *switchingSystemServers) Servers() []string { return s.servers }

func (s *switchingSystemServers) Invalidate() { s.invalidated++ }

// TestForwardQueryPassesThroughNXDOMAIN 守住失效判据：健康的解析器回 NXDOMAIN 是正常应答，
// 不是"整份兜底列表都没答"。判错会让 LAN 里每个不存在的域名都作废一次系统 DNS 缓存，而
// 作废后要 spawn 一次 ipconfig/networksetup 并持有 systemDNS 的锁。
func TestForwardQueryPassesThroughNXDOMAIN(t *testing.T) {
	t.Cleanup(resetBuiltinDNSCircuit)
	resetBuiltinDNSCircuit()

	sys := &switchingSystemServers{servers: []string{startNXDOMAINDNSServer(t)}}
	fs := NewForwardServer("127.0.0.1:0", false, alwaysTunActive)
	fs.system = sys
	fs.client = &dns.Client{Timeout: 200 * time.Millisecond}
	fs.dnsServers = []string{"127.0.0.1:1"}

	msg := new(dns.Msg)
	msg.SetQuestion("nope.example.com.", dns.TypeA)
	reply, err := fs.forwardQuery(msg)
	require.NoError(t, err, "forwardQuery: %v, want the NXDOMAIN reply", err)
	require.Equal(t, dns.RcodeNameError, reply.Rcode, "rcode = %s, want NXDOMAIN", dns.RcodeToString[reply.Rcode])
	require.Equal(t, 0, sys.invalidated, "a served negative answer must not invalidate the system dns cache, got %d", sys.invalidated)
}

// TestForwardQueryInvalidatesOnAllServfail 守住失效判据的另一半：整份列表只回 SERVFAIL 说明
// 它给不出结果（换 WAN 后旧解析器的典型表现），仍要作废缓存让下一条查询重新发现。
func TestForwardQueryInvalidatesOnAllServfail(t *testing.T) {
	t.Cleanup(resetBuiltinDNSCircuit)
	resetBuiltinDNSCircuit()

	sys := &switchingSystemServers{servers: []string{startTestDNSServer(t, true)}}
	fs := NewForwardServer("127.0.0.1:0", false, alwaysTunActive)
	fs.system = sys
	fs.client = &dns.Client{Timeout: 200 * time.Millisecond}
	fs.dnsServers = []string{"127.0.0.1:1"}

	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	{
		_, err := fs.forwardQuery(msg)
		require.Error(t, err, "expected an error when every upstream answers SERVFAIL")
	}
	require.Equal(t, 1, sys.invalidated, "a SERVFAIL-only list must be invalidated once, got %d", sys.invalidated)
}

// TestForwardQueryPrefersPositiveAnswerOverNXDOMAIN 守住"否定应答要等正应答"：并行竞速下先到
// 的 NXDOMAIN 不能把另一台解析器的正确结果挤掉（分域解析里两台服务器结论不同很常见）。
func TestForwardQueryPrefersPositiveAnswerOverNXDOMAIN(t *testing.T) {
	t.Cleanup(resetBuiltinDNSCircuit)
	resetBuiltinDNSCircuit()

	nxAddr := startNXDOMAINDNSServer(t)
	slowAddr := startSlowTestDNSServer(t, 50*time.Millisecond)

	fs := NewForwardServer("127.0.0.1:0", false, alwaysTunActive)
	fs.system = systemServersFunc(func() []string { return []string{nxAddr, slowAddr} })
	fs.client = &dns.Client{Timeout: time.Second}
	fs.dnsServers = []string{"127.0.0.1:1"}

	msg := new(dns.Msg)
	msg.SetQuestion("split.example.com.", dns.TypeA)
	reply, err := fs.forwardQuery(msg)
	require.NoError(t, err, "forwardQuery")
	require.False(t, reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 1, "want the positive answer, got rcode=%s answers=%d", dns.RcodeToString[reply.Rcode], len(reply.Answer))
}

// TestForwardServerServesNXDOMAIN 走真实 socket 守住负应答透传：handleDNS 里的 SetReply 会把
// Rcode 重置成 NOERROR，不在写回前保存，LAN 客户端就会把"域名不存在"当成解析成功。
func TestForwardServerServesNXDOMAIN(t *testing.T) {
	t.Cleanup(resetBuiltinDNSCircuit)
	resetBuiltinDNSCircuit()

	fs := NewForwardServer("127.0.0.1:0", false, alwaysTunActive)
	fs.system = systemServersFunc(func() []string { return []string{startNXDOMAINDNSServer(t)} })
	fs.client = &dns.Client{Timeout: 200 * time.Millisecond}
	fs.dnsServers = []string{"127.0.0.1:1"}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = fs.Serve(pc) }()
	t.Cleanup(func() { _ = fs.Shutdown() })

	msg := new(dns.Msg)
	msg.SetQuestion("nope.example.com.", dns.TypeA)
	reply, _, err := (&dns.Client{Timeout: time.Second}).Exchange(msg, pc.LocalAddr().String())
	require.NoError(t, err, "exchange")
	require.Equal(t, dns.RcodeNameError, reply.Rcode, "rcode = %s, want NXDOMAIN", dns.RcodeToString[reply.Rcode])
}

// TestForwardServerRefusesWithoutTun 守住 fail-closed：TUN 未生效时上游查询只能从物理网卡
// 直连解析（DNS 泄漏），必须回 REFUSED，不能降级成直连解析器。
func TestForwardServerRefusesWithoutTun(t *testing.T) {
	t.Cleanup(resetBuiltinDNSCircuit)

	upstream := startTestDNSServer(t, false)
	var tunActive atomic.Bool
	fs := NewForwardServer("127.0.0.1:0", false, tunActive.Load)
	fs.client = &dns.Client{Timeout: 200 * time.Millisecond}
	fs.dnsServers = []string{upstream}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = fs.Serve(pc) }()
	t.Cleanup(func() { _ = fs.Shutdown() })

	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	reply, _, err := (&dns.Client{Timeout: time.Second}).Exchange(msg, pc.LocalAddr().String())
	require.NoError(t, err, "exchange")
	require.Equal(t, dns.RcodeRefused, reply.Rcode, "rcode = %s, want REFUSED while the tun is inactive", dns.RcodeToString[reply.Rcode])
	require.Empty(t, reply.Answer, "a refused query must carry no answer, got %d records", len(reply.Answer))

	// 判据是每次查询现读运行期状态：TUN 起来后同一条服务器必须恢复解析。
	tunActive.Store(true)
	reply, _, err = (&dns.Client{Timeout: time.Second}).Exchange(msg, pc.LocalAddr().String())
	require.NoError(t, err, "exchange after tun activation")
	require.False(t, reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 1, "want the forwarded answer once the tun is active, got rcode=%s answers=%d", dns.RcodeToString[reply.Rcode], len(reply.Answer))
}

// TestForwardQuerySkipsSelfAsUpstream 守住自身地址过滤：漏掉它会递归进自身堆积 goroutine
// 与 socket。必须用生产监听地址 ":53" 构造，用 127.0.0.1:53 的测试会"通过但空转"。
func TestForwardQuerySkipsSelfAsUpstream(t *testing.T) {
	sysServers := systemServersFunc(func() []string {
		// 路由器上 /etc/resolv.conf 的常见形态：回环（dnsmasq 惯例）与
		// 本机网卡地址，外加一个不可达的额外服务器。
		return []string{"127.0.0.1:53", "[::1]:53", localIPv4(t) + ":53", "127.0.0.1:1"}
	})
	t.Cleanup(resetBuiltinDNSCircuit)

	fs := NewForwardServer(":53", false, alwaysTunActive)
	fs.system = sysServers
	fs.client = &dns.Client{Timeout: 200 * time.Millisecond}
	fs.dnsServers = []string{"127.0.0.1:1"} // 内置服务器全部不可达

	got := fs.systemDNSServers()
	want := []string{"127.0.0.1:1"}
	require.Equal(t, want, got, "systemDNSServers = %v, want only the non-self server %v", got, want)

	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	{
		_, err := fs.forwardQuery(msg)
		require.Error(t, err, "expected error: both the builtin and the non-self fallback server are unreachable")
	}
}

// localIPv4 返回本机一个非环回 IPv4 地址，供"本机网卡地址必须被当作自环"的
// 用例使用。没有可用网卡的构建环境跳过该用例。
func localIPv4(t *testing.T) string {
	t.Helper()

	ifaces, err := net.Interfaces()
	if err != nil {
		t.Skipf("list interfaces: %v", err)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP.To4() == nil {
				continue
			}
			return ipnet.IP.To4().String()
		}
	}
	t.Skip("no non-loopback ipv4 address available")
	return ""
}

// TestIsSelfUpstreamAddr 覆盖自环判定的各条规则：环回/未指定/多播恒为自环，
// 非本机地址不是，本机网卡地址只在端口相同时才算自环（另一端口上的本机解析器
// 并不会打回自己）。
func TestIsSelfUpstreamAddr(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		addr       string
		listenAddr string
		want       bool
	}{
		{"loopback same port", "127.0.0.1:53", ":53", true},
		{"loopback v6 same port", "[::1]:53", ":53", true},
		{"unspecified is self when listening wildcard", "0.0.0.0:53", ":53", true},
		{"unspecified v6 is self when listening wildcard", "[::]:53", ":53", true},
		{"public dns is not self", "8.8.8.8:53", ":53", false},
		{"bare loopback without port", "127.0.0.1", ":53", true},
		{"hostname upstream is not judged", "dns.example.com:53", ":53", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			{
				got := isSelfUpstreamAddr(tt.addr, tt.listenAddr)
				assert.Equal(t, tt.want, got, "isSelfUpstreamAddr(%q, %q) = %v, want %v", tt.addr, tt.listenAddr, got, tt.want)
			}
		})
	}

	// 本机网卡地址：仅当端口等于监听端口时才算自环。
	local := localIPv4(t)
	assert.True(t, isSelfUpstreamAddr(local+":53", ":53"), "isSelfUpstreamAddr(%q:53, \":53\") = false, want true (a local interface address on the listen port reaches ourselves)", local)
	assert.False(t, isSelfUpstreamAddr(local+":5353", ":53"), "isSelfUpstreamAddr(%q:5353, \":53\") = true, want false (another port on this host is not our listener)", local)

	// 监听具体地址时，同一端口上的其他本机地址并不会经过本监听 socket
	// （只有绑定的那个地址会），但环回仍然会经过通配之外的自身。
	assert.True(t, isSelfUpstreamAddr("127.0.0.1:53", "127.0.0.1:53"), "isSelfUpstreamAddr(127.0.0.1:53, 127.0.0.1:53) = false, want true")
}

// TestForwardQuerySharesNoMsgAcrossUpstreams 固定每个并发上游拿到独立的 *dns.Msg：
// Pack 会写 OPT 的 TTL（SetExtendedRcode），共享同一个 msg 时任一 EDNS0 查询都会
// 在上游数 >= 2 时触发数据竞争（-race 必红）。
func TestForwardQuerySharesNoMsgAcrossUpstreams(t *testing.T) {
	t.Cleanup(resetBuiltinDNSCircuit)

	first := startTestDNSServer(t, false)
	second := startTestDNSServer(t, false)

	fs := NewForwardServer("127.0.0.1:0", false, alwaysTunActive)
	fs.dnsServers = []string{first, second}
	fs.client = &dns.Client{Timeout: time.Second}

	for range 10 {
		msg := new(dns.Msg)
		msg.SetQuestion("example.com.", dns.TypeA)
		msg.SetEdns0(1232, false)
		{
			_, err := fs.forwardQuery(msg)
			require.NoError(t, err, "forwardQuery")
		}
	}
}
