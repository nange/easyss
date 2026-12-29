package proxy

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	clientconfig "github.com/nange/easyss/v3/client/config"
	easydns "github.com/nange/easyss/v3/client/dns"
	"github.com/nange/easyss/v3/client/router"
	"github.com/stretchr/testify/require"
)

// TestExchangeDirectDNSNormalizesEDNS0Answer 固定直连 DNS 拦截路径也会规范化
// 畸形 EDNS0 应答：拦截器自己手写 dns.Conn 往返时也必须调用
// NormalizeEDNS0Answer。漏掉它，家用路由器把 OPT 放进 ANSWER 段的应答会被原样
// 写入缓存（TTL 1~4 小时），后续重试全部命中坏缓存。
func TestExchangeDirectDNSNormalizesEDNS0Answer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err, "listen udp")
	t.Cleanup(func() { _ = pc.Close() })

	serverErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 512)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			serverErr <- err
			return
		}
		var query dns.Msg
		if err := query.Unpack(buf[:n]); err != nil {
			serverErr <- err
			return
		}

		resp := new(dns.Msg)
		resp.SetReply(&query)
		// 畸形形态：OPT 在 ANSWER 段，真正的 A 记录被挤到 ADDITIONAL。
		resp.Answer = []dns.RR{&dns.OPT{Hdr: dns.RR_Header{
			Name: ".", Rrtype: dns.TypeOPT, Class: 4096,
		}}}
		resp.Extra = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{
				Name: "example.com.", Rrtype: dns.TypeA,
				Class: dns.ClassINET, Ttl: 60,
			},
			A: net.ParseIP("1.2.3.4"),
		}}
		packed, err := resp.Pack()
		if err != nil {
			serverErr <- err
			return
		}
		_, err = pc.WriteTo(packed, addr)
		serverErr <- err
	}()

	d := &dnsInterceptor{
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var nd net.Dialer
			return nd.DialContext(ctx, network, addr)
		},
		respTimeout: time.Second,
	}
	query := new(dns.Msg)
	query.SetQuestion("example.com.", dns.TypeA)

	resp, err := d.exchangeDirectDNS(context.Background(), query, pc.LocalAddr().String())
	require.NoError(t, err, "exchangeDirectDNS")
	{
		err := <-serverErr
		require.NoError(t, err, "dns server")
	}

	{
		opt := resp.IsEdns0()
		require.Nil(t, opt, "OPT record was not removed: %v", opt)
	}
	require.False(t, len(resp.Answer) != 1 || resp.Answer[0].Header().Rrtype != dns.TypeA, "answer section = %v, want the salvaged A record", resp.Answer)
	require.Empty(t, resp.Extra, "additional section = %v, want empty", resp.Extra)
}

// TestDirectDNSUpstreamsShareNoMsgAcrossUpstreams 固定直连分支的并发上游
// 各自拿到独立的 *dns.Msg：Pack 会写 OPT 的 TTL（SetExtendedRcode），共享同一个
// msg 时任一 EDNS0 查询都会在上游数 >= 2 时触发数据竞争（-race 必红）。
func TestDirectDNSUpstreamsShareNoMsgAcrossUpstreams(t *testing.T) {
	rt, err := router.New(router.Config{ProxyRule: router.ProxyRuleAuto, IPV6Rule: router.IPV6RuleDisable})
	require.NoError(t, err, "router.New")
	d := &dnsInterceptor{
		router: rt,
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var nd net.Dialer
			return nd.DialContext(ctx, network, addr)
		},
		respTimeout: time.Second,
	}

	servers := []string{
		startUDPDNSResponderAny(t, "1.2.3.4"),
		startUDPDNSResponderAny(t, "5.6.7.8"),
	}
	for range 10 {
		msg := new(dns.Msg)
		msg.SetQuestion("example.com.", dns.TypeA)
		msg.SetEdns0(1232, false)
		{
			_, err := exchangeDirectDNSFromListForTest(d, msg, servers)
			require.NoError(t, err, "exchangeDirectDNSFromListForTest")
		}
	}
}

func exchangeDirectDNSFromListForTest(d *dnsInterceptor, msg *dns.Msg, servers []string) (*dns.Msg, error) {
	upstreams := easydns.NewUpstreams(easydns.UpstreamsConfig{
		Builtin:     d.filterDNSUpstreams(servers),
		Timeout:     d.respTimeout,
		Policy:      easydns.AcceptAnyReply,
		TrackHealth: false,
		Exchange: func(ctx context.Context, server string, query *dns.Msg) (*dns.Msg, error) {
			return d.exchangeDirectDNS(ctx, query, server)
		},
	})
	return upstreams.Exchange(context.Background(), msg)
}

// 修改包级 DirectDNSServers，必须串行执行。
func TestResolveDirectDNSFiltersIPv6BuiltinUpstreams(t *testing.T) {
	old := clientconfig.DirectDNSServers
	clientconfig.DirectDNSServers = []string{"127.0.0.1:53", "[::1]:53"}
	t.Cleanup(func() { clientconfig.DirectDNSServers = old })

	rt, err := router.New(router.Config{ProxyRule: router.ProxyRuleAuto, IPV6Rule: router.IPV6RuleDisable})
	require.NoError(t, err, "router.New")

	var (
		mu     sync.Mutex
		dialed []string
	)
	d := &dnsInterceptor{
		router:      rt,
		respTimeout: time.Second,
		dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, addr)
			mu.Unlock()
			return nil, errors.New("dial stopped by test")
		},
	}
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	_, err = d.resolveDirectDNS(msg, "example.com", "192.0.2.1:53")
	require.Error(t, err, "all upstreams fail in this test")

	mu.Lock()
	defer mu.Unlock()
	require.ElementsMatch(t, []string{"192.0.2.1:53", "127.0.0.1:53"}, dialed,
		"ipv6_rule=disable must filter IPv6 builtin upstreams")
}
