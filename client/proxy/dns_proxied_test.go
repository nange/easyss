package proxy

import (
	"net"
	"testing"

	"github.com/miekg/dns"
	easydns "github.com/nange/easyss/v3/client/dns"
	"github.com/nange/easyss/v3/client/router"
	"github.com/stretchr/testify/require"
)

// TestPostProcessProxiedNormalizesEDNS0 固定隧道代理路径也会规范化畸形
// EDNS0 应答：缓存与客户端必须看到同一份修好的报文，否则坏应答会在缓存里
// 停留 1~4 小时。代理路径返回的是原始字节，因此还必须重新 Pack。
func TestPostProcessProxiedNormalizesEDNS0(t *testing.T) {
	rt, err := router.New(router.Config{})
	require.NoError(t, err, "router.New")
	d := &dnsInterceptor{
		router: rt,
		cache:  easydns.NewCache(""),
	}

	query := new(dns.Msg)
	query.SetQuestion("example.com.", dns.TypeA)
	resp := new(dns.Msg)
	resp.SetReply(query)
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
	raw, err := resp.Pack()
	require.NoError(t, err, "pack")

	gotBytes := d.postProcessProxied(raw, "src", "dst")
	var got dns.Msg
	{
		err := got.Unpack(gotBytes)
		require.NoError(t, err, "unpack processed answer")
	}
	{
		opt := got.IsEdns0()
		require.Nil(t, opt, "OPT record was not removed from the client answer: %v", opt)
	}
	require.False(t, len(got.Answer) != 1 || got.Answer[0].Header().Rrtype != dns.TypeA, "answer section = %v, want the salvaged A record", got.Answer)

	cached := d.cache.Get("example.com.", "A", false)
	require.NotNil(t, cached, "normalized answer was not cached")
	{
		opt := cached.IsEdns0()
		require.Nil(t, opt, "OPT record was cached: %v", opt)
	}
	require.False(t, len(cached.Answer) != 1 || cached.Answer[0].Header().Rrtype != dns.TypeA, "cached answer = %v, want the salvaged A record", cached.Answer)
}
