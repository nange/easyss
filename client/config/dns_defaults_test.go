package config

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDirectDNSServersInvariants 钉住内置直连 DNS 池的两条不变量：
// 每项都是端口 53 的 host:port；IPv4 项全部排在 IPv6 项之前（顺序是服务端
// 域名串行预解析的优先级依据）。同时锁定用户明确要求新增的两台解析器。
func TestDirectDNSServersInvariants(t *testing.T) {
	firstIPv4 := ""
	seenIPv6 := false

	for _, addr := range DirectDNSServers {
		host, port, err := net.SplitHostPort(addr)
		require.NoError(t, err, "DirectDNSServers entry %q is not host:port", addr)
		assert.Equal(t, "53", port, "DirectDNSServers entry %q uses port %q, want 53", addr, port)
		ip := net.ParseIP(host)
		require.NotNil(t, ip, "DirectDNSServers entry %q has an unparsable host %q", addr, host)
		if ip.To4() != nil {
			assert.False(t, seenIPv6, "IPv4 entry %q must not follow an IPv6 entry", addr)
			if firstIPv4 == "" {
				firstIPv4 = host
			}
			continue
		}
		seenIPv6 = true
	}

	for _, want := range []string{"114.114.114.114:53", "123.123.123.123:53"} {
		assert.Contains(t, DirectDNSServers, want, "DirectDNSServers is missing %q", want)
	}

	assert.Equal(t, DefaultSystemDNS, firstIPv4, "DefaultSystemDNS = %q, want the first IPv4 entry %q", DefaultSystemDNS, firstIPv4)
}
