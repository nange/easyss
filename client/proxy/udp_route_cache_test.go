package proxy

import (
	"testing"

	"github.com/nange/easyss/v3/client/router"
	"github.com/stretchr/testify/require"
)

func TestUDPRouteCacheInvalidatedByRuleGeneration(t *testing.T) {
	t.Parallel()

	rt, err := router.New(router.Config{ProxyRule: router.ProxyRuleAuto})
	require.NoError(t, err, "router.New")
	cache := newUDPRouteCache()
	const host = "udp-route-cache.invalid"

	{
		got := cache.classify(rt, host).Rule
		require.Equal(t, router.HostRuleProxy, got, "initial classification = %v, want proxy", got)
	}

	// 动态学习新增直连域名后，缓存必须随规则版本失效，不能继续返回旧分类。
	rt.AddDirectDomain(host)
	{
		got := cache.classify(rt, host).Rule
		require.Equal(t, router.HostRuleDirect, got, "classification after AddDirectDomain = %v, want direct", got)
	}

	// 全局代理模式变化同样要 bump 版本。
	rt.SetProxyRule(router.ProxyRuleDirect)
	{
		got := cache.classify(rt, "another.invalid").Rule
		require.Equal(t, router.HostRuleDirect, got, "classification after SetProxyRule = %v, want direct", got)
	}
}
