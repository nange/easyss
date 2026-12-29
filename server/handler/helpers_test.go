package handler

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/protocol"
	"github.com/nange/easyss/v3/shaper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestFallback 返回一个隔离的 fallback 实例：每个测试用自己的实例与缓存，
// 因此不再需要重置任何包级状态。身份用固定种子派生，使同一测试内的多次渲染
// 可复现。
func newTestFallback(t *testing.T) *Fallback {
	t.Helper()
	fb, err := NewFallback(FallbackConfig{},
		WithSeed([]byte("handler-test-seed")), WithTheme(""))
	require.NoError(t, err, "NewFallback")
	return fb
}

func mustTestFallback() *Fallback {
	fb, err := NewFallback(FallbackConfig{},
		WithSeed([]byte("handler-test-seed")), WithTheme(""))
	if err != nil {
		panic(err)
	}
	return fb
}

func newProxyHandlerForTest(cfg ProxyHandlerConfig, deps *outboundDeps) *ProxyHandler {
	if cfg.Fallback == nil {
		cfg.Fallback = mustTestFallback()
	}
	h, err := newProxyHandlerWithDeps(cfg, deps)
	if err != nil {
		panic(err)
	}
	return h
}

func mustNewProxyHandler(t *testing.T, cfg ProxyHandlerConfig) *ProxyHandler {
	t.Helper()
	if cfg.Fallback == nil {
		cfg.Fallback = newTestFallback(t)
	}
	h, err := NewProxyHandler(cfg)
	require.NoError(t, err, "NewProxyHandler")
	return h
}

func mustNewProxyHandlerWithDeps(t *testing.T, cfg ProxyHandlerConfig, deps *outboundDeps) *ProxyHandler {
	t.Helper()
	if cfg.Fallback == nil {
		cfg.Fallback = newTestFallback(t)
	}
	h, err := newProxyHandlerWithDeps(cfg, deps)
	require.NoError(t, err, "newProxyHandlerWithDeps")
	return h
}

func TestIsIPv6Target(t *testing.T) {
	tests := []struct {
		name   string
		target string
		want   bool
	}{
		{"IPv6 地址", "2001:db8::1", true},
		{"IPv6 地址带端口", "[2001:db8::1]:8080", true},
		{"IPv6 环回", "::1", true},
		{"IPv6 环回带端口", "[::1]:80", true},
		{"IPv4 地址", "192.168.1.1", false},
		{"IPv4 地址带端口", "192.168.1.1:8080", false},
		{"域名", "example.com", false},
		{"域名带端口", "example.com:443", false},
		{"空字符串", "", false},
		{"无效地址", "not-an-ip", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isIPv6Target(tt.target)
			assert.Equal(t, tt.want, got, "isIPv6Target(%q) = %v, want %v", tt.target, got, tt.want)
		})
	}
}

// TestClientPreferredFamily 固定"客户端到服务端的地址族"推导：只有能确定
// 客户端用哪个族接入时才会有偏好，IPv4-mapped 形式折叠为 IPv4
// （v4 客户端经双栈监听接入时 Go 报告的就是这种形式）。
func TestClientPreferredFamily(t *testing.T) {
	tests := []struct {
		name       string
		remoteAddr string
		want       string
	}{
		{"ipv4", "1.2.3.4:5678", "1.2.3.4"},
		{"ipv6", "[2606:50c0:8002::154]:443", "2606:50c0:8002::154"},
		{"ipv4-mapped folds to ipv4", "[::ffff:1.2.3.4]:443", "1.2.3.4"},
		{"loopback ipv4", "127.0.0.1:1234", "127.0.0.1"},
		{"no port", "1.2.3.4", ""},
		{"garbage", "not-an-address", ""},
		{"empty", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := clientPreferredFamily(tt.remoteAddr)
			if tt.want == "" {
				require.False(t, got.IsValid(), "clientPreferredFamily(%q) = %v, want the zero value", tt.remoteAddr, got)
				return
			}
			require.Equal(t, tt.want, got.String(), "clientPreferredFamily(%q) = %v, want %v", tt.remoteAddr, got, tt.want)
		})
	}
}

// TestPreferredFamilyContext 覆盖两处 context 载体的往返：零值/空切片不写入，
// 没有提示的 context 读出「无偏好 + 无已校验地址」，拨号因此退化为自行解析并按
// 系统默认顺序拨号。
func TestPreferredFamilyContext(t *testing.T) {
	{
		_, ok := preferredFamily(t.Context())
		require.False(t, ok, "a bare context should report no preference")
	}
	{
		_, ok := resolvedAddrs(t.Context())
		require.False(t, ok, "a bare context should report no resolved addresses")
	}

	want := netip.MustParseAddr("93.184.216.34")
	ctx := withPreferredFamily(t.Context(), want)
	got, ok := preferredFamily(ctx)
	require.True(t, ok, "preferredFamily = (%v, %v), want (%v, true)", got, ok, want)
	require.Equal(t, want, got, "preferredFamily = (%v, %v), want (%v, true)", got, ok, want)

	{
		got := withPreferredFamily(t.Context(), netip.Addr{})
		require.Nil(t, got.Value(ctxPreferredFamily), "an invalid address must not be stored as a preference")
	}

	ctx = withResolvedAddrs(ctx, []netip.Addr{want})
	addrs, ok := resolvedAddrs(ctx)
	require.True(t, ok, "resolvedAddrs = (%v, %v), want ([%v], true)", addrs, ok, want)
	require.Len(t, addrs, 1, "resolvedAddrs = (%v, %v), want ([%v], true)", addrs, ok, want)
	require.Equal(t, want, addrs[0], "resolvedAddrs = (%v, %v), want ([%v], true)", addrs, ok, want)
	{
		got := withResolvedAddrs(t.Context(), nil)
		require.Nil(t, got.Value(ctxResolvedAddrs), "an empty address list must not be stored")
	}
}

func TestNewProxyHandler(t *testing.T) {
	t.Run("空 allowedMethods 使用默认", func(t *testing.T) {
		cfg := ProxyHandlerConfig{
			MasterKey:      []byte("test-key-32-bytes-long!!!!!!!"),
			AllowedMethods: nil,
			Timeouts:       config.NewTimeouts(5 * time.Second),
		}
		h := mustNewProxyHandler(t, cfg)
		require.NotNil(t, h, "NewProxyHandler returned nil")
		assert.Len(t, h.allowedMethods, 2, "expected 2 default methods, got %d", len(h.allowedMethods))
		assert.True(t, h.allowedMethods[protocol.MethodAES256GCM], "AES256GCM should be allowed by default")
		assert.True(t, h.allowedMethods[protocol.MethodChaCha20Poly1305], "ChaCha20Poly1305 should be allowed by default")
	})

	t.Run("指定 allowedMethods", func(t *testing.T) {
		cfg := ProxyHandlerConfig{
			MasterKey:      []byte("test-key-32-bytes-long!!!!!!!"),
			AllowedMethods: []string{"aes-256-gcm"},
			Timeouts:       config.NewTimeouts(5 * time.Second),
		}
		h := mustNewProxyHandler(t, cfg)
		assert.Len(t, h.allowedMethods, 1, "expected 1 method, got %d", len(h.allowedMethods))
		assert.True(t, h.allowedMethods[protocol.MethodAES256GCM], "AES256GCM should be allowed")
		assert.False(t, h.allowedMethods[protocol.MethodChaCha20Poly1305], "ChaCha20Poly1305 should not be allowed")
	})

	t.Run("无效 method 名称被丢弃且不 fail-open", func(t *testing.T) {
		cfg := ProxyHandlerConfig{
			MasterKey:      []byte("test-key-32-bytes-long!!!!!!!"),
			AllowedMethods: []string{"invalid-method", "aes-256-gcm"},
			Timeouts:       config.NewTimeouts(5 * time.Second),
		}
		h := mustNewProxyHandler(t, cfg)
		assert.Len(t, h.allowedMethods, 1, "expected 1 valid method, got %d", len(h.allowedMethods))

		// 全部非法时不能回落到"两种都允许"：那正是配置层要拒绝的 fail-open。
		// handler 自己保持 fail-closed（空集合），配置校验（FileConfig.Validate）
		// 则会在启动期直接报错。
		allInvalid := mustNewProxyHandler(t, ProxyHandlerConfig{
			MasterKey:      []byte("test-key-32-bytes-long!!!!!!!"),
			AllowedMethods: []string{"invalid-method", "also-invalid"},
			Timeouts:       config.NewTimeouts(5 * time.Second),
		})
		assert.Empty(t, allInvalid.allowedMethods, "all-invalid methods must not fall back to the defaults, got %v", allInvalid.allowedMethods)
	})

	t.Run("BatchWindowMS 默认值", func(t *testing.T) {
		cfg := ProxyHandlerConfig{
			MasterKey: []byte("test-key-32-bytes-long!!!!!!!"),
			Timeouts:  config.NewTimeouts(5 * time.Second),
		}
		h := mustNewProxyHandler(t, cfg)
		assert.Equal(t, config.DefaultServerBatchWindowMS, h.shaperCfg.BatchWindowMS, "BatchWindowMS = %d, want %d (server default)", h.shaperCfg.BatchWindowMS, config.DefaultServerBatchWindowMS)
		assert.InDelta(t, config.DefaultCoverBudgetRatio, h.shaperCfg.BudgetRatio, 0, "CoverBudgetRatio = %v, want %v", h.shaperCfg.BudgetRatio, config.DefaultCoverBudgetRatio)
		assert.Equal(t, config.DefaultCoverBudgetCap, h.shaperCfg.BudgetCap, "CoverBudgetCap = %d, want %d", h.shaperCfg.BudgetCap, config.DefaultCoverBudgetCap)
	})

	t.Run("BatchWindowMS 上限 10", func(t *testing.T) {
		cfg := ProxyHandlerConfig{
			MasterKey: []byte("test-key-32-bytes-long!!!!!!!"),
			Shaper:    shaper.Config{BatchWindowMS: 100},
			Timeouts:  config.NewTimeouts(5 * time.Second),
		}
		h := mustNewProxyHandler(t, cfg)
		assert.Equal(t, 10, h.shaperCfg.BatchWindowMS, "BatchWindowMS = %d, want 10 (capped)", h.shaperCfg.BatchWindowMS)
	})

	t.Run("子 handler 非 nil", func(t *testing.T) {
		cfg := ProxyHandlerConfig{
			MasterKey: []byte("test-key-32-bytes-long!!!!!!!"),
			Timeouts:  config.NewTimeouts(5 * time.Second),
		}
		h := mustNewProxyHandler(t, cfg)
		assert.NotNil(t, h.tcp, "tcp handler should not be nil")
		assert.NotNil(t, h.udp, "udp handler should not be nil")
		assert.NotNil(t, h.icmp, "icmp handler should not be nil")
	})
}

// TestOutboundDialer 固定直连拨号器的参数：Timeout 必须显式设置，否则
// dialOutbound（它自己不设截止时间）会在 SYN 黑洞上一直挂着；KeepAlive 保留
// 完整的基础超时，使长连接流由内核回收而不是半开地悬留。
func TestOutboundDialer(t *testing.T) {
	d := outboundDialer(10*time.Second, 30*time.Second)
	assert.Equal(t, 10*time.Second, d.Timeout, "Timeout = %v, want 10s", d.Timeout)
	assert.Equal(t, 30*time.Second, d.KeepAlive, "KeepAlive = %v, want the base timeout 30s", d.KeepAlive)
}

func TestNewTCPHandler(t *testing.T) {
	h := newTCPHandler(config.Timeouts{StreamIdle: 120 * time.Second, Base: 30 * time.Second}, nil, defaultOutboundDeps())
	require.NotNil(t, h, "newTCPHandler returned nil")
	assert.Equal(t, 120*time.Second, h.idleTimeout, "idleTimeout = %v, want 120s", h.idleTimeout)
}

// TestTCPHandlerDialTarget 守住直连拨号把网络名与目标原样下传，且拨号后的 SSRF 防护
// 拒绝 LAN 远端地址（拨号超时与 keepalive 无法从已建立连接上观测，由 TestOutboundDialer 覆盖）。
func TestTCPHandlerDialTarget(t *testing.T) {
	t.Run("网络名与目标原样下传", func(t *testing.T) {
		h := newTCPHandler(config.Timeouts{StreamIdle: 120 * time.Second, Base: 30 * time.Second}, nil, defaultOutboundDeps())
		var gotNetwork, gotTarget string
		h.dialContext = func(_ context.Context, network, target string) (net.Conn, error) {
			gotNetwork, gotTarget = network, target
			return newStubConn(&net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53}), nil
		}

		{
			_, _, err := h.dial.dialTarget(t.Context(), "tcp", "8.8.8.8:53")
			require.NoError(t, err, "dialTarget")
		}
		assert.Equal(t, "tcp", gotNetwork, "dialed %q %q, want \"tcp\" \"8.8.8.8:53\"", gotNetwork, gotTarget)
		assert.Equal(t, "8.8.8.8:53", gotTarget, "dialed %q %q, want \"tcp\" \"8.8.8.8:53\"", gotNetwork, gotTarget)
	})

	t.Run("拨号后拒绝 LAN 目标", func(t *testing.T) {
		h := newTCPHandler(config.Timeouts{StreamIdle: 120 * time.Second, Base: 30 * time.Second}, nil, defaultOutboundDeps())
		stub := newStubConn(&net.TCPAddr{IP: net.ParseIP("192.168.7.7"), Port: 80})
		h.dialContext = func(context.Context, string, string) (net.Conn, error) { return stub, nil }

		{
			_, _, err := h.dial.dialTarget(t.Context(), "tcp", "192.168.7.7:80")
			require.Error(t, err, "dialTarget accepted a LAN remote address")
		}
		assert.True(t, stub.isClosed(), "rejected connection was not closed")
	})
}

func TestNewUDPHandler(t *testing.T) {
	h := newUDPHandler(config.Timeouts{UDPIdle: 30 * time.Second, Base: 30 * time.Second}, nil, defaultOutboundDeps())
	require.NotNil(t, h, "newUDPHandler returned nil")
	assert.Equal(t, 30*time.Second, h.idleTimeout, "idleTimeout = %v, want 30s", h.idleTimeout)
	assert.Nil(t, h.nextProxy, "nextProxy should stay nil when none is configured")
}

// TestNewICMPHandler 只检查构造：所有 ICMP 拨号失败路径都走共享的 dialer
// （由 TestTCPHandlerDialTarget 覆盖），而真正进行 ICMP 交换需要原始套接字权限。
// 拨号超时通过 config.DialTimeout 派生，由 config.TestDialTimeout 固定。
func TestNewICMPHandler(t *testing.T) {
	h := newICMPHandler(config.Timeouts{Base: 30 * time.Second}, defaultOutboundDeps())
	require.NotNil(t, h, "newICMPHandler returned nil")
	assert.Nil(t, h.dial.nextProxy, "ICMP must not route through a next proxy")
	assert.Nil(t, h.dial.shouldProxy, "ICMP must not route through a next proxy")
}
