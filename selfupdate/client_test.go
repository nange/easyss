package selfupdate

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestNewClientBoundsIdleConnections 固定连接池上限：托盘每次检查都新建一个 Client，
// 本地 HTTP 代理侧没有 IdleTimeout，缺了 IdleConnTimeout，每条 keep-alive 连接都会
// 永久占住一条隧道流与两个 goroutine。
func TestNewClientBoundsIdleConnections(t *testing.T) {
	c := NewClient(8080)
	t.Cleanup(c.Close)

	require.NotNil(t, c.proxy, "expected the proxy client to be configured")
	require.NotNil(t, c.direct, "expected the direct client to be configured")

	for name, hc := range map[string]*http.Client{"proxy": c.proxy, "direct": c.direct} {
		tr, ok := hc.Transport.(*http.Transport)
		require.True(t, ok, "%s client: unexpected transport type %T", name, hc.Transport)
		require.Positive(t, tr.IdleConnTimeout, "%s transport has no IdleConnTimeout: idle connections would never be reaped", name)
	}
}

// TestClientCloseIsRepeatable 固定 Close 的可重复调用：检查路径会 defer 它，
// 而调用方也可能再关一次。
func TestClientCloseIsRepeatable(t *testing.T) {
	c := NewClient(8080)
	c.Close()
	c.Close()

	// 未配置本地代理端口时只有直连客户端，同样必须可以关闭。
	directOnly := NewClient(0)
	require.Nil(t, directOnly.proxy, "expected no proxy client when localHTTPPort <= 0")
	directOnly.Close()
	directOnly.Close()

	var nilClient *Client
	nilClient.Close() // 不得 panic
}
