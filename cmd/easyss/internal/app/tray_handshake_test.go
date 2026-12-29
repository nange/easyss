//go:build !headless

package app

import (
	"testing"

	"github.com/nange/easyss/v3/client/proxy"
	"github.com/stretchr/testify/require"
)

// TestFriendlyHandshakeRejectCoversKinds 固定每种可识别的拒绝原因都有自己的可操作
// 提示：托盘通知是用户唯一能看到的排查方向，退化成同一句兜底等于没有提示。
func TestFriendlyHandshakeRejectCoversKinds(t *testing.T) {
	kinds := []proxy.HandshakeRejectKind{
		proxy.RejectNotTunnel,
		proxy.RejectNotFound,
		proxy.RejectMethodNotAllowed,
		proxy.RejectRateLimited,
		proxy.RejectTimeout,
		proxy.RejectBadRequest,
		proxy.RejectServerError,
	}

	seen := make(map[string]proxy.HandshakeRejectKind, len(kinds))
	for _, kind := range kinds {
		msg := friendlyHandshakeReject(kind)
		require.NotEmpty(t, msg, "%s: empty message", kind)
		prev, ok := seen[msg]
		require.False(t, ok, "%s and %s share the same message", prev, kind)
		seen[msg] = kind
	}

	fallback := friendlyHandshakeReject(proxy.HandshakeRejectKind("unknown"))
	require.NotEmpty(t, fallback, "fallback message = %q, want it to point at the password", fallback)
	require.Contains(t, fallback, "口令", "fallback message = %q, want it to point at the password", fallback)
	_, ok := seen[fallback]
	require.False(t, ok, "an unknown kind must not reuse a known kind's message")

	notFound := friendlyHandshakeReject(proxy.RejectNotFound)
	require.Contains(t, notFound, "404", "404 message = %q, want the observed status", notFound)
	require.Contains(t, notFound, "口令", "404 message = %q, want the password as a possible cause", notFound)
	require.Contains(t, notFound, "版本", "404 message = %q, want the version as a possible cause", notFound)
}
