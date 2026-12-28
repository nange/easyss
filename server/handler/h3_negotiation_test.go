package handler

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/protocol"
	h3congestion "github.com/nange/easyss/v3/transport/http3/congestion"
)

type recordingNegotiator struct {
	bps   uint64
	calls int
}

func (n *recordingNegotiator) SetPeerBPS(bps uint64) {
	n.bps = bps
	n.calls++
}

func (n *recordingNegotiator) AdvertiseBPS() uint64 { return 0 }

// TestPreflightAppliesPeerRXOnlyAfterAuthentication 固定安全边界：只有首记录认证成功
// 后才把 x-es-rx 写进 QUIC 连接的发送目标；未认证请求改不动它。
func TestPreflightAppliesPeerRXOnlyAfterAuthentication(t *testing.T) {
	t.Parallel()

	masterKey := bytes.Repeat([]byte{0x42}, 32)
	h := mustNewProxyHandlerWithDeps(t, ProxyHandlerConfig{
		MasterKey:      masterKey,
		AllowedMethods: []string{protocol.MethodAES256GCM.String()},
		Timeouts:       config.NewTimeouts(5 * time.Second),
	}, newStubbedDeps())

	endpoint := config.EndpointTCP
	newBootstrap := func(key []byte) (string, []byte) {
		return buildBootstrapRecord(t, key, endpoint,
			protocol.ProtoTCP, protocol.MethodAES256GCM, "8.8.8.8:9")
	}
	preflight := func(saltB64 string, body []byte) (bool, *recordingNegotiator) {
		req := httptest.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
		req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/2.0", 2, 0
		req.Header.Set("x-es", saltB64)
		req.Header.Set(h3congestion.HeaderRX, "2500000")
		n := &recordingNegotiator{}
		req = req.WithContext(h3congestion.WithNegotiator(context.Background(), n))
		_, ok := h.preflight(httptest.NewRecorder(), req)
		return ok, n
	}

	saltB64, body := newBootstrap(masterKey)
	ok, n := preflight(saltB64, body)
	require.True(t, ok, "authenticated bootstrap must pass preflight")
	require.Equal(t, 1, n.calls)
	require.Equal(t, uint64(2_500_000), n.bps)

	wrongSalt, wrongBody := newBootstrap(bytes.Repeat([]byte{0x43}, 32))
	ok, n = preflight(wrongSalt, wrongBody)
	require.False(t, ok, "unauthenticated bootstrap must not reach the proxy path")
	require.Zero(t, n.calls, "unauthenticated request must not change the send target")
}
