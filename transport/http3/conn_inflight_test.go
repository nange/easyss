package http3

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"

	qhttp3 "github.com/apernet/quic-go/http3"
	"github.com/stretchr/testify/require"
)

type gotConnRoundTripper struct {
	conn net.Conn
	body string
}

func (rt *gotConnRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if trace := httptrace.ContextClientTrace(req.Context()); trace != nil && trace.GotConn != nil {
		trace.GotConn(httptrace.GotConnInfo{Conn: rt.conn})
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(rt.body)),
		Request:    req,
	}, nil
}

type testRouteRoundTripper struct {
	old http.RoundTripper
	cur http.RoundTripper
}

func (rt *testRouteRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("X-Test-Current") == "1" {
		return rt.cur.RoundTrip(req)
	}
	return rt.old.RoundTrip(req)
}

// 旧连接必须按自己的在飞请求排空：只在新连接上保留长流时，旧连接的最后一个流
// 结束后仍要关闭它的 QUIC 连接、transport 与 socket，不能被 pool 级 inflight 拖住。
func TestOldH3ConnClosesAfterItsOwnStreamsDrain(t *testing.T) {
	addr := startLifecycleQUICServer(t)
	g := &lifecycleRecordingGen{}
	p := &quicPool{g: g, tr: &qhttp3.Transport{}}
	t.Cleanup(func() { _ = p.Close() })

	qt1, pc1, conn1 := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt1, pc1, conn1, nil))
	p.mu.Lock()
	m1 := p.connMgr
	p.mu.Unlock()
	require.NotNil(t, m1)

	qt2, pc2, conn2 := dialLifecycleQUIC(t, addr)
	p.rt = &testRouteRoundTripper{
		old: &gotConnRoundTripper{conn: &lifecycleAddrConn{local: conn1.LocalAddr()}, body: "old"},
		cur: &gotConnRoundTripper{conn: &lifecycleAddrConn{local: conn2.LocalAddr()}, body: "new"},
	}

	oldResp, err := p.RoundTrip(httptest.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil))
	require.NoError(t, err)
	require.Equal(t, int64(1), m1.inflight.Load())
	require.Equal(t, int64(1), p.inflight.Load())

	// 旧连接有流在飞时被同代新连接顶替：旧连接先留着承载旧流。
	require.True(t, p.install(qt2, pc2, conn2, nil))
	p.mu.Lock()
	m2 := p.connMgr
	p.mu.Unlock()
	require.NotNil(t, m2)
	if m1 == m2 {
		t.Fatal("installing m2 must replace the current connection identity")
	}
	require.Zero(t, pc1.closed.Load(), "old connection is still carrying its stream")

	newReq := httptest.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil)
	newReq.Header.Set("X-Test-Current", "1")
	newResp, err := p.RoundTrip(newReq)
	require.NoError(t, err)
	require.Equal(t, int64(1), m2.inflight.Load())
	require.Equal(t, int64(2), p.inflight.Load())

	// 旧连接自己的流结束：只关旧连接，当前新连接上的在飞流继续保留。
	require.NoError(t, oldResp.Body.Close())
	require.Zero(t, m1.inflight.Load())
	require.Eventually(t, func() bool {
		return pc1.closed.Load() > 0 && conn1.Context().Err() != nil
	}, 2*time.Second, 10*time.Millisecond)
	require.Zero(t, pc2.closed.Load(), "old connection draining must not close the current connection")
	require.NoError(t, conn2.Context().Err())
	require.Equal(t, int64(1), m2.inflight.Load())
	require.Equal(t, int64(1), p.inflight.Load())

	require.NoError(t, newResp.Body.Close())
	require.Zero(t, m2.inflight.Load())
	require.Zero(t, p.inflight.Load())
	require.Zero(t, pc2.closed.Load(), "the current connection of a live generation must stay open when idle")
}

func TestH3SameGenerationRedialIsExpected(t *testing.T) {
	require.True(t, (&quicPool{}).SameGenerationRedial())
}
