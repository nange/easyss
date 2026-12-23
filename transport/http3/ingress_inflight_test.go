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

type blockingGotConnRoundTripper struct {
	conn    net.Conn
	entered chan struct{}
	release chan struct{}
	body    string
	err     error
}

func (rt *blockingGotConnRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	close(rt.entered)
	<-rt.release
	if rt.conn != nil {
		if trace := httptrace.ContextClientTrace(req.Context()); trace != nil && trace.GotConn != nil {
			trace.GotConn(httptrace.GotConnInfo{Conn: rt.conn})
		}
	}
	if rt.err != nil {
		return nil, rt.err
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(rt.body)),
		Request:    req,
	}, nil
}

type gotConnRetryRoundTripper struct {
	conns []net.Conn
}

func (rt *gotConnRetryRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	trace := httptrace.ContextClientTrace(req.Context())
	for _, c := range rt.conns {
		if trace != nil && trace.GotConn != nil {
			trace.GotConn(httptrace.GotConnInfo{Conn: c})
		}
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("payload")),
		Request:    req,
	}, nil
}

// 请求已进入 rt.RoundTrip、但 quic-go 尚未触发 GotConn 时，同代新连接安装不能把它
// 已选中的旧连接回收；绑定后才由旧连接自己的在飞数保护。
func TestH3ReplacementBeforeGotConnKeepsSelectedConn(t *testing.T) {
	addr := startLifecycleQUICServer(t)
	p := &quicPool{g: &lifecycleRecordingGen{}, tr: &qhttp3.Transport{}}
	t.Cleanup(func() { _ = p.Close() })

	qt1, pc1, conn1 := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt1, pc1, conn1, nil))
	p.mu.Lock()
	m1 := p.connMgr
	p.mu.Unlock()

	entered := make(chan struct{})
	release := make(chan struct{})
	p.rt = &blockingGotConnRoundTripper{
		conn:    &lifecycleAddrConn{local: conn1.LocalAddr()},
		entered: entered,
		release: release,
		body:    "selected",
	}
	type roundTripResult struct {
		resp *http.Response
		err  error
	}
	done := make(chan roundTripResult, 1)
	go func() {
		resp, err := p.RoundTrip(httptest.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil))
		done <- roundTripResult{resp: resp, err: err}
	}()
	<-entered
	p.mu.Lock()
	require.Equal(t, 1, p.unbound)
	p.mu.Unlock()

	qt2, pc2, conn2 := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt2, pc2, conn2, nil))
	p.mu.Lock()
	m2 := p.connMgr
	p.mu.Unlock()
	require.NotSame(t, m1, m2)
	require.Zero(t, pc1.closed.Load(), "replacement must not drain a conn that may already be selected")
	require.NoError(t, conn1.Context().Err())

	close(release)
	got := <-done
	require.NoError(t, got.err)
	require.NotNil(t, got.resp)
	require.Equal(t, int64(1), m1.inflight.Load())
	require.Zero(t, m2.inflight.Load())
	p.mu.Lock()
	require.Zero(t, p.unbound)
	p.mu.Unlock()

	require.NoError(t, got.resp.Body.Close())
	require.Eventually(t, func() bool {
		return pc1.closed.Load() > 0 && conn1.Context().Err() != nil
	}, 2*time.Second, 10*time.Millisecond)
	require.Zero(t, pc2.closed.Load(), "the current connection must remain open")
	require.NoError(t, conn2.Context().Err())
	require.Eventually(t, func() bool {
		return p.inflight.Load() == 0 && p.dialWait.Load() == 0
	}, 2*time.Second, 10*time.Millisecond)
}

// 未触发 GotConn 就返回错误的请求也必须归还池级引用；已退役的池在引用归零后回收连接。
func TestH3UnboundRequestReleasesAndDrainsAfterRetire(t *testing.T) {
	addr := startLifecycleQUICServer(t)
	p := &quicPool{g: &lifecycleRecordingGen{}, tr: &qhttp3.Transport{}}
	t.Cleanup(func() { _ = p.Close() })

	qt, pc, conn := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt, pc, conn, nil))
	p.mu.Lock()
	m := p.connMgr
	p.mu.Unlock()
	entered := make(chan struct{})
	release := make(chan struct{})
	p.rt = &blockingGotConnRoundTripper{
		entered: entered,
		release: release,
		err:     io.ErrUnexpectedEOF,
	}
	done := make(chan error, 1)
	go func() {
		_, err := p.RoundTrip(httptest.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil))
		done <- err
	}()
	<-entered

	p.RetireNewDials()
	require.Zero(t, pc.closed.Load(), "the admitted request still needs its connection")
	close(release)
	require.ErrorIs(t, <-done, io.ErrUnexpectedEOF)
	require.Eventually(t, func() bool {
		return pc.closed.Load() > 0 && conn.Context().Err() != nil
	}, 2*time.Second, 10*time.Millisecond)
	require.Zero(t, m.inflight.Load())
	p.mu.Lock()
	require.Zero(t, p.unbound)
	p.mu.Unlock()
	require.Zero(t, p.inflight.Load())
}

// 一次 RoundTrip 内 GotConn 先后指向两条连接时，引用必须原子地旧→新转移，旧连接可回收。
func TestH3GotConnRetryTransfersInflightReference(t *testing.T) {
	addr := startLifecycleQUICServer(t)
	p := &quicPool{g: &lifecycleRecordingGen{}, tr: &qhttp3.Transport{}}
	t.Cleanup(func() { _ = p.Close() })

	qt1, pc1, conn1 := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt1, pc1, conn1, nil))
	p.mu.Lock()
	m1 := p.connMgr
	p.mu.Unlock()
	qt2, pc2, conn2 := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt2, pc2, conn2, nil))
	p.mu.Lock()
	m2 := p.connMgr
	p.mu.Unlock()
	require.NotSame(t, m1, m2)

	p.rt = &gotConnRetryRoundTripper{conns: []net.Conn{
		&lifecycleAddrConn{local: conn1.LocalAddr()},
		&lifecycleAddrConn{local: conn2.LocalAddr()},
	}}
	resp, err := p.RoundTrip(httptest.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil))
	require.NoError(t, err)
	require.Zero(t, m1.inflight.Load(), "the old conn reference must move to the retry conn")
	require.Equal(t, int64(1), m2.inflight.Load())
	p.mu.Lock()
	require.Zero(t, p.unbound)
	p.mu.Unlock()
	require.Eventually(t, func() bool {
		return pc1.closed.Load() > 0 && conn1.Context().Err() != nil
	}, 2*time.Second, 10*time.Millisecond)
	require.Zero(t, pc2.closed.Load(), "the retry conn is still carrying the response body")

	require.NoError(t, resp.Body.Close())
	require.Zero(t, m2.inflight.Load())
	require.Zero(t, pc2.closed.Load(), "the live generation keeps its current conn open")
	require.Eventually(t, func() bool {
		return p.inflight.Load() == 0 && p.dialWait.Load() == 0
	}, 2*time.Second, 10*time.Millisecond)
}
