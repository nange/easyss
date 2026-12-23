package http3

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"sync"
	"testing"
	"time"

	qhttp3 "github.com/apernet/quic-go/http3"
	"github.com/nange/easyss/v3/transport/connpool"
	"github.com/stretchr/testify/require"
)

// 上游在首次请求出错时会移除 client。适配器必须显式驱逐实际绑定的连接，
// 不能把它继续当作 connMgr 留到下一次 install。
func TestUpstreamErrorEvictsSingleAttemptConn(t *testing.T) {
	addr := startLifecycleQUICServer(t)
	g := &lifecycleRecordingGen{}
	p := &quicPool{g: g, tr: &qhttp3.Transport{}}
	t.Cleanup(func() { _ = p.Close() })

	qt, pc, conn := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt, pc, conn, nil))
	release := make(chan struct{})
	close(release)
	p.rt = &blockingGotConnRoundTripper{
		conn:    &lifecycleAddrConn{local: conn.LocalAddr()},
		entered: make(chan struct{}),
		release: release,
		err:     errors.New("stream reset before response"),
	}

	_, err := p.RoundTrip(httptest.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil))
	require.Error(t, err)
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.connMgr == nil && len(p.conns) == 0 && p.retired
	}, 2*time.Second, 10*time.Millisecond)
	require.Positive(t, pc.closed.Load())
	require.Eventually(t, func() bool { return conn.Context().Err() != nil }, 2*time.Second, 10*time.Millisecond)
}

type tracedErrorRoundTripper struct {
	conn     net.Conn
	attempts int
	err      error
}

func (rt *tracedErrorRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	trace := httptrace.ContextClientTrace(req.Context())
	for range rt.attempts {
		if trace != nil && trace.GetConn != nil {
			trace.GetConn("example.com:443")
		}
	}
	if trace != nil && trace.GotConn != nil {
		trace.GotConn(httptrace.GotConnInfo{Conn: rt.conn})
	}
	return nil, rt.err
}

// 纯取消错误且上游没有重试时，不能把仍健康的当前连接驱逐掉。
func TestCancelWithoutUpstreamRetryKeepsConn(t *testing.T) {
	addr := startLifecycleQUICServer(t)
	p := &quicPool{g: &lifecycleRecordingGen{}, tr: &qhttp3.Transport{}}
	t.Cleanup(func() { _ = p.Close() })
	qt, pc, conn := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt, pc, conn, nil))
	p.mu.Lock()
	m := p.connMgr
	p.mu.Unlock()
	p.rt = &tracedErrorRoundTripper{
		conn:     &lifecycleAddrConn{local: conn.LocalAddr()},
		attempts: 1,
		err:      context.Canceled,
	}

	_, err := p.RoundTrip(httptest.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil))
	require.ErrorIs(t, err, context.Canceled)
	p.mu.Lock()
	require.Same(t, m, p.connMgr)
	require.Equal(t, connActive, m.state)
	p.mu.Unlock()
	require.Zero(t, pc.closed.Load())
}

// 上游已经进入重试后再因取消返回，第一次连接已被 removeClient，必须驱逐而不能留成孤儿。
func TestRetryThenCancelStillEvictsRemovedConn(t *testing.T) {
	addr := startLifecycleQUICServer(t)
	p := &quicPool{g: &lifecycleRecordingGen{}, tr: &qhttp3.Transport{}}
	t.Cleanup(func() { _ = p.Close() })
	qt, pc, conn := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt, pc, conn, nil))
	p.rt = &tracedErrorRoundTripper{
		conn:     &lifecycleAddrConn{local: conn.LocalAddr()},
		attempts: 2,
		err:      context.Canceled,
	}

	_, err := p.RoundTrip(httptest.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil))
	require.ErrorIs(t, err, context.Canceled)
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.connMgr == nil && len(p.conns) == 0
	}, 2*time.Second, 10*time.Millisecond)
	require.Positive(t, pc.closed.Load())
}

type blockingRetireGen struct {
	lifecycleRecordingGen
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (g *blockingRetireGen) Retire(expect *connpool.Conn) {
	g.once.Do(func() { close(g.entered) })
	<-g.release
	g.lifecycleRecordingGen.Retire(expect)
}

// 连接结束的窗口里不能先把池置为 retired：槽位代际尚未切换时，新请求必须还能进入
// 旧池完成同代重拨/报错，而不是反复拿到会命中同一旧代的 ErrPoolRetired。
func TestConnEndedDoesNotRetirePoolBeforeGenRetire(t *testing.T) {
	addr := startLifecycleQUICServer(t)
	g := &blockingRetireGen{entered: make(chan struct{}), release: make(chan struct{})}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(g.release) }) }
	t.Cleanup(release)

	p := &quicPool{g: g, tr: &qhttp3.Transport{}}
	t.Cleanup(func() { _ = p.Close() })
	qt, pc, conn := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt, pc, conn, nil))

	require.NoError(t, conn.CloseWithError(0, ""))
	select {
	case <-g.entered:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "Gen.Retire was not called after the connection ended")
	}

	p.mu.Lock()
	require.False(t, p.retired, "pool was marked retired before slot generation changed")
	require.Nil(t, p.connMgr)
	p.mu.Unlock()

	release()
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.retired && len(p.conns) == 0
	}, 2*time.Second, 10*time.Millisecond)
	require.Positive(t, pc.closed.Load())
}
