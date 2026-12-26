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
	"github.com/nange/easyss/v3/transport/internal/lifecycle"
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
		return p.connMgr == nil && len(p.conns) == 0
	}, 2*time.Second, 10*time.Millisecond)
	_, _, _, advances := g.snapshot()
	require.Positive(t, advances, "current connection close must retire its generation token")
	require.Positive(t, pc.closed.Load())
	require.Eventually(t, func() bool { return conn.Context().Err() != nil }, 2*time.Second, 10*time.Millisecond)
}

// Pool.Close 自己会把连接置为 Closed 终态；随后 watcher 的 finishConn 早退也必须结束令牌，
// 否则订阅者永远等不到终态。
func TestPoolCloseFinishesConnectionTokens(t *testing.T) {
	addr := startLifecycleQUICServer(t)
	g := &lifecycleRecordingGen{}
	p := &quicPool{g: g, tr: &qhttp3.Transport{}}
	qt, pc, conn := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt, pc, conn, nil))
	p.mu.Lock()
	tok := p.connMgr.tok
	p.mu.Unlock()
	require.NotNil(t, tok)

	require.NoError(t, p.Close())
	require.True(t, tok.Ended(), "pool Close must finish every connection token")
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
	require.Equal(t, lifecycle.ConnOpen, m.lc.Phase())
	require.False(t, m.draining, "an active connection must not be draining")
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

// 旧连接结束不能因为 connMgr 暂时为空就把整个池置为 retired：当前连接可能只是被
// 驱逐成 draining、仍有长流，槽位代际也仍指向这个池。
func TestOldConnFinishDoesNotRetirePoolWhileCurrentDraining(t *testing.T) {
	addr := startLifecycleQUICServer(t)
	g := &lifecycleRecordingGen{}
	p := &quicPool{g: g, tr: &qhttp3.Transport{}}
	t.Cleanup(func() { _ = p.Close() })

	qt1, pc1, conn1 := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt1, pc1, conn1, nil))
	p.mu.Lock()
	m1 := p.connMgr
	m1.inflight.Store(1)
	p.mu.Unlock()
	qt2, pc2, conn2 := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt2, pc2, conn2, nil))
	p.mu.Lock()
	m2 := p.connMgr
	m2.inflight.Store(1)
	p.mu.Unlock()

	p.evictConn(m2)
	p.mu.Lock()
	require.Nil(t, p.connMgr)
	require.Equal(t, lifecycle.ConnOpen, m2.lc.Phase())
	require.True(t, m2.draining, "evicted connection with inflight work must be draining")
	p.mu.Unlock()

	p.finishConn(m1)
	p.mu.Lock()
	require.False(t, p.retired, "finishing an old conn must not retire a pool whose current conn is draining")
	require.Equal(t, lifecycle.ConnOpen, m2.lc.Phase())
	require.True(t, m2.draining)
	p.mu.Unlock()

	p.rt = &stubRoundTripper{err: errors.New("stub")}
	_, err := p.RoundTrip(httptest.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil))
	require.NotErrorIs(t, err, errH3PoolRetired, "new request must not hit ErrPoolRetired on the still-current generation")
	require.Positive(t, pc1.closed.Load())
}

// 重试请求从上游 GetConn 选中当前连接后、GotConn 前尚未绑定任何 m.inflight；另一个
// 请求触发驱逐时，selecting 引用必须保护这条连接，直到重试请求完成绑定。
func TestRetrySelectionProtectsChosenConn(t *testing.T) {
	addr := startLifecycleQUICServer(t)
	p := &quicPool{g: &lifecycleRecordingGen{}, tr: &qhttp3.Transport{}}
	t.Cleanup(func() { _ = p.Close() })
	qt, pc, conn := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt, pc, conn, nil))
	p.mu.Lock()
	m := p.connMgr
	p.mu.Unlock()

	tracker := &requestConnTracker{pool: p}
	tracker.getConn("example.com:443")
	p.mu.Lock()
	require.Equal(t, 1, p.selecting)
	p.mu.Unlock()

	p.evictConn(m)
	p.mu.Lock()
	require.Equal(t, lifecycle.ConnOpen, m.lc.Phase())
	require.True(t, m.draining)
	p.mu.Unlock()
	require.Zero(t, pc.closed.Load(), "a selected retry connection was closed before GotConn")

	tracker.gotConn(httptrace.GotConnInfo{Conn: &lifecycleAddrConn{local: conn.LocalAddr()}})
	p.mu.Lock()
	require.Zero(t, p.selecting)
	require.Equal(t, int64(1), m.inflight.Load())
	p.mu.Unlock()
	require.Zero(t, pc.closed.Load())

	tracker.release()
	require.Eventually(t, func() bool { return pc.closed.Load() > 0 }, 2*time.Second, 10*time.Millisecond)
}

// AfterFunc 的 release 可能先于 RoundTrip 主路径清空引用；主路径随后仍要能驱逐上游
// 已经 removeClient 的连接，否则会留下 active 的孤儿连接。
func TestEvictAfterCancelReleaseStillEvicts(t *testing.T) {
	addr := startLifecycleQUICServer(t)
	p := &quicPool{g: &lifecycleRecordingGen{}, tr: &qhttp3.Transport{}}
	t.Cleanup(func() { _ = p.Close() })
	qt, pc, conn := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt, pc, conn, nil))

	tracker := &requestConnTracker{pool: p}
	tracker.getConn("example.com:443")
	tracker.gotConn(httptrace.GotConnInfo{Conn: &lifecycleAddrConn{local: conn.LocalAddr()}})
	tracker.release()
	require.True(t, tracker.released)

	tracker.evictIfSingleAttempt(errors.New("stream reset before response"))
	require.Eventually(t, func() bool { return pc.closed.Load() > 0 }, 2*time.Second, 10*time.Millisecond)
	p.mu.Lock()
	require.Nil(t, p.connMgr)
	p.mu.Unlock()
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
		return len(p.conns) == 0
	}, 2*time.Second, 10*time.Millisecond)
	p.mu.Lock()
	require.False(t, p.retired, "adapter must leave retirement to the slot owner")
	p.mu.Unlock()
	p.RetireNewDials()
	p.mu.Lock()
	require.True(t, p.retired)
	p.mu.Unlock()
	require.Positive(t, pc.closed.Load())
}
