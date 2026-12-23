package http2

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/connpool"
)

type h2OwnerConnKey struct{}

// h2OwnerServer 允许前两个非热身请求一直占住流；MaxConcurrentStreams=1 会迫使客户端
// 在同一代里拨出第二条连接，用来覆盖同代多连接的真实生命周期。
type h2OwnerServer struct {
	srv         *httptest.Server
	started     chan net.Conn
	release     chan struct{}
	releaseOnce sync.Once
	requests    atomic.Int32
	closedSet   sync.Map
}

func newH2OwnerServer(t *testing.T) *h2OwnerServer {
	t.Helper()
	s := &h2OwnerServer{
		started: make(chan net.Conn, 16),
		release: make(chan struct{}),
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r.Body, buf); err != nil {
			return
		}
		if s.requests.Add(1) == 1 {
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte("ok"))
			return
		}
		conn, _ := r.Context().Value(h2OwnerConnKey{}).(net.Conn)
		s.started <- conn
		select {
		case <-s.release:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte("ok"))
	}))
	srv.EnableHTTP2 = true
	srv.Config.Protocols = &http.Protocols{}
	srv.Config.Protocols.SetHTTP2(true)
	srv.Config.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: 1}
	srv.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, h2OwnerConnKey{}, c)
	}
	srv.Config.ConnState = func(c net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			s.closedSet.Store(c, struct{}{})
		}
	}
	srv.StartTLS()
	s.srv = srv
	t.Cleanup(func() {
		s.unblock()
		srv.Close()
	})
	return s
}

func (s *h2OwnerServer) unblock() {
	s.releaseOnce.Do(func() { close(s.release) })
}

func (s *h2OwnerServer) isClosed(c net.Conn) bool {
	_, ok := s.closedSet.Load(c)
	return ok
}

func (s *h2OwnerServer) waitConnClosed(t *testing.T, c net.Conn) {
	t.Helper()
	waitH2Owner(t, "server connection closed", func() bool { return s.isClosed(c) })
}

// capturePool 记录 Pool.Close 的调用次数，用来直接断言代际回收时机。
type capturePool struct {
	*netHTTPPool
	closes atomic.Int32
}

func (p *capturePool) Close() error {
	p.closes.Add(1)
	return p.netHTTPPool.Close()
}

// captureH2Factory 复用生产 h2 factory，同时记下每个池以便观察连接登记与关闭。
type captureH2Factory struct {
	inner *factory
	mu    sync.Mutex
	pools []*capturePool
}

func (f *captureH2Factory) NewPool(g connpool.Gen) connpool.Pool {
	p := &capturePool{netHTTPPool: f.inner.NewPool(g).(*netHTTPPool)}
	f.mu.Lock()
	f.pools = append(f.pools, p)
	f.mu.Unlock()
	return p
}

func (f *captureH2Factory) snapshot() []*capturePool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*capturePool(nil), f.pools...)
}

func (f *captureH2Factory) connCount() int {
	n := 0
	for _, p := range f.snapshot() {
		if p.gate == nil {
			continue
		}
		p.gate.mu.Lock()
		n += len(p.gate.conns)
		p.gate.mu.Unlock()
	}
	return n
}

// poolWithConns 返回当前登记了至少 n 条连接的代，用来确认两条流确实落在同一代。
func (f *captureH2Factory) poolWithConns(n int) *capturePool {
	for _, p := range f.snapshot() {
		if p.gate == nil {
			continue
		}
		p.gate.mu.Lock()
		got := len(p.gate.conns)
		p.gate.mu.Unlock()
		if got >= n {
			return p
		}
	}
	return nil
}

func newH2OwnerTransport(t *testing.T, serverURL string) (transport.Transport, *captureH2Factory) {
	t.Helper()
	timeouts := config.Timeouts{Base: 30 * time.Second}.Normalize()
	f := &captureH2Factory{inner: &factory{
		tlsCfg: &utls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 测试自签证书
			NextProtos:         config.NextProtos,
		},
		timeouts: timeouts,
		dial:     defaultDialContext,
	}}
	tr, err := connpool.NewH2(connpool.H2Config{
		Factory:         f,
		ServerURL:       serverURL,
		MaxSlotCount:    1,
		StreamThreshold: 1,
		Timeouts:        timeouts,
	})
	require.NoError(t, err, "NewH2")
	t.Cleanup(func() { _ = tr.Close() })
	return tr, f
}

func openOwnerH2Stream(t *testing.T, tr transport.Transport) transport.Attempt {
	t.Helper()
	for range 5 {
		stream, err := tr.Open(context.Background(), transport.OpenRequest{
			Endpoint:     config.EndpointTCP,
			Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
			HighPriority: true,
			Target:       "example.com:443",
		})
		require.NoError(t, err, "Open")
		if _, err := stream.Write([]byte("abcd")); err != nil {
			_ = stream.Close()
			// 与代理层一致：拨号/收尾登记阶段被退役代拒绝时换一条流重试，原请求未送达。
			if errors.Is(err, transport.ErrDialRetired) || errors.Is(err, transport.ErrPoolRetired) {
				continue
			}
			require.NoError(t, err, "Write")
		}
		return stream
	}
	require.FailNow(t, "stream never submitted after retired-generation retries")
	return nil
}

func openBlockedH2Stream(t *testing.T, tr transport.Transport, srv *h2OwnerServer) (transport.Attempt, net.Conn) {
	t.Helper()
	stream := openOwnerH2Stream(t, tr)
	select {
	case conn := <-srv.started:
		return stream, conn
	case <-time.After(5 * time.Second):
		require.FailNow(t, "blocked request never reached the server")
		return nil, nil
	}
}

func warmupH2OwnerTransport(t *testing.T, tr transport.Transport) {
	t.Helper()
	stream := openOwnerH2Stream(t, tr)
	_, _ = io.Copy(io.Discard, stream)
	_ = stream.Close()
}

func waitH2Owner(t *testing.T, what string, cond func() bool) {
	t.Helper()
	require.Eventuallyf(t, cond, 3*time.Second, 5*time.Millisecond, "timed out waiting for %s", what)
}

func awaitH2OwnerError(t *testing.T, stream transport.Attempt) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	{
		err := stream.AwaitResponse(ctx)
		require.Error(t, err, "AwaitResponse = nil after the current connection was closed, want error")
	}
}

type h2OwnerPair struct {
	srv     *h2OwnerServer
	tr      transport.Transport
	cf      *captureH2Factory
	first   transport.Attempt
	second  transport.Attempt
	conn1   net.Conn
	conn2   net.Conn
	oldPool *capturePool
}

// openH2OwnerPair 打开两条占住流的请求，并要求它们落在同一代的两条不同连接上。
// 拨号/收尾被退役代拒绝时引擎可能换代重试，因此失败时整体重试一轮，避免测试误判。
func openH2OwnerPair(t *testing.T) *h2OwnerPair {
	t.Helper()
	for range 4 {
		srv := newH2OwnerServer(t)
		tr, cf := newH2OwnerTransport(t, srv.srv.URL)
		warmupH2OwnerTransport(t, tr)
		first, conn1 := openBlockedH2Stream(t, tr, srv)
		second, conn2 := openBlockedH2Stream(t, tr, srv)
		if conn1 != conn2 {
			if oldPool := cf.poolWithConns(2); oldPool != nil {
				return &h2OwnerPair{srv: srv, tr: tr, cf: cf, first: first, second: second, conn1: conn1, conn2: conn2, oldPool: oldPool}
			}
		}
		_ = first.Close()
		_ = second.Close()
		_ = tr.Close()
		srv.unblock()
	}
	require.FailNow(t, "two streams never landed on two connections of the same generation")
	return nil
}

// 同代重拨出第二条连接后，当前连接自然关闭会退役这一代；旧代必须等最后一条流租约
// 结束才关闭仍承载在飞流的第一条连接，而不是等 IdleConnTimeout。
func TestH2RetiredGenerationClosesAfterLastLease(t *testing.T) {
	pair := openH2OwnerPair(t)
	// 第二条连接是这一代的当前身份：它关闭会触发 Gen.Retire 自然退役。
	_ = pair.conn2.Close()
	pair.srv.waitConnClosed(t, pair.conn2)
	awaitH2OwnerError(t, pair.second)
	waitH2Owner(t, "closed connection forgotten by the pool", func() bool { return pair.cf.connCount() == 1 })
	_ = pair.second.Close()
	// 即使引擎在换代后为失败流建立了替代连接，旧代仍被第一条流的租约保护。
	require.Never(t, func() bool {
		return pair.oldPool.closes.Load() != 0 || pair.srv.isClosed(pair.conn1)
	}, 30*time.Millisecond, 5*time.Millisecond,
		"old generation pool/connection closed while its stream lease was still active")
	{
		got := pair.oldPool.closes.Load()
		require.EqualValues(t, 0, got, "old generation pool closed %d times while its stream lease was still active", got)
	}
	require.False(t, pair.srv.isClosed(pair.conn1), "first connection closed while its stream lease was still active")
	// 第一流的租约仍持有旧代；关闭它之后旧池才关闭第一条连接。
	_ = pair.first.Close()
	waitH2Owner(t, "old generation pool closed after last lease", func() bool { return pair.oldPool.closes.Load() == 1 })
	pair.srv.waitConnClosed(t, pair.conn1)
}

// Transport.Close 必须同时强制关闭退役中且仍被租约引用的旧代和当前代，即使旧连接上
// 还有在飞流；随后流的收尾不得重复关闭池。
func TestH2TransportCloseClosesRetiredAndActiveConnections(t *testing.T) {
	pair := openH2OwnerPair(t)
	_ = pair.conn2.Close()
	pair.srv.waitConnClosed(t, pair.conn2)
	awaitH2OwnerError(t, pair.second)
	waitH2Owner(t, "current connection retired", func() bool { return pair.cf.connCount() == 1 })

	{
		err := pair.tr.Close()
		require.NoError(t, err, "Transport.Close")
	}
	pair.srv.waitConnClosed(t, pair.conn1)
	{
		got := pair.oldPool.closes.Load()
		require.EqualValues(t, 1, got, "retired leased pool closed %d times by Transport.Close, want 1", got)
	}
	_ = pair.first.Close()
	_ = pair.second.Close()
	{
		got := pair.oldPool.closes.Load()
		require.EqualValues(t, 1, got, "retired pool closed %d times after late stream cleanup, want 1", got)
	}
}

// 当前代仍有在飞流时 Transport.Close 也必须立即关闭底层 h2 连接。
func TestH2TransportCloseClosesActiveConnection(t *testing.T) {
	srv := newH2OwnerServer(t)
	tr, _ := newH2OwnerTransport(t, srv.srv.URL)
	warmupH2OwnerTransport(t, tr)
	stream, conn := openBlockedH2Stream(t, tr, srv)

	{
		err := tr.Close()
		require.NoError(t, err, "Transport.Close")
	}
	srv.waitConnClosed(t, conn)
	_ = stream.Close()
}

// Transport.Close 必须取消并等待仍在 TCP/TLS 拨号阶段的连接，不能先返回而把拨号
// goroutine 与 socket 留到拨号预算耗尽。
func TestH2TransportCloseCancelsInFlightDial(t *testing.T) {
	entered := make(chan struct{})
	exited := make(chan struct{})
	var once sync.Once
	timeouts := config.Timeouts{Base: 30 * time.Second}.Normalize()
	inner := &factory{
		tlsCfg: &utls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 测试自签证书
			NextProtos:         config.NextProtos,
		},
		timeouts: timeouts,
		dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			once.Do(func() { close(entered) })
			<-ctx.Done()
			close(exited)
			return nil, ctx.Err()
		},
	}
	tr, err := connpool.NewH2(connpool.H2Config{
		Factory:         &captureH2Factory{inner: inner},
		ServerURL:       "https://example.com",
		MaxSlotCount:    1,
		StreamThreshold: 1,
		Timeouts:        timeouts,
	})
	require.NoError(t, err, "NewH2")
	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
		HighPriority: true,
	})
	require.NoError(t, err, "Open")
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "dial never started")
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- tr.Close() }()
	select {
	case err := <-closeDone:
		require.NoError(t, err, "Transport.Close")
	case <-time.After(2 * time.Second):
		require.FailNow(t, "Transport.Close did not cancel the in-flight dial")
	}
	select {
	case <-exited:
	default:
		require.FailNow(t, "Transport.Close returned before the in-flight dial exited")
	}
	_ = stream.Close()
}

// RetireConn 只换代不关闭旧连接：旧代仍在飞的流必须收到完整响应，之后新流落到新代；
// 旧代在最后一个流租约结束后才关闭。
func TestH2RetireConnKeepsInflightStreamAndMovesNewStream(t *testing.T) {
	srv := newH2OwnerServer(t)
	tr, cf := newH2OwnerTransport(t, srv.srv.URL)
	warmupH2OwnerTransport(t, tr)
	first, conn1 := openBlockedH2Stream(t, tr, srv)
	oldPool := cf.poolWithConns(1)
	require.NotNil(t, oldPool, "blocked stream did not register a connection")
	require.True(t, first.Abort(transport.AbortUnresponsive), "RetireConn = false, want true")
	{
		got := oldPool.closes.Load()
		require.EqualValues(t, 0, got, "old pool closed %d times while the in-flight stream was still active, want 0", got)
	}
	require.False(t, srv.isClosed(conn1), "old connection closed while its stream was still active")

	srv.unblock()
	awaitCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	err := first.AwaitResponse(awaitCtx)
	cancel()
	require.NoError(t, err, "in-flight stream response after soft retire")
	body, err := io.ReadAll(first)
	require.NoError(t, err, "read in-flight stream body after soft retire")
	require.Equal(t, "ok", string(body), "in-flight stream body = %q, want %q", body, "ok")
	_ = first.Close()
	waitH2Owner(t, "old generation pool closed after its stream ended", func() bool { return oldPool.closes.Load() == 1 })

	fresh := openOwnerH2Stream(t, tr)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	err = fresh.AwaitResponse(ctx)
	cancel()
	require.NoError(t, err, "new stream response on replacement generation")
	{
		_, err := io.ReadAll(fresh)
		require.NoError(t, err, "new stream read")
	}
	_ = fresh.Close()
	waitH2Owner(t, "new stream used a replacement connection", func() bool { return cf.connCount() >= 1 })
}
