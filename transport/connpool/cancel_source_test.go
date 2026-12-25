package connpool

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

type ctxCancelBody struct {
	ctx     context.Context
	started chan struct{}
}

func (b *ctxCancelBody) Read([]byte) (int, error) {
	close(b.started)
	<-b.ctx.Done()
	return 0, context.Canceled
}

func (b *ctxCancelBody) Close() error { return nil }

// writeFailureStream 构造真实取消链路：done 用流内来源取消请求上下文，读端等上下文结束后
// 返回 context.Canceled，复现写端先因管道关闭失败唤醒读端的顺序。
func writeFailureStream(t *testing.T) (*poolStream, *Conn, *io.PipeReader, context.Context) {
	t.Helper()
	s, pr := newTestStream()
	s.respReady = nil
	s.evidence = &streamEvidence{}
	tok := NewConn(io.NopCloser(strings.NewReader("")))
	s.conn.Store(tok)
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.done = sync.OnceFunc(cancel)
	t.Cleanup(func() {
		cancel()
		_ = pr.Close()
		_ = tok.Close()
	})
	return s, tok, pr, ctx
}

// 令牌已经确认故障时，流内取消产生的 context.Canceled 只是收尾产物：原错误必须保留，
// 同时必须携带 ConnectionFailureError，不能让裸取消值盖掉所有者结论。
func TestConfirmedFailureWrapsContextCanceledAfterWriteError(t *testing.T) {
	t.Parallel()
	s, tok, pr, ctx := writeFailureStream(t)
	s.watchConn(tok)
	tok.SetActiveStreams(1)
	started := make(chan struct{})
	s.r = &ctxCancelBody{ctx: ctx, started: started}

	// 流内取消已发生，但连接所有者的结论尚未确认。
	require.NoError(t, pr.Close())
	_, err := s.Write([]byte("payload"))
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.False(t, transport.IsConnectionFailure(err))

	tok.ReportFailure(io.ErrUnexpectedEOF)
	_, err = s.Read(make([]byte, 8))
	require.ErrorIs(t, err, context.Canceled)
	require.True(t, transport.IsConnectionFailure(err), "read err = %T %v, want connection failure", err, err)
}

// 同一顺序的两个阶段：内部取消先到只允许返回原错误，但监听必须保留到所有者终态。
func TestInternalCancelPreservesWatchUntilVerdict(t *testing.T) {
	t.Parallel()
	s, tok, pr, ctx := writeFailureStream(t)
	s.watchConn(tok)
	tok.SetActiveStreams(1)
	failures := watchStreamFailure(s)
	started := make(chan struct{})
	s.r = &ctxCancelBody{ctx: ctx, started: started}

	readErr := make(chan error, 1)
	go func() {
		_, err := s.Read(make([]byte, 8))
		readErr <- err
	}()
	<-started
	require.NoError(t, pr.Close())
	writeErr := make(chan error, 1)
	go func() {
		_, err := s.Write([]byte("payload"))
		writeErr <- err
	}()

	err := <-writeErr
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.False(t, transport.IsConnectionFailure(err))
	err = <-readErr
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, transport.IsConnectionFailure(err))
	require.False(t, s.localEnded.Load(), "internal I/O cancellation must not end the evidence locally")
	require.True(t, s.retainFailure.Load(), "internal I/O cancellation must keep waiting for the owner verdict")

	tok.ReportFailure(io.ErrUnexpectedEOF)
	select {
	case cause := <-failures:
		require.True(t, transport.IsConnectionFailure(cause), "cause = %v, want connection failure", cause)
	case <-time.After(time.Second):
		require.FailNow(t, "connection verdict was lost after internal cancellation")
	}
	// 故障确认后的后续错误仍稳定携带结论。
	_, err = s.Write([]byte("again"))
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.True(t, transport.IsConnectionFailure(err), "later write err = %T %v, want connection failure", err, err)
}

// 调用方主动取消（父上下文/传输关闭）且所有者没有故障：本地立即收尾，不得等待或误报。
func TestCallerCancelBeforeVerdictEndsLocally(t *testing.T) {
	t.Parallel()
	s, tok, _, ctx := writeFailureStream(t)
	s.watchConn(tok)
	failures := watchStreamFailure(s)
	started := make(chan struct{})
	s.r = &ctxCancelBody{ctx: ctx, started: started}

	readErr := make(chan error, 1)
	go func() {
		_, err := s.Read(make([]byte, 8))
		readErr <- err
	}()
	<-started
	s.cancelFromExternal()

	err := <-readErr
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, transport.IsConnectionFailure(err))
	require.True(t, s.localEnded.Load(), "caller cancellation must end the stream locally")
	require.True(t, s.evidence.LocalEnded())

	tok.ReportFailure(errors.New("late failure after caller cancel"))
	select {
	case cause := <-failures:
		require.FailNowf(t, "caller cancellation must not be promoted to a path failure", "cause = %v", cause)
	default:
	}
}

// 调用方 Close 必须立即返回、解除阻塞读，且在没有所有者故障时不留下故障监听。
func TestCallerCloseBeforeVerdictEndsLocallyWithoutFailure(t *testing.T) {
	t.Parallel()
	s, tok, _, ctx := writeFailureStream(t)
	s.watchConn(tok)
	failures := watchStreamFailure(s)
	started := make(chan struct{})
	s.r = &ctxCancelBody{ctx: ctx, started: started}

	readErr := make(chan error, 1)
	go func() {
		_, err := s.Read(make([]byte, 8))
		readErr <- err
	}()
	<-started

	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(time.Second):
		require.FailNow(t, "Close did not return promptly")
	}
	err := <-readErr
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, transport.IsConnectionFailure(err))
	require.True(t, s.localEnded.Load())
	require.True(t, s.evidence.LocalEnded())
	requireWatchDone(t, s)

	tok.ReportFailure(errors.New("late failure after caller Close"))
	select {
	case cause := <-failures:
		require.FailNowf(t, "caller Close must not be promoted to a path failure", "cause = %v", cause)
	default:
	}
}

// 故障先确认、调用方后取消：后续错误仍携带已确认结论，即使 Close 已经执行。
func TestVerdictBeforeCallerCloseStillWrapsLaterErrors(t *testing.T) {
	t.Parallel()
	s, tok, pr, _ := writeFailureStream(t)
	s.watchConn(tok)
	failures := watchStreamFailure(s)
	tok.SetActiveStreams(1)

	tok.ReportFailure(errors.New("lost ping"))
	select {
	case cause := <-failures:
		require.True(t, transport.IsConnectionFailure(cause), "cause = %v, want connection failure", cause)
	case <-time.After(time.Second):
		require.FailNow(t, "confirmed failure was not delivered")
	}
	require.NoError(t, pr.Close())
	require.NoError(t, s.Close())
	require.False(t, s.localEnded.Load(), "Close after a confirmed failure must not establish a local conclusion")
	require.False(t, s.evidence.LocalEnded())

	_, err := s.Write([]byte("after verdict"))
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.True(t, transport.IsConnectionFailure(err), "write err = %T %v, want connection failure", err, err)
	_, err = s.Read(make([]byte, 8))
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.True(t, transport.IsConnectionFailure(err), "read err = %T %v, want connection failure", err, err)
}

// 首次取消来源一旦登记不再被后续收尾覆盖。
func TestCancelSourceKeepsFirstOrigin(t *testing.T) {
	t.Parallel()
	s, _ := newTerminalStream(t)
	s.cancel = func() {}

	s.cancelWithSource(cancelSourceExternal)
	s.cancelForTeardown()
	s.cancelFromExternal()
	require.Equal(t, cancelSourceExternal, cancelSource(s.cancelSource.Load()))
}

// 未归因错误后调用方 Close、令牌随后才确认故障：监听保留并送达通知，后续错误被包装。
func TestCallerCloseWhileAwaitingVerdictStillWrapsLaterFailure(t *testing.T) {
	t.Parallel()
	s, tok, pr, _ := writeFailureStream(t)
	s.watchConn(tok)
	failures := watchStreamFailure(s)
	tok.SetActiveStreams(1)

	require.False(t, transport.IsConnectionFailure(s.finishError(io.ErrClosedPipe)))
	require.NoError(t, pr.Close())
	require.NoError(t, s.Close())
	require.False(t, s.localEnded.Load())
	require.False(t, s.evidence.LocalEnded(), "Close while awaiting the verdict must retain protocol evidence")

	tok.ReportFailure(errors.New("lost ping"))
	select {
	case cause := <-failures:
		require.True(t, transport.IsConnectionFailure(cause), "cause = %v, want connection failure", cause)
	case <-time.After(time.Second):
		require.FailNow(t, "late connection-owner verdict was lost after stream Close")
	}
	_, err := s.Write([]byte("after close"))
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.True(t, transport.IsConnectionFailure(err), "write err = %T %v, want connection failure", err, err)
}

type cancelEvidencePool struct {
	conn    net.Conn
	tok     *Conn
	bodyErr bool
}

type cancelEvidenceBody struct {
	err error
}

func (b *cancelEvidenceBody) Read([]byte) (int, error) { return 0, b.err }
func (b *cancelEvidenceBody) Close() error             { return nil }

func (p *cancelEvidencePool) RoundTrip(req *http.Request) (*http.Response, error) {
	if trace := httptrace.ContextClientTrace(req.Context()); trace != nil && trace.GotConn != nil {
		trace.GotConn(httptrace.GotConnInfo{Conn: p.conn})
	}
	if p.bodyErr {
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     http.Header{"Content-Type": []string{"application/octet-stream"}},
			Body:       &cancelEvidenceBody{err: io.ErrUnexpectedEOF},
			Request:    req,
		}, nil
	}
	return nil, io.ErrUnexpectedEOF
}

func (p *cancelEvidencePool) RetireNewDials()            {}
func (p *cancelEvidencePool) SameGenerationRedial() bool { return false }
func (p *cancelEvidencePool) CloseIdleConnections()      {}
func (p *cancelEvidencePool) Close() error               { return nil }
func (p *cancelEvidencePool) ConnAlive() bool            { return false }
func (p *cancelEvidencePool) ResolveConn(net.Conn) *Conn { return p.tok }

type cancelEvidenceFactory struct {
	pool *cancelEvidencePool
}

func (f cancelEvidenceFactory) NewPool(Gen) Pool { return f.pool }

// 走生产 Open 注册的真实 AfterFunc：未归因错误后父上下文取消属于本地收尾，之后到达的
// 所有者故障不得再通知 failover 或包装错误，同时协议适配器看到的证据必须标记本地结束。
func TestParentContextCancelWhileAwaitingVerdictEndsLocally(t *testing.T) {
	t.Parallel()
	parentCtx, cancelParent := context.WithCancel(context.Background())
	defer cancelParent()
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	tok := NewConn(io.NopCloser(strings.NewReader("")))
	t.Cleanup(func() { _ = tok.Close() })
	pool := &cancelEvidencePool{conn: client, tok: tok}
	trAny, err := newH2(Config{
		ServerURL: "https://example.com",
		Factory:   cancelEvidenceFactory{pool: pool},
		Timeouts:  config.Timeouts{Base: time.Second}.Normalize(),
	})
	require.NoError(t, err)
	tr := trAny.(*poolTransport)
	t.Cleanup(func() { _ = tr.Close() })

	attempt, err := tr.Open(parentCtx, transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0c2FsdA",
		HighPriority: true,
	})
	require.NoError(t, err)
	s := attempt.(*poolStream)
	failures := watchStreamFailure(s)

	err = s.AwaitResponse(context.Background())
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.False(t, s.localEnded.Load())
	require.True(t, s.retainFailure.Load(), "unattributed error must retain the connection watch")
	require.NotNil(t, s.evidence)

	cancelParent()
	require.Eventually(t, func() bool { return s.localEnded.Load() }, time.Second, time.Millisecond,
		"parent context cancellation must end the await locally")
	require.True(t, s.evidence.LocalEnded(), "protocol RST cleanup after parent cancellation must be treated as local")

	tok.ReportFailure(errors.New("late failure after parent cancel"))
	select {
	case cause := <-failures:
		require.FailNowf(t, "parent cancellation must not be promoted to a path failure", "cause = %v", cause)
	default:
	}
	require.False(t, transport.IsConnectionFailure(s.finishError(io.ErrClosedPipe)))
}

// Read 返回未归因错误时 done 已释放槽位/租约，但等待结论期间的父上下文取消仍必须被
// 观察到并按本地收尾，迟到证据不得通知或改判。
func TestParentContextCancelAfterReadErrorEndsLocally(t *testing.T) {
	t.Parallel()
	parentCtx, cancelParent := context.WithCancel(context.Background())
	defer cancelParent()
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	tok := NewConn(io.NopCloser(strings.NewReader("")))
	t.Cleanup(func() { _ = tok.Close() })
	pool := &cancelEvidencePool{conn: client, tok: tok, bodyErr: true}
	trAny, err := newH2(Config{
		ServerURL: "https://example.com",
		Factory:   cancelEvidenceFactory{pool: pool},
		Timeouts:  config.Timeouts{Base: time.Second}.Normalize(),
	})
	require.NoError(t, err)
	tr := trAny.(*poolTransport)
	t.Cleanup(func() { _ = tr.Close() })

	attempt, err := tr.Open(parentCtx, transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0c2FsdA",
		HighPriority: true,
	})
	require.NoError(t, err)
	s := attempt.(*poolStream)
	failures := watchStreamFailure(s)

	_, err = s.Read(make([]byte, 8))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.False(t, s.localEnded.Load())
	require.True(t, s.retainFailure.Load())

	cancelParent()
	require.Eventually(t, func() bool { return s.localEnded.Load() }, time.Second, time.Millisecond,
		"parent context cancellation after Read error must end the await locally")
	require.True(t, s.evidence.LocalEnded())

	tok.ReportFailure(errors.New("late failure after parent cancel"))
	select {
	case cause := <-failures:
		require.FailNowf(t, "parent cancellation must not be promoted to a path failure", "cause = %v", cause)
	default:
	}
	require.False(t, transport.IsConnectionFailure(s.finishError(io.ErrClosedPipe)))
}

// 父上下文在 Open 注册 AfterFunc 前后已经取消：回调可能立即并发运行，停止函数的登记
// 必须与之同步，不能读写未初始化的普通字段或漏停已注册的 AfterFunc。
func TestParentContextAlreadyCanceledWhenOpenReturns(t *testing.T) {
	t.Parallel()
	parentCtx, cancelParent := context.WithCancel(context.Background())
	cancelParent()
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	tok := NewConn(io.NopCloser(strings.NewReader("")))
	t.Cleanup(func() { _ = tok.Close() })
	pool := &cancelEvidencePool{conn: client, tok: tok, bodyErr: true}
	trAny, err := newH2(Config{
		ServerURL: "https://example.com",
		Factory:   cancelEvidenceFactory{pool: pool},
		Timeouts:  config.Timeouts{Base: time.Second}.Normalize(),
	})
	require.NoError(t, err)
	tr := trAny.(*poolTransport)
	t.Cleanup(func() { _ = tr.Close() })

	attempt, err := tr.Open(parentCtx, transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0c2FsdA",
		HighPriority: true,
	})
	require.NoError(t, err)
	s := attempt.(*poolStream)
	require.Eventually(t, func() bool { return s.localEnded.Load() }, time.Second, time.Millisecond,
		"already-canceled parent context must end the stream locally")
	require.True(t, s.evidence.LocalEnded())
	require.NoError(t, s.Close())
}

// noteConn 写入令牌后、注册 watcher 前被 Close 抢先时，令牌已确认的故障必须补送，
// 不能因为 watchStop == nil 就把已确认故障当成“无订阅即本地先到”。
func TestCloseWithoutWatcherKeepsConfirmedFailure(t *testing.T) {
	t.Parallel()
	s, tok, _, _ := writeFailureStream(t)
	failures := watchStreamFailure(s)
	tok.ReportFailure(errors.New("lost ping"))

	require.NoError(t, s.Close())
	require.False(t, s.localEnded.Load(), "confirmed failure must win over Close without a registered watcher")
	require.False(t, s.evidence.LocalEnded())
	select {
	case cause := <-failures:
		require.True(t, transport.IsConnectionFailure(cause), "cause = %v, want connection failure", cause)
	default:
		require.FailNow(t, "confirmed failure was not delivered when Close ran before watch registration")
	}
	err := s.finishError(io.ErrClosedPipe)
	require.True(t, transport.IsConnectionFailure(err), "later err = %T %v, want connection failure", err, err)
}

// Close/父上下文取消与令牌故障并发时，退订是线性化点；没有 watcher 时以令牌故障是否
// 已确认为线性化点。要么故障先送达并保持非本地结论，要么本地结论先确立且之后不再
// 送达故障，不能两者都丢。
func TestLocalEndAndOwnerFailureLinearizeAtUnsubscribe(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		watch bool
		end   func(*poolStream)
	}{
		{name: "close", watch: true, end: func(s *poolStream) { _ = s.Close() }},
		{name: "parent_cancel", watch: true, end: func(s *poolStream) { s.cancelFromExternal() }},
		{name: "close_without_watcher", end: func(s *poolStream) { _ = s.Close() }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for i := range 3000 {
				pr, pw := io.Pipe()
				s := &poolStream{
					w:         pw,
					respReady: make(chan struct{}),
					cancel:    func() {},
					done:      sync.OnceFunc(func() {}),
					evidence:  &streamEvidence{},
				}
				tok := NewConn(io.NopCloser(strings.NewReader("")))
				s.conn.Store(tok)
				if tc.watch {
					s.watchConn(tok)
				}
				failures := watchStreamFailure(s)

				start := make(chan struct{})
				finished := make(chan struct{}, 2)
				go func() {
					<-start
					tc.end(s)
					finished <- struct{}{}
				}()
				go func() {
					<-start
					tok.ReportFailure(errors.New("lost ping"))
					finished <- struct{}{}
				}()
				close(start)
				<-finished
				<-finished

				delivered := false
				select {
				case cause := <-failures:
					delivered = true
					require.True(t, transport.IsConnectionFailure(cause), "iteration %d: cause = %v", i, cause)
				default:
				}
				local := s.localEnded.Load()
				require.NotEqual(t, delivered, local, "iteration %d: delivered=%v local=%v", i, delivered, local)
				require.Equal(t, delivered, !s.evidence.LocalEnded(), "iteration %d: delivered=%v evidence=%v", i, delivered, s.evidence.LocalEnded())
				_ = pr.Close()
				_ = tok.Close()
			}
		})
	}
}
