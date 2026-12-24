package connpool

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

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
	s.endLocally()
	s.cancel()

	err := <-readErr
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, transport.IsConnectionFailure(err))
	require.True(t, s.localEnded.Load(), "caller cancellation must end the stream locally")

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
