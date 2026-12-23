package connpool

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/require"
)

type localStopBody struct {
	started chan struct{}
	release chan struct{}
	err     error
	once    sync.Once
}

func (b *localStopBody) Read([]byte) (int, error) {
	close(b.started)
	<-b.release
	return 0, b.err
}

func (b *localStopBody) Close() error {
	b.unblock()
	return nil
}

func (b *localStopBody) unblock() {
	b.once.Do(func() { close(b.release) })
}

func newTerminalStream(t *testing.T) (*poolStream, *Conn) {
	t.Helper()
	s, pr := newTestStream()
	s.respReady = nil
	s.failureCh = make(chan struct{})
	s.watchDone = make(chan struct{})
	tok := NewConn(io.NopCloser(strings.NewReader("")))
	s.conn.Store(tok)
	t.Cleanup(func() {
		_ = pr.Close()
		_ = tok.Close()
	})
	return s, tok
}

func TestLocalCloseReadErrorIsNotConnectionFailure(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	body := &localStopBody{started: make(chan struct{}), release: make(chan struct{}), err: io.ErrClosedPipe}
	s.r = body

	readErr := make(chan error, 1)
	go func() {
		_, err := s.Read(make([]byte, 8))
		readErr <- err
	}()
	<-body.started
	require.NoError(t, tok.Close())
	require.NoError(t, s.Close())
	err := <-readErr
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.False(t, transport.IsConnectionFailure(err))
}

func TestLocalEndReadErrorIsNotConnectionFailure(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	_, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	body := &localStopBody{started: make(chan struct{}), release: make(chan struct{}), err: context.Canceled}
	s.r = body

	readErr := make(chan error, 1)
	go func() {
		_, err := s.Read(make([]byte, 8))
		readErr <- err
	}()
	<-body.started
	require.NoError(t, tok.Close())
	s.endLocally()
	cancel()
	body.unblock()

	err := <-readErr
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, transport.IsConnectionFailure(err))
}

func TestLocalCloseWriteErrorIsNotConnectionFailure(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	require.NoError(t, tok.Close())
	require.NoError(t, s.Close())

	_, err := s.Write([]byte("payload"))
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.False(t, transport.IsConnectionFailure(err))
}

// Read 正常 EOF 会结束尝试并取消请求体；同一流另一方向的写错误由这次本地收尾触发，
// 即使连接令牌已经关闭，也不能再被归因为连接故障。
func TestEOFDrivenCancelDoesNotReportConnectionFailure(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	_, cancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	s.cancel = cancel
	s.w = pw
	s.r = io.NopCloser(strings.NewReader(""))
	s.done = sync.OnceFunc(func() {
		cancel()
		_ = pr.Close()
	})
	t.Cleanup(func() { _ = pr.Close() })
	require.NoError(t, tok.Close())

	writeErr := make(chan error, 1)
	go func() {
		_, err := s.Write([]byte("payload"))
		writeErr <- err
	}()

	_, err := s.Read(make([]byte, 8))
	require.ErrorIs(t, err, io.EOF)
	err = <-writeErr
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.False(t, transport.IsConnectionFailure(err))
}

func TestClosedConnectionReadErrorIsConnectionFailure(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	body := &localStopBody{started: make(chan struct{}), release: make(chan struct{}), err: io.ErrUnexpectedEOF}
	body.unblock()
	s.r = body
	require.NoError(t, tok.Close())

	_, err := s.Read(make([]byte, 8))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.True(t, transport.IsConnectionFailure(err))
}

// h2 在 lost ping / 协议错误后会先唤醒流、再关闭连接；流先返回普通错误时，连接失效
// 通知仍必须在随后到达并触发一次显式连接故障事件。
func TestLateConnectionCloseSignalsFailure(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	go s.watchConnClosed(tok)
	body := &localStopBody{started: make(chan struct{}), release: make(chan struct{}), err: io.ErrUnexpectedEOF}
	body.unblock()
	s.r = body

	_, err := s.Read(make([]byte, 8))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.False(t, transport.IsConnectionFailure(err), "connection is not marked closed yet")

	require.NoError(t, tok.Close())
	select {
	case <-s.ConnectionFailure():
	case <-time.After(2 * time.Second):
		require.FailNow(t, "late connection close did not signal a connection failure")
	}
}

func TestLocalCloseSuppressesLateConnectionSignal(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	go s.watchConnClosed(tok)
	body := &localStopBody{started: make(chan struct{}), release: make(chan struct{}), err: io.ErrUnexpectedEOF}
	body.unblock()
	s.r = body

	_, err := s.Read(make([]byte, 8))
	require.False(t, transport.IsConnectionFailure(err))
	require.NoError(t, s.Close())
	require.NoError(t, tok.Close())
	select {
	case <-s.ConnectionFailure():
		require.FailNow(t, "a locally closed stream must not report a later connection close")
	case <-time.After(20 * time.Millisecond):
	}
}

// 服务端发完 END_STREAM 后关闭连接时，响应体 EOF 可能仍在缓冲 pipe 中；连接关闭本身
// 不能把尚未读完的流提前提升为连接故障。
func TestNormalEOFWithClosedConnectionDoesNotSignal(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	go s.watchConnClosed(tok)
	s.r = io.NopCloser(strings.NewReader(""))
	require.NoError(t, tok.Close())
	// 给订阅协程一个调度窗口，确保它先于 EOF 读取观察到“活跃流 + 连接关闭”。
	time.Sleep(20 * time.Millisecond)

	_, err := s.Read(make([]byte, 8))
	require.ErrorIs(t, err, io.EOF)
	select {
	case <-s.ConnectionFailure():
		require.FailNow(t, "a normal buffered EOF must not become a connection failure")
	default:
	}
}

// 代际变化本身不再产生连接故障证据：连接令牌仍存活时，普通 I/O 错误保持原样。
func TestOldGenerationWithoutClosedConnIsNotConnectionFailure(t *testing.T) {
	t.Parallel()
	s, _ := newTerminalStream(t)
	slot := slotWithGenFactory()
	oldGen := slot.generation()
	slot.gen.Store(slot.newGen())
	s.slot = slot
	s.gen.Store(oldGen)
	body := &localStopBody{started: make(chan struct{}), release: make(chan struct{}), err: io.ErrUnexpectedEOF}
	body.unblock()
	s.r = body

	_, err := s.Read(make([]byte, 8))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.False(t, transport.IsConnectionFailure(err))
}

func TestPoolRetiredErrorIsNotConnectionFailure(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	require.NoError(t, tok.Close())
	s.respErr = fmt.Errorf("%w: %w", transport.ErrPoolRetired, io.ErrClosedPipe)

	_, err := s.Read(make([]byte, 8))
	require.ErrorIs(t, err, transport.ErrPoolRetired)
	require.False(t, transport.IsConnectionFailure(err))
}
