package connpool

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"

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

type failureClassifyingPool struct {
	stubPool
	fail bool
}

func (p *failureClassifyingPool) IsConnectionFailure(error) bool { return p.fail }

func TestConnectionFailureComesFromPoolClassifier(t *testing.T) {
	t.Parallel()
	s, _ := newTerminalStream(t)
	s.gen.Store(&slotTransport{pool: &failureClassifyingPool{fail: true}})
	body := &localStopBody{started: make(chan struct{}), release: make(chan struct{}), err: io.ErrUnexpectedEOF}
	body.unblock()
	s.r = body

	_, err := s.Read(make([]byte, 8))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.True(t, transport.IsConnectionFailure(err))
}

// 流级错误不会被后续正常关闭提升：连接令牌关闭不改变已返回错误的归因。
func TestStreamErrorIsNotPromotedByLaterConnClose(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	s.gen.Store(&slotTransport{pool: &failureClassifyingPool{}})
	body := &localStopBody{started: make(chan struct{}), release: make(chan struct{}), err: io.ErrUnexpectedEOF}
	body.unblock()
	s.r = body

	_, err := s.Read(make([]byte, 8))
	require.NoError(t, tok.Close())
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.False(t, transport.IsConnectionFailure(err))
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
