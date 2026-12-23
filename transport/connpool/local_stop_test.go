package connpool

import (
	"context"
	"io"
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

func newLocalStopStream(t *testing.T) (*poolStream, io.Closer) {
	t.Helper()
	s, pr := newTestStream()
	s.respReady = nil
	slot := slotWithGenFactory()
	oldGen := slot.generation()
	slot.gen.Store(slot.newGen())
	s.slot = slot
	s.gen.Store(oldGen)
	t.Cleanup(func() { _ = pr.Close() })
	return s, pr
}

func TestLocalCloseReadErrorIsNotConnRetired(t *testing.T) {
	t.Parallel()
	s, _ := newLocalStopStream(t)
	body := &localStopBody{started: make(chan struct{}), release: make(chan struct{}), err: io.ErrClosedPipe}
	s.r = body

	readErr := make(chan error, 1)
	go func() {
		_, err := s.Read(make([]byte, 8))
		readErr <- err
	}()
	<-body.started

	require.NoError(t, s.Close())
	err := <-readErr
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.NotErrorIs(t, err, transport.ErrConnRetired)
}

func TestCallerCancelReadErrorIsNotConnRetired(t *testing.T) {
	t.Parallel()
	s, _ := newLocalStopStream(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s.parentCtx = ctx
	body := &localStopBody{started: make(chan struct{}), release: make(chan struct{}), err: context.Canceled}
	s.r = body

	readErr := make(chan error, 1)
	go func() {
		_, err := s.Read(make([]byte, 8))
		readErr <- err
	}()
	<-body.started
	cancel()
	body.unblock()

	err := <-readErr
	require.ErrorIs(t, err, context.Canceled)
	require.NotErrorIs(t, err, transport.ErrConnRetired)
}

func TestLocalCancelRespErrIsNotConnRetired(t *testing.T) {
	t.Parallel()
	s, _ := newLocalStopStream(t)
	ctx, cancel := context.WithCancel(context.Background())
	s.parentCtx = ctx
	s.respErr = io.ErrUnexpectedEOF
	cancel()

	_, err := s.Read(make([]byte, 8))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.NotErrorIs(t, err, transport.ErrConnRetired)
}

func TestLocalCloseWriteErrorIsNotConnRetired(t *testing.T) {
	t.Parallel()
	s, _ := newLocalStopStream(t)
	require.NoError(t, s.Close())

	_, err := s.Write([]byte("payload"))
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.NotErrorIs(t, err, transport.ErrConnRetired)
}

func TestLocalCancelRoundTripErrIsNotConnRetired(t *testing.T) {
	t.Parallel()
	s, _ := newLocalStopStream(t)
	ctx, cancel := context.WithCancel(context.Background())
	s.parentCtx = ctx
	s.rtErr = io.ErrUnexpectedEOF
	cancel()

	err := s.roundTripErr()
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.NotErrorIs(t, err, transport.ErrConnRetired)
}

func TestOldGenerationReadErrorStillReportsConnRetired(t *testing.T) {
	t.Parallel()
	s, _ := newLocalStopStream(t)
	body := &localStopBody{started: make(chan struct{}), release: make(chan struct{}), err: io.ErrUnexpectedEOF}
	body.unblock()
	s.r = body

	_, err := s.Read(make([]byte, 8))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.ErrorIs(t, err, transport.ErrConnRetired)
}
