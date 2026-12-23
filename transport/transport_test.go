package transport

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

type fakeAttempt struct {
	draining bool
	aborted  []AbortDisposition
	awaited  int
	alive    bool
	marked   int
}

func (*fakeAttempt) Read([]byte) (int, error)    { return 0, nil }
func (*fakeAttempt) Write(p []byte) (int, error) { return len(p), nil }
func (*fakeAttempt) CloseWrite() error           { return nil }
func (*fakeAttempt) Close() error                { return nil }
func (s *fakeAttempt) MarkBootstrapSent()        { s.marked++ }
func (s *fakeAttempt) AwaitResponse(context.Context) error {
	s.awaited++
	return context.DeadlineExceeded
}
func (s *fakeAttempt) ConnAlive(context.Context) (bool, bool) { return s.alive, true }
func (s *fakeAttempt) Draining() bool                         { return s.draining }
func (s *fakeAttempt) Abort(d AbortDisposition) bool {
	s.aborted = append(s.aborted, d)
	return true
}

// forwardingAttempt 嵌入 Attempt 后自动转发全部尝试能力，与生产包装层同一模式。
type forwardingAttempt struct {
	Attempt
}

var (
	_ Stream  = (*fakeAttempt)(nil)
	_ Attempt = (*fakeAttempt)(nil)
)

// 包装层嵌入内层 Attempt 后，未覆写的能力自动转发，不必逐个实现。
func TestEmbeddedAttemptForwardsCapabilities(t *testing.T) {
	inner := &fakeAttempt{draining: true, alive: true}
	var wrapper Attempt = &forwardingAttempt{Attempt: inner}
	require.True(t, wrapper.Draining(), "embedded attempt lost Draining")
	require.True(t, wrapper.Abort(AbortDead), "embedded attempt lost Abort")
	require.Equal(t, []AbortDisposition{AbortDead}, inner.aborted, "embedded attempt lost Abort disposition")
	wrapper.MarkBootstrapSent()
	require.Equal(t, 1, inner.marked, "embedded attempt lost MarkBootstrapSent")
	require.ErrorIs(t, wrapper.AwaitResponse(context.Background()), context.DeadlineExceeded, "embedded attempt lost AwaitResponse")
	alive, ok := wrapper.ConnAlive(context.Background())
	require.True(t, alive && ok, "embedded attempt lost ConnAlive: (%v,%v)", alive, ok)
	{
		n, err := wrapper.Write([]byte("x"))
		require.NoError(t, err)
		require.Equal(t, 1, n)
	}
}

func TestAbortDispositionsAreDistinct(t *testing.T) {
	require.NotEqual(t, AbortUnresponsive, AbortDead, "soft retire and hard invalidation must stay distinct")
}
