package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/failover"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 不再重试的非中性首写失败仍软退役本流所用的连接，但绝不重放请求。
func TestOpen_UnretriedWriteFailureStillRetiresConnection(t *testing.T) {
	sentinel := errors.New("connection reset by peer")
	for _, tc := range []struct {
		name           string
		attempts       []*mockAttempt
		wantOpen       int
		wantIs         error
		wantClosedPipe bool
	}{
		{
			name: "last attempt closed pipe",
			attempts: []*mockAttempt{
				{writeErr: io.ErrClosedPipe},
				{writeErr: io.ErrClosedPipe},
				{writeErr: io.ErrClosedPipe},
			},
			wantOpen:       bootstrapMaxAttempts,
			wantIs:         io.ErrClosedPipe,
			wantClosedPipe: true,
		},
		{
			name:     "first attempt bare EOF",
			attempts: []*mockAttempt{{writeErr: io.EOF}},
			wantOpen: 1, wantIs: io.EOF,
		},
		{
			name:     "first attempt partial write EOF",
			attempts: []*mockAttempt{{writeErr: io.EOF, writeN: 12}},
			wantOpen: 1, wantIs: io.EOF,
		},
		{
			name:     "first attempt non-closed-pipe write failure",
			attempts: []*mockAttempt{{writeErr: sentinel}},
			wantOpen: 1, wantIs: sentinel,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempts := make([]transport.Attempt, len(tc.attempts))
			for i, att := range tc.attempts {
				attempts[i] = att
			}
			tr := &mockTransport{attempts: attempts}
			o := newTestOpener(tr)

			_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
			require.Error(t, err, "Open error = nil, want the write failure")
			require.ErrorIs(t, err, tc.wantIs, "error = %v, want %v preserved", err, tc.wantIs)
			require.Equal(t, tc.wantClosedPipe, errors.Is(err, io.ErrClosedPipe), "errors.Is(err, ClosedPipe) = %v, want %v (err=%v)", errors.Is(err, io.ErrClosedPipe), tc.wantClosedPipe, err)
			assert.Equal(t, tc.wantOpen, tr.openCalls(), "Open calls = %d, want %d", tr.openCalls(), tc.wantOpen)
			assert.Equal(t, 0, tr.closeIdleCalls(), "CloseIdle calls = %d, want 0 (soft retire handled the connection)", tr.closeIdleCalls())
			for i, attempt := range tc.attempts {
				assert.Equal(t, 1, attempt.retireCount(), "attempt %d retires = %d, want 1", i+1, attempt.retireCount())
				assertAborts(t, attempt, 1, 0)
				_, _, invalidates, closes := attempt.counters()
				assert.False(t, invalidates != 0 || closes != 1, "attempt %d: invalidates=%d closes=%d, want 0/1", i+1, invalidates, closes)
			}
		})
	}
}

func TestOpen_UnretriedWriteFailureFallsBackWhenAbortUnhandled(t *testing.T) {
	first := &mockAttempt{writeErr: io.EOF, retireFails: true}
	tr := &mockTransport{attempts: []transport.Attempt{first}}
	o := newTestOpener(tr)

	_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.ErrorIs(t, err, io.EOF, "error = %v, want bare EOF preserved", err)
	require.NotErrorIs(t, err, io.ErrClosedPipe, "session must not add a retry marker to an unretryable write failure")
	assertAborts(t, first, 1, 0)
	{
		await, _, _, closes := first.counters()
		assert.Equal(t, 1, await, "AwaitResponse calls = %d, want 1 settle after an unhandled abort", await)
		assert.Equal(t, 1, closes, "closes = %d, want 1", closes)
	}
	assert.Equal(t, 1, tr.closeIdleCalls(), "CloseIdle calls = %d, want 1 fallback when Abort reports unhandled", tr.closeIdleCalls())
	assert.Equal(t, 1, tr.openCalls(), "Open calls = %d, want 1 (no replay)", tr.openCalls())
}

func TestOpen_WriteEOFWithCanceledContextDoesNotGovern(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	first := &mockAttempt{writeErr: io.EOF, writeHook: cancel}
	tr := &mockTransport{attempts: []transport.Attempt{first, &mockAttempt{}}}
	o := newTestOpener(tr)

	_, err := o.Open(ctx, testTCPRequest("example.com:443"))
	require.ErrorIs(t, err, io.EOF, "error = %v, want bare EOF preserved", err)
	require.NotErrorIs(t, err, io.ErrClosedPipe, "caller cancellation must not add a retry marker")
	assert.Equal(t, 1, tr.openCalls(), "Open calls = %d, want 1 after caller cancellation", tr.openCalls())
	assertAborts(t, first, 0, 0)
	assert.Equal(t, 0, tr.closeIdleCalls(), "CloseIdle calls = %d, want 0 after caller cancellation", tr.closeIdleCalls())
}

func TestOpen_WriteFromRetiredPoolOnLastAttemptDoesNotGovern(t *testing.T) {
	retiredErr := fmt.Errorf("%w: %w", io.ErrClosedPipe, transport.ErrPoolRetired)
	attempts := make([]*mockAttempt, 0, bootstrapMaxAttempts)
	transportAttempts := make([]transport.Attempt, 0, bootstrapMaxAttempts)
	for range bootstrapMaxAttempts {
		att := &mockAttempt{writeErr: retiredErr}
		attempts = append(attempts, att)
		transportAttempts = append(transportAttempts, att)
	}
	tr := &mockTransport{attempts: transportAttempts}
	o := newTestOpener(tr)

	_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.ErrorIs(t, err, transport.ErrPoolRetired, "error = %v, want retirement preserved", err)
	assert.Equal(t, bootstrapMaxAttempts, tr.openCalls(), "Open calls = %d, want %d", tr.openCalls(), bootstrapMaxAttempts)
	for i, att := range attempts {
		assertAborts(t, att, 0, 0)
		assert.Equal(t, 0, att.retireCount(), "attempt %d retires = %d, want 0 (pool retirement is neutral)", i+1, att.retireCount())
	}
	assert.Equal(t, 0, tr.closeIdleCalls(), "CloseIdle calls = %d, want 0 for neutral pool retirement", tr.closeIdleCalls())
}

func newFailoverForFirstWriteEOF(t *testing.T, primary, secondary *mockTransport) *failover.Transport {
	t.Helper()
	tr := failover.New(failover.Config{
		Primary: primary,
		BuildSecondary: func() (transport.Transport, error) {
			return secondary, nil
		},
	})
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

// 真实接线：主传输首写裸 EOF 经 watchAttempt 标记可重试并判死 h2，会话在第 2 次 attempt 走到 h3。
func TestOpen_FirstWriteEOFRecoversOnRescueProtocol(t *testing.T) {
	primary := &mockTransport{attempts: []transport.Attempt{&mockAttempt{writeErr: io.EOF}}}
	secondary := &mockTransport{attempts: []transport.Attempt{&mockAttempt{}}}
	tr := newFailoverForFirstWriteEOF(t, primary, secondary)
	o := newTestOpener(tr)

	sess, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.NoError(t, err, "first-write EOF must be retried on the rescue protocol")
	require.NotNil(t, sess, "expected an established session")
	defer sess.Stream.Close() //nolint:errcheck

	assert.Equal(t, 1, primary.openCalls(), "primary Open calls = %d, want 1", primary.openCalls())
	assert.Equal(t, 1, secondary.openCalls(), "secondary Open calls = %d, want 1", secondary.openCalls())
	primaryAttempt := primary.attempts[0].(*mockAttempt)
	assert.Equal(t, 1, primaryAttempt.retireCount(), "primary retires = %d, want 1 (soft retire after the failed first write)", primaryAttempt.retireCount())
	assertAborts(t, primaryAttempt, 1, 0)
	secondaryAttempt := secondary.attempts[0].(*mockAttempt)
	assert.Equal(t, 1, secondaryAttempt.markedCount(), "MarkBootstrapSent calls on the rescue attempt = %d, want 1", secondaryAttempt.markedCount())
	assertAborts(t, secondaryAttempt, 0, 0)
}

// 真实接线：最后一次 attempt 的首写 EOF 仍由 failover 标成可重试错误，但会话只治理连接、不重放。
func TestOpen_LastAttemptFirstWriteEOFStillRetiresViaFailover(t *testing.T) {
	primary := &mockTransport{attempts: []transport.Attempt{&mockAttempt{writeErr: io.EOF}}}
	secondary := &mockTransport{attempts: []transport.Attempt{&mockAttempt{}}}
	tr := newFailoverForFirstWriteEOF(t, primary, secondary)
	o := newTestOpener(tr)
	o.maxAttempts = 1

	_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.ErrorIs(t, err, io.ErrClosedPipe, "error = %v, want retryable ClosedPipe marker from failover", err)
	require.ErrorIs(t, err, io.EOF, "error = %v, want EOF preserved", err)
	assert.Equal(t, 1, primary.openCalls(), "primary Open calls = %d, want 1", primary.openCalls())
	assert.Equal(t, 0, secondary.openCalls(), "secondary Open calls = %d, want 0 (last-attempt failure must not replay)", secondary.openCalls())
	primaryAttempt := primary.attempts[0].(*mockAttempt)
	assert.Equal(t, 1, primaryAttempt.retireCount(), "primary retires = %d, want 1", primaryAttempt.retireCount())
	assertAborts(t, primaryAttempt, 1, 0)
}

// 真实接线：n>0 的首写 EOF 不得新增 ClosedPipe 包装；会话看到不可安全重试的错误后
// 只软退役本流连接并返回原错误，不重放已部分写出的 bootstrap 记录。
func TestOpen_PartialFirstWriteEOFDoesNotReplayOrWrapClosedPipe(t *testing.T) {
	primary := &mockTransport{attempts: []transport.Attempt{&mockAttempt{writeErr: io.EOF, writeN: 5}}}
	secondary := &mockTransport{attempts: []transport.Attempt{&mockAttempt{}}}
	tr := newFailoverForFirstWriteEOF(t, primary, secondary)
	o := newTestOpener(tr)

	_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.ErrorIs(t, err, io.EOF, "error = %v, want EOF preserved", err)
	require.NotErrorIs(t, err, io.ErrClosedPipe, "n>0 first-write EOF must not gain a retryable ClosedPipe marker")
	assert.Equal(t, 1, primary.openCalls(), "primary Open calls = %d, want 1", primary.openCalls())
	assert.Equal(t, 0, secondary.openCalls(), "secondary Open calls = %d, want 0 (partial write must not be replayed)", secondary.openCalls())
	primaryAttempt := primary.attempts[0].(*mockAttempt)
	assert.Equal(t, 1, primaryAttempt.retireCount(), "primary retires = %d, want 1 (soft retire still governs the connection)", primaryAttempt.retireCount())
	assertAborts(t, primaryAttempt, 1, 0)
}
