package connpool

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/transport"
)

// 在途中旧令牌正常结束只能撤掉当前订阅；尝试终结前仍可绑定替代令牌。
func TestNormalFinishDuringAttemptKeepsPendingUntilFinal(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	s.beginAttempt(nil)
	defer s.endAttempt(false)
	s.watchConn(tok)
	failures := watchStreamFailure(s)

	require.False(t, transport.IsConnectionFailure(s.finishError(io.ErrClosedPipe)))
	require.Equal(t, verdictPending, s.snapshot().verdict)
	require.True(t, s.snapshot().awaitingOwner)

	tok.Finish()
	snap := s.snapshot()
	require.Equal(t, verdictPending, snap.verdict, "an in-flight attempt may still bind another token")
	require.False(t, snap.hasWatch)
	require.False(t, failureWatchDone(s))

	s.endAttempt(false)
	require.True(t, streamLocalEnded(s))
	require.True(t, failureWatchDone(s), "no replacement can bind after the attempt is final")
	select {
	case cause := <-failures:
		require.FailNowf(t, "normal owner finish notified a failure", "cause = %v", cause)
	default:
	}
}

// 尝试已经终结但 owner 仍在观察当前令牌时，正常 Finish 可以给出本地结论。
func TestNormalFinishAfterAttemptsFinalEndsLocally(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	s.beginAttempt(nil)
	defer s.endAttempt(false)
	s.watchConn(tok)
	failures := watchStreamFailure(s)

	require.False(t, transport.IsConnectionFailure(s.finishError(io.ErrClosedPipe)))
	s.finishAttempts()
	snap := s.snapshot()
	require.Equal(t, verdictPending, snap.verdict)
	require.True(t, snap.awaitingOwner)
	require.True(t, snap.hasWatch)

	tok.Finish()
	require.True(t, streamLocalEnded(s))
	require.True(t, failureWatchDone(s))
	select {
	case cause := <-failures:
		require.FailNowf(t, "normal owner finish notified a failure", "cause = %v", cause)
	default:
	}
}

// 在途旧令牌正常结束清掉 watch 后，Close 不能把仍可绑定替代令牌的流提前判成本地结束。
func TestCloseAfterNormalFinishDuringAttemptKeepsVerdictPending(t *testing.T) {
	t.Parallel()
	s, tok1 := newTerminalStream(t)
	s.beginAttempt(nil)
	defer s.endAttempt(false)
	s.watchConn(tok1)
	failures := watchStreamFailure(s)

	require.False(t, transport.IsConnectionFailure(s.finishError(io.ErrClosedPipe)))
	tok1.Finish()
	snap := s.snapshot()
	require.Equal(t, verdictPending, snap.verdict)
	require.True(t, snap.awaitingOwner)
	require.True(t, snap.attemptInFlight)
	require.False(t, snap.hasWatch)

	require.NoError(t, s.Close())
	snap = s.snapshot()
	require.Equal(t, verdictPending, snap.verdict, "Close must not settle an in-flight verdict locally")
	require.False(t, streamLocalEnded(s))

	tok2 := NewConn(io.NopCloser(strings.NewReader("")))
	t.Cleanup(func() { _ = tok2.Close() })
	s.watchConn(tok2)
	require.True(t, s.snapshot().hasWatch)
	tok2.ReportFailure(errors.New("replacement connection lost"))
	select {
	case cause := <-failures:
		require.True(t, transport.IsConnectionFailure(cause), "cause = %v, want connection failure", cause)
	case <-time.After(time.Second):
		require.FailNow(t, "Close swallowed the replacement token failure")
	}
}

// 旧令牌先正常结束，随后才观察到未归因错误：尝试仍可换连接，不能因旧令牌 Ended 就放弃 owner 裁决。
func TestAmbiguousErrorAfterOldTokenFinishedKeepsReplacementWatch(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		oldEnded bool
	}{
		{name: "old_token_already_ended", oldEnded: true},
		{name: "no_token_bound_yet"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				s    *poolStream
				tok1 *Conn
			)
			if tc.oldEnded {
				s, tok1 = newTerminalStream(t)
			} else {
				var pr *io.PipeReader
				s, pr = newTestStream()
				s.respReady = nil
				t.Cleanup(func() { _ = pr.Close() })
			}
			s.beginAttempt(nil)
			defer s.endAttempt(false)
			if tok1 != nil {
				s.watchConn(tok1)
			}
			failures := watchStreamFailure(s)
			if tok1 != nil {
				tok1.Finish()
				require.False(t, s.snapshot().hasWatch)
			}

			require.False(t, transport.IsConnectionFailure(s.finishError(io.ErrUnexpectedEOF)))
			snap := s.snapshot()
			require.Equal(t, verdictPending, snap.verdict)
			require.True(t, snap.awaitingOwner, "an in-flight attempt must keep waiting for a replacement token")
			require.True(t, snap.attemptInFlight)

			tok2 := NewConn(io.NopCloser(strings.NewReader("")))
			t.Cleanup(func() { _ = tok2.Close() })
			s.watchConn(tok2)
			require.True(t, s.snapshot().hasWatch)

			require.NoError(t, s.Close())
			snap = s.snapshot()
			require.Equal(t, verdictPending, snap.verdict, "Close must keep the replacement watch")
			require.True(t, snap.hasWatch)
			require.False(t, streamLocalEnded(s))

			tok2.ReportFailure(errors.New("replacement connection lost"))
			select {
			case cause := <-failures:
				require.True(t, transport.IsConnectionFailure(cause), "cause = %v, want connection failure", cause)
			case <-time.After(time.Second):
				require.FailNow(t, "Close swallowed the replacement token failure")
			}
		})
	}
}

// 旧令牌在首次 watchConn 前已正常结束，且尝试仍可能换连接时也不能立即本地收尾。
func TestEndedTokenBoundDuringAttemptWaitsForAttemptFinal(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	tok.Finish()
	s.beginAttempt(nil)
	defer s.endAttempt(false)
	failures := watchStreamFailure(s)
	s.watchConn(tok)

	snap := s.snapshot()
	require.Equal(t, verdictPending, snap.verdict)
	require.False(t, snap.hasWatch)
	require.False(t, failureWatchDone(s))

	s.finishAttempts()
	require.True(t, streamLocalEnded(s))
	select {
	case cause := <-failures:
		require.FailNowf(t, "normal owner finish notified a failure", "cause = %v", cause)
	default:
	}
}

// 半关闭快速路径只信任当前令牌上仍活跃的协议绑定，不再读取连接级缓存计数。
func TestPipeHalfCloseUsesProtocolBinding(t *testing.T) {
	t.Parallel()
	t.Run("active binding retains watch", func(t *testing.T) {
		s, tok := newTerminalStream(t)
		s.respReady = make(chan struct{})
		close(s.respReady)
		s.watchConn(tok)
		failures := watchStreamFailure(s)
		bindProtocolForTest(t, s, tok)

		require.False(t, transport.IsConnectionFailure(s.finishError(io.ErrClosedPipe)))
		require.True(t, streamAwaitingOwner(s), "an active protocol binding may still confirm a connection failure")
		require.NoError(t, s.Close())
		tok.ReportFailure(errors.New("lost ping"))
		select {
		case cause := <-failures:
			require.True(t, transport.IsConnectionFailure(cause), "cause = %v, want connection failure", cause)
		case <-time.After(time.Second):
			require.FailNow(t, "retained watch lost the owner failure")
		}
	})
	t.Run("ended binding is a normal half-close", func(t *testing.T) {
		s, tok := newTerminalStream(t)
		s.respReady = make(chan struct{})
		close(s.respReady)
		s.watchConn(tok)
		binding := bindProtocolForTest(t, s, tok)
		binding.End()

		require.False(t, transport.IsConnectionFailure(s.finishError(io.ErrClosedPipe)))
		require.False(t, streamAwaitingOwner(s), "an ended protocol binding is not connection evidence")
		require.NoError(t, s.Close())
		require.True(t, streamLocalEnded(s))
	})
}

// 故障观察者可能调用流状态接口；通知必须在释放 stateMu 后执行。
func TestConnectionFailureObserverRunsOutsideStateLock(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	s.watchConn(tok)
	snapshots := make(chan streamSnapshot, 1)
	s.OnConnectionFailure(func(error) { snapshots <- s.snapshot() })
	reported := make(chan struct{})
	go func() {
		tok.ReportFailure(errors.New("lost ping"))
		close(reported)
	}()

	select {
	case snap := <-snapshots:
		require.Equal(t, verdictFailed, snap.verdict)
	case <-time.After(time.Second):
		require.FailNow(t, "failure observer deadlocked on the stream state lock")
	}
	select {
	case <-reported:
	case <-time.After(time.Second):
		require.FailNow(t, "ReportFailure did not return")
	}
}

func failureWatchDone(s *poolStream) bool {
	s.failureObsMu.Lock()
	defer s.failureObsMu.Unlock()
	return s.failureDone
}
