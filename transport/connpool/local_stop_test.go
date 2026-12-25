package connpool

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nange/easyss/v3/stats"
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

func watchStreamFailure(s *poolStream) <-chan error {
	ch := make(chan error, 1)
	s.OnConnectionFailure(func(err error) {
		select {
		case ch <- err:
		default:
		}
	})
	return ch
}

func requireWatchDone(t *testing.T, s *poolStream) {
	t.Helper()
	require.Eventually(t, func() bool {
		s.failureObsMu.Lock()
		defer s.failureObsMu.Unlock()
		return s.failureDone
	}, time.Second, time.Millisecond, "connection failure watch was not finished")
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

func TestConnectionFailureComesFromConnectionEvidence(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	tok.ReportFailure(io.ErrUnexpectedEOF)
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

// 首个普通错误只结束数据面。连接所有者之后确认故障时，后续读错误仍携带结论；
// 这保证 uplink 先收到 io.ErrClosedPipe、随后读端看到真实断连时不会丢失判死。
func TestLaterErrorCarriesConnectionFailureAfterFirstErrorEndedStream(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)

	first := s.finishError(io.ErrClosedPipe)
	require.ErrorIs(t, first, io.ErrClosedPipe)
	require.False(t, transport.IsConnectionFailure(first))

	tok.ReportFailure(io.ErrUnexpectedEOF)
	second := s.finishError(io.ErrUnexpectedEOF)
	require.ErrorIs(t, second, io.ErrUnexpectedEOF)
	require.True(t, transport.IsConnectionFailure(second), "second error = %v, want connection failure", second)
}

// 本地 EOF/Close/取消一旦收尾，连接后来发生什么都不能把这笔尝试改判为故障。
func TestLocallyEndedStreamIgnoresLaterConnectionEvidence(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	s.endLocally()
	tok.ReportFailure(io.ErrUnexpectedEOF)

	err := s.finishError(io.ErrClosedPipe)
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.False(t, transport.IsConnectionFailure(err))
}

func TestConnectionEvidenceNotifiesSubscriberAfterFirstError(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	ch := watchStreamFailure(s)
	s.watchConn(tok)
	first := s.finishError(io.ErrClosedPipe)
	require.False(t, transport.IsConnectionFailure(first))

	tok.ReportFailure(io.ErrUnexpectedEOF)
	select {
	case cause := <-ch:
		require.ErrorIs(t, cause, io.ErrUnexpectedEOF)
	case <-time.After(time.Second):
		require.FailNow(t, "connection failure notification was not delivered")
	}
}

// 连接所有者正常结束（含 graceful GOAWAY、空闲回收）后，后续普通错误不能反向取证。
func TestNormallyEndedConnectionDoesNotTurnLaterErrorIntoFailure(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	tok.Finish()

	readErr := s.finishError(io.ErrUnexpectedEOF)
	require.ErrorIs(t, readErr, io.ErrUnexpectedEOF)
	require.False(t, transport.IsConnectionFailure(readErr), "read error = %v, want ordinary stream error", readErr)
	require.NoError(t, tok.Failure())
	require.True(t, streamLocalEnded(s), "an already-ended normal token has no future verdict to wait for")
}

// 调用方在看到一个尚未归因的错误后可以立刻 Close；若连接所有者随后才完成取证
// （lost ping、协议错误都是先唤醒流、再 Close 底层连接），通知仍必须送达。
func TestStreamCloseAfterAmbiguousErrorKeepsConnectionWatch(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	s.watchConn(tok)
	failures := watchStreamFailure(s)

	first := s.finishError(io.ErrClosedPipe)
	require.False(t, transport.IsConnectionFailure(first))
	require.NoError(t, s.Close())

	tok.ReportFailure(errors.New("lost ping"))
	select {
	case cause := <-failures:
		require.True(t, transport.IsConnectionFailure(cause), "cause = %v, want explicit connection failure", cause)
	case <-time.After(time.Second):
		require.FailNow(t, "late connection-owner verdict was lost after stream Close")
	}
}

func TestNormalStreamEndClosesFailureWatch(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	s.watchConn(tok)
	failures := watchStreamFailure(s)

	s.endLocally()
	requireWatchDone(t, s)
	tok.ReportFailure(errors.New("late failure"))
	select {
	case cause := <-failures:
		require.FailNowf(t, "no notification may follow normal completion", "cause = %v", cause)
	default:
	}
}

// RoundTrip 的错误先通过 AwaitResponse 暴露时也不能丢掉后续连接结论：调用方可能
// 在读到响应体之前直接 Close。
func TestRoundTripErrorSeenByAwaitResponseKeepsFailureWatch(t *testing.T) {
	t.Parallel()
	s, pr := newTestStream()
	t.Cleanup(func() { _ = pr.Close() })
	tok := NewConn(io.NopCloser(strings.NewReader("")))
	s.conn.Store(tok)
	s.watchConn(tok)
	failures := watchStreamFailure(s)

	s.deliver(roundTripResult{err: io.ErrUnexpectedEOF})
	require.ErrorIs(t, s.AwaitResponse(context.Background()), io.ErrUnexpectedEOF)
	require.NoError(t, s.Close())

	tok.ReportFailure(errors.New("protocol error"))
	select {
	case cause := <-failures:
		require.True(t, transport.IsConnectionFailure(cause), "cause = %v, want explicit connection failure", cause)
	case <-time.After(time.Second):
		require.FailNow(t, "connection-owner verdict was lost after AwaitResponse")
	}
}

// 流可能在同一逻辑尝试里从正常结束的 token1 重试到 token2。token1 的 Finish 不能关闭
// 共享的故障通道，否则 token2 随后的真实故障永远到不了 failover。
func TestFailureSourceSurvivesNormalTokenSwitch(t *testing.T) {
	t.Parallel()
	s, tok1 := newTerminalStream(t)
	s.beginAttempt(nil)
	defer s.endAttempt(false)
	defer s.finishAttempts()
	s.watchConn(tok1)
	failures := watchStreamFailure(s)

	require.False(t, transport.IsConnectionFailure(s.finishError(io.ErrClosedPipe)))
	snap := s.snapshot()
	require.Equal(t, verdictPending, snap.verdict)
	require.True(t, snap.awaitingOwner)
	require.True(t, snap.attemptInFlight)
	tok1.Finish()
	snap = s.snapshot()
	require.Equal(t, verdictPending, snap.verdict,
		"normal finish while another connection can still be bound must keep the verdict pending")
	require.False(t, streamLocalEnded(s))
	select {
	case cause := <-failures:
		require.FailNowf(t, "normal token end notified a failure", "cause = %v", cause)
	default:
	}

	tok2 := NewConn(io.NopCloser(strings.NewReader("")))
	t.Cleanup(func() { _ = tok2.Close() })
	s.watchConn(tok2)
	require.True(t, s.snapshot().hasWatch)
	tok2.ReportFailure(errors.New("replacement connection lost"))

	select {
	case cause := <-failures:
		require.True(t, transport.IsConnectionFailure(cause), "cause = %v, want explicit connection failure", cause)
	case <-time.After(time.Second):
		require.FailNow(t, "failure on replacement token was not reported")
	}
}

func TestRetainedFailureSourceClosesWhenCurrentTokenFinishes(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	s.watchConn(tok)
	failures := watchStreamFailure(s)
	require.False(t, transport.IsConnectionFailure(s.finishError(io.ErrClosedPipe)))
	require.NoError(t, s.Close())

	tok.Finish()
	select {
	case cause := <-failures:
		require.FailNowf(t, "current token normal Finish notified a failure", "cause = %v", cause)
	default:
	}
	requireWatchDone(t, s)
}

func TestRetainedFailureSourceClosesIfTokenFinishedBeforeClose(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	s.watchConn(tok)
	failures := watchStreamFailure(s)
	require.False(t, transport.IsConnectionFailure(s.finishError(io.ErrClosedPipe)))
	tok.Finish()
	require.NoError(t, s.Close())

	select {
	case cause := <-failures:
		require.FailNowf(t, "already-ended current token notified a failure", "cause = %v", cause)
	default:
	}
	requireWatchDone(t, s)
}

// 服务端已经 END_STREAM、连接上没有其他未完成流时，写请求体看到的 io.ErrClosedPipe
// 是正常半关闭。Close 必须立刻结束监听，不能把 watcher 留到连接轮换。
func TestPipeErrorWithoutActiveStreamsDoesNotRetainWatch(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	s.watchConn(tok)
	s.respReady = make(chan struct{})
	close(s.respReady)
	failures := watchStreamFailure(s)

	require.False(t, transport.IsConnectionFailure(s.finishError(io.ErrClosedPipe)))
	require.False(t, streamAwaitingOwner(s), "normal response half-close must not retain the watcher")
	require.NoError(t, s.Close())
	requireWatchDone(t, s)
	tok.ReportFailure(errors.New("late failure"))
	select {
	case cause := <-failures:
		require.FailNowf(t, "watcher still alive after normal pipe close", "cause = %v", cause)
	default:
	}
}

// 计数为 0 也可能是出站 HEADERS 尚未被 health 观察；此时还没有成功响应头，
// 裸管道关闭仍要等待连接所有者结论。
func TestPipeErrorBeforeResponseStillWaitsForConnectionVerdict(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	s.watchConn(tok)
	failures := watchStreamFailure(s)

	require.False(t, transport.IsConnectionFailure(s.finishError(io.ErrClosedPipe)))
	require.True(t, streamAwaitingOwner(s), "an unobserved in-flight stream must keep waiting")
	require.NoError(t, s.Close())
	tok.ReportFailure(errors.New("lost ping"))

	select {
	case cause := <-failures:
		require.True(t, transport.IsConnectionFailure(cause), "cause = %v, want explicit connection failure", cause)
	case <-time.After(time.Second):
		require.FailNow(t, "late connection failure was lost before response headers")
	}
}

// RST_STREAM 或其他事件可能先清掉协议飞流计数；非管道类普通错误仍应等待连接所有者终态，
// 否则 lost-ping 先唤醒流时仍可能漏报。
func TestNonPipeErrorRetainsWatchEvenWithoutActiveCount(t *testing.T) {
	t.Parallel()
	s, tok := newTerminalStream(t)
	s.watchConn(tok)
	failures := watchStreamFailure(s)

	require.False(t, transport.IsConnectionFailure(s.finishError(io.ErrUnexpectedEOF)))
	require.True(t, streamAwaitingOwner(s), "non-pipe error must wait for the connection verdict")
	require.NoError(t, s.Close())
	tok.ReportFailure(errors.New("lost ping"))

	select {
	case cause := <-failures:
		require.True(t, transport.IsConnectionFailure(cause), "cause = %v, want explicit connection failure", cause)
	case <-time.After(time.Second):
		require.FailNow(t, "late connection failure was lost")
	}
}

func TestRetainedFailureWatchHasUpperBound(t *testing.T) {
	// 串行执行，避免其他用例对全局统计计数器的 Reset 干扰“未获结论”增量断言。
	before := stats.Collect().StreamVerdictTimeouts
	for _, tc := range []struct {
		name  string
		close bool
	}{
		{name: "after_close", close: true},
		{name: "without_close"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, tok := newTerminalStream(t)
			s.watchConn(tok)
			s.retentionWindow = 20 * time.Millisecond
			failures := watchStreamFailure(s)

			require.False(t, transport.IsConnectionFailure(s.finishError(io.ErrClosedPipe)))
			if tc.close {
				require.NoError(t, s.Close())
			}
			require.Eventually(t, func() bool {
				return failureWatchDone(s) && streamLocalEnded(s)
			}, time.Second, 2*time.Millisecond, "retained watch did not expire")
			require.NoError(t, tok.Failure())
			tok.ReportFailure(errors.New("late failure after bound"))
			select {
			case cause := <-failures:
				require.FailNowf(t, "expired watch still delivered a notification", "cause = %v", cause)
			default:
			}
		})
	}
	require.Equal(t, before+2, stats.Collect().StreamVerdictTimeouts,
		"both retention expirations must record exactly one unresolved-verdict metric")
}
