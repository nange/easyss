package connpool

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestConnFailureEvidenceIsStickyAndNotifiesSubscribers(t *testing.T) {
	t.Parallel()
	tok := NewConn(io.NopCloser(strings.NewReader("")))
	first := errors.New("first evidence")
	delivered := make(chan error, 1)
	stop := tok.OnEnded(func(err error) { delivered <- err })
	t.Cleanup(stop)

	tok.ReportFailure(first)
	tok.ReportFailure(errors.New("later evidence"))
	require.ErrorIs(t, tok.Failure(), first, "the first confirmed conclusion must stay authoritative")
	require.True(t, tok.Ended())
	select {
	case err := <-delivered:
		require.ErrorIs(t, err, first)
	case <-time.After(time.Second):
		require.FailNow(t, "failure subscriber was not notified")
	}

	var immediate error
	tok.OnEnded(func(err error) { immediate = err })
	require.ErrorIs(t, immediate, first, "a subscriber registered after the failure must run immediately")
}

func TestConnFailureUnsubscribeSuppressesLateNotification(t *testing.T) {
	t.Parallel()
	tok := NewConn(io.NopCloser(strings.NewReader("")))
	delivered := make(chan error, 1)
	stop := tok.OnEnded(func(err error) { delivered <- err })
	stop()
	tok.ReportFailure(errors.New("late failure"))

	select {
	case err := <-delivered:
		require.FailNowf(t, "unsubscribed observer was notified", "err = %v", err)
	case <-time.After(20 * time.Millisecond):
	}
}

func TestConnFinishNotifiesWithoutFailure(t *testing.T) {
	t.Parallel()
	tok := NewConn(io.NopCloser(strings.NewReader("")))
	ended := make(chan error, 1)
	tok.OnEnded(func(err error) { ended <- err })
	tok.Finish()

	select {
	case err := <-ended:
		require.NoError(t, err, "normal end must not fabricate a connection failure")
	case <-time.After(time.Second):
		require.FailNow(t, "normal end was not delivered")
	}
	require.NoError(t, tok.Failure())
	require.True(t, tok.Ended())
}

// finish 先置终态并解锁，随后才回调订阅者；此时并发 stop 不能把已确认的故障
// 静默成正常结束。
func TestUnsubscribeAfterConfirmedFailureStillDeliversCause(t *testing.T) {
	t.Parallel()
	tok := NewConn(io.NopCloser(strings.NewReader("")))
	delivered := make(chan error, 1)
	stop := tok.OnEnded(func(err error) { delivered <- err })
	cause := errors.New("connection lost")

	// 模拟 finish 已经发布终态、尚未轮到该订阅者执行。
	tok.doneMu.Lock()
	tok.done = true
	tok.failureErr = cause
	tok.doneMu.Unlock()
	stop()

	select {
	case err := <-delivered:
		require.ErrorIs(t, err, cause, "confirmed failure was suppressed by unsubscribe")
	case <-time.After(time.Second):
		require.FailNow(t, "confirmed failure was not delivered before stop returned")
	}
}
