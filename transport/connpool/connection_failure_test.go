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
