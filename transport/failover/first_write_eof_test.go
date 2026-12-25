package failover

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/diag"
	"github.com/stretchr/testify/require"
)

type watchCallbacks struct {
	dead      []error
	writeErrs []error
	rescue    []bool
}

func observeAttempt(a *watchAttempt, c *watchCallbacks) {
	a.onDead = func(err error) { c.dead = append(c.dead, err) }
	a.onWriteError = func(err error) { c.writeErrs = append(c.writeErrs, err) }
	a.onRescue = func(ok bool) { c.rescue = append(c.rescue, ok) }
}

func newObservedAttempt(t *testing.T, inner *fakeStream, callerCtx context.Context) (*watchAttempt, *watchCallbacks) {
	t.Helper()
	cb := &watchCallbacks{}
	a := &watchAttempt{Attempt: inner, callerCtx: callerCtx}
	observeAttempt(a, cb)
	return a, cb
}

func TestWatchAttemptWriteFailureClassification(t *testing.T) {
	rejected := &transport.HandshakeRejectedError{StatusCode: 429, Status: "429 Too Many Requests"}
	page := &transport.ServerAnsweredWithPageError{ContentType: "text/html"}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	defer cancel()
	errReset := errors.New("connection reset by peer")
	cfEOF := func() error { return &transport.ConnectionFailureError{Cause: io.EOF} }

	for _, tc := range []struct {
		name           string
		ctx            context.Context
		bootstrapped   bool
		writeN         int
		writeErr       error
		wantOnWrite    int
		wantOnDead     int
		wantRescue     []bool
		wantClosedPipe bool
		wantCF         bool
		wantRejected   bool
		wantPage       bool
		wantErrIs      []error
		wantN          int
	}{
		{
			name: "first write bare EOF n=0 is retryable and reported",
			ctx:  context.Background(), writeErr: io.EOF,
			wantOnWrite: 1, wantRescue: []bool{false}, wantClosedPipe: true,
			wantErrIs: []error{io.EOF, io.ErrClosedPipe},
		},
		{
			name: "first write bare EOF n>0 is reported but not marked retryable",
			ctx:  context.Background(), writeN: 5, writeErr: io.EOF,
			wantOnWrite: 1, wantRescue: []bool{false}, wantN: 5,
			wantErrIs: []error{io.EOF},
		},
		{
			name: "first write CF+EOF n=0 is reported and retryable",
			ctx:  context.Background(), writeErr: cfEOF(),
			wantOnWrite: 1, wantRescue: []bool{false}, wantClosedPipe: true, wantCF: true,
			wantErrIs: []error{io.EOF, io.ErrClosedPipe},
		},
		{
			name: "first write CF+EOF n>0 is reported without ClosedPipe",
			ctx:  context.Background(), writeN: 5, writeErr: cfEOF(),
			wantOnWrite: 1, wantRescue: []bool{false}, wantCF: true, wantN: 5,
			wantErrIs: []error{io.EOF},
		},
		{
			name: "first write CF outranks canceled caller ctx",
			ctx:  canceledCtx, writeErr: cfEOF(),
			wantOnWrite: 1, wantRescue: []bool{false}, wantClosedPipe: true, wantCF: true,
			wantErrIs: []error{io.EOF, io.ErrClosedPipe},
		},
		{
			name: "first write internal dial timeout outranks EOF and canceled caller ctx",
			ctx:  canceledCtx, writeErr: fmt.Errorf("%w: %w", transport.ErrInternalDialTimeout, io.EOF),
			wantOnWrite: 1, wantRescue: []bool{false}, wantClosedPipe: true,
			wantErrIs: []error{transport.ErrInternalDialTimeout, io.EOF, io.ErrClosedPipe},
		},
		{
			name: "first write bare EOF with canceled caller ctx is neutral",
			ctx:  canceledCtx, writeErr: io.EOF,
			wantErrIs: []error{io.EOF},
		},
		{
			name: "first write ordinary error with canceled caller ctx is neutral",
			ctx:  canceledCtx, writeErr: errReset,
			wantErrIs: []error{errReset},
		},
		{
			name: "first write rejected+CF+EOF is terminal and positively reported",
			ctx:  context.Background(), writeErr: fmt.Errorf("%w: %w", rejected, cfEOF()),
			wantRescue: []bool{true}, wantCF: true, wantRejected: true,
			wantErrIs: []error{io.EOF},
		},
		{
			name: "first write page+CF+EOF is terminal and positively reported",
			ctx:  context.Background(), writeErr: fmt.Errorf("%w: %w", page, cfEOF()),
			wantRescue: []bool{true}, wantCF: true, wantPage: true,
			wantErrIs: []error{io.EOF},
		},
		{
			name: "first write pool retired+CF+EOF is neutral",
			ctx:  context.Background(), writeErr: fmt.Errorf("%w: %w", &transport.ConnectionFailureError{Cause: transport.ErrPoolRetired}, io.EOF),
			wantCF: true, wantErrIs: []error{io.EOF, transport.ErrPoolRetired},
		},
		{
			name: "first write dial retired+CF+EOF is neutral",
			ctx:  context.Background(), writeErr: fmt.Errorf("%w: %w", &transport.ConnectionFailureError{Cause: transport.ErrDialRetired}, io.EOF),
			wantCF: true, wantErrIs: []error{io.EOF, transport.ErrDialRetired},
		},
		{
			name: "first write ordinary non-EOF error n=0 is still retryable",
			ctx:  context.Background(), writeErr: errReset,
			wantOnWrite: 1, wantRescue: []bool{false}, wantClosedPipe: true,
			wantErrIs: []error{errReset, io.ErrClosedPipe},
		},
		{
			name: "first write ordinary non-EOF error n>0 is reported without ClosedPipe",
			ctx:  context.Background(), writeN: 3, writeErr: errReset,
			wantOnWrite: 1, wantRescue: []bool{false}, wantN: 3,
			wantErrIs: []error{errReset},
		},
		{
			name: "post-bootstrap ordinary write EOF is neutral",
			ctx:  context.Background(), bootstrapped: true, writeErr: io.EOF,
			wantErrIs: []error{io.EOF},
		},
		{
			name: "post-bootstrap ordinary write error is neutral",
			ctx:  context.Background(), bootstrapped: true, writeErr: errReset,
			wantErrIs: []error{errReset},
		},
		{
			name: "post-bootstrap write CF+EOF reports dead",
			ctx:  context.Background(), bootstrapped: true, writeErr: cfEOF(),
			wantOnDead: 1, wantRescue: []bool{false}, wantCF: true,
			wantErrIs: []error{io.EOF},
		},
		{
			name: "post-bootstrap write CF+EOF outranks canceled caller ctx",
			ctx:  canceledCtx, bootstrapped: true, writeErr: cfEOF(),
			wantOnDead: 1, wantRescue: []bool{false}, wantCF: true,
			wantErrIs: []error{io.EOF},
		},
		{
			name: "post-bootstrap write internal dial timeout+EOF reports dead",
			ctx:  canceledCtx, bootstrapped: true, writeErr: fmt.Errorf("%w: %w", transport.ErrInternalDialTimeout, io.EOF),
			wantOnDead: 1, wantRescue: []bool{false},
			wantErrIs: []error{transport.ErrInternalDialTimeout, io.EOF},
		},
		{
			name: "post-bootstrap write dial retired+CF+EOF is neutral",
			ctx:  context.Background(), bootstrapped: true, writeErr: fmt.Errorf("%w: %w", &transport.ConnectionFailureError{Cause: transport.ErrDialRetired}, io.EOF),
			wantCF: true, wantErrIs: []error{io.EOF, transport.ErrDialRetired},
		},
		{
			name: "post-bootstrap write rejected+CF+EOF is neutral",
			ctx:  context.Background(), bootstrapped: true, writeErr: fmt.Errorf("%w: %w", rejected, cfEOF()),
			wantCF: true, wantRejected: true, wantErrIs: []error{io.EOF},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inner := &fakeStream{writeErr: tc.writeErr, writeN: tc.writeN}
			attempt, cb := newObservedAttempt(t, inner, tc.ctx)
			if tc.bootstrapped {
				attempt.bootstrapped.Store(true)
			}

			n, err := attempt.Write([]byte("bootstrap"))
			require.Error(t, err, "write error = nil, want failure")
			require.Equal(t, tc.wantN, n, "written bytes = %d, want %d", n, tc.wantN)
			for _, target := range tc.wantErrIs {
				require.ErrorIs(t, err, target, "write error = %v, want %v in chain", err, target)
			}
			if tc.wantClosedPipe {
				require.ErrorIs(t, err, io.ErrClosedPipe, "write error = %v, want retryable ClosedPipe marker", err)
			} else {
				require.NotErrorIs(t, err, io.ErrClosedPipe, "write error = %v, must not gain a ClosedPipe marker", err)
			}
			require.Equal(t, tc.wantCF, transport.IsConnectionFailure(err), "IsConnectionFailure(%v) = %v, want %v", err, transport.IsConnectionFailure(err), tc.wantCF)
			require.Equal(t, tc.wantRejected, transport.IsHandshakeRejected(err), "IsHandshakeRejected(%v) = %v, want %v", err, transport.IsHandshakeRejected(err), tc.wantRejected)
			require.Equal(t, tc.wantPage, transport.IsServerAnsweredWithPage(err), "IsServerAnsweredWithPage(%v) = %v, want %v", err, transport.IsServerAnsweredWithPage(err), tc.wantPage)

			require.Len(t, cb.writeErrs, tc.wantOnWrite, "onWriteError calls = %v, want %d", cb.writeErrs, tc.wantOnWrite)
			require.Len(t, cb.dead, tc.wantOnDead, "onDead calls = %v, want %d", cb.dead, tc.wantOnDead)
			if tc.wantRescue == nil {
				require.Empty(t, cb.rescue, "onRescue calls = %v, want none", cb.rescue)
			} else {
				require.Equal(t, tc.wantRescue, cb.rescue, "onRescue calls = %v, want %v", cb.rescue, tc.wantRescue)
			}
		})
	}
}

func TestWatchAttemptFirstWriteFailureReportedOnce(t *testing.T) {
	inner := &fakeStream{writeErr: io.EOF}
	attempt, cb := newObservedAttempt(t, inner, context.Background())
	for range 2 {
		n, err := attempt.Write([]byte("bootstrap"))
		require.Equal(t, 0, n, "written bytes = %d, want 0", n)
		require.ErrorIs(t, err, io.ErrClosedPipe, "write error = %v, want retryable ClosedPipe", err)
	}
	require.Len(t, cb.writeErrs, 1, "onWriteError must be one-shot per attempt, got %d", len(cb.writeErrs))
	require.Equal(t, []bool{false}, cb.rescue, "onRescue must consume only the first result")
}

func TestWatchAttemptReadFailureClassification(t *testing.T) {
	rejected := &transport.HandshakeRejectedError{StatusCode: 403, Status: "403 Forbidden"}
	sentinel := errors.New("read reset")
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	defer cancel()

	for _, tc := range []struct {
		name       string
		ctx        context.Context
		readErr    error
		wantDead   int
		wantRescue []bool
		wantCF     bool
		wantErrIs  error
	}{
		{
			name: "ordinary read EOF is neutral", ctx: context.Background(), readErr: io.EOF,
			wantErrIs: io.EOF,
		},
		{
			name: "ordinary read error is neutral", ctx: context.Background(), readErr: sentinel,
			wantErrIs: sentinel,
		},
		{
			name: "ordinary read EOF with canceled caller ctx is neutral", ctx: canceledCtx, readErr: io.EOF,
			wantErrIs: io.EOF,
		},
		{
			name: "read CF+EOF reports dead", ctx: context.Background(), readErr: &transport.ConnectionFailureError{Cause: io.EOF},
			wantDead: 1, wantRescue: []bool{false}, wantCF: true, wantErrIs: io.EOF,
		},
		{
			name: "read CF+canceled outranks canceled caller ctx", ctx: canceledCtx, readErr: &transport.ConnectionFailureError{Cause: context.Canceled},
			wantDead: 1, wantRescue: []bool{false}, wantCF: true, wantErrIs: context.Canceled,
		},
		{
			name: "read internal dial timeout+EOF reports dead", ctx: canceledCtx, readErr: fmt.Errorf("%w: %w", transport.ErrInternalDialTimeout, io.EOF),
			wantDead: 1, wantRescue: []bool{false}, wantErrIs: transport.ErrInternalDialTimeout,
		},
		{
			name: "read CF over pool retired is neutral", ctx: context.Background(), readErr: &transport.ConnectionFailureError{Cause: transport.ErrPoolRetired},
			wantCF: true, wantErrIs: transport.ErrPoolRetired,
		},
		{
			name: "read CF over dial retired is neutral", ctx: context.Background(), readErr: &transport.ConnectionFailureError{Cause: transport.ErrDialRetired},
			wantCF: true, wantErrIs: transport.ErrDialRetired,
		},
		{
			name: "read CF over rejection is neutral", ctx: context.Background(), readErr: &transport.ConnectionFailureError{Cause: rejected},
			wantCF: true, wantErrIs: rejected,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inner := &fakeStream{readErr: tc.readErr}
			attempt, cb := newObservedAttempt(t, inner, tc.ctx)
			n, err := attempt.Read(make([]byte, 4))
			require.Equal(t, 0, n, "read bytes = %d, want 0", n)
			require.ErrorIs(t, err, tc.wantErrIs, "read error = %v, want %v", err, tc.wantErrIs)
			require.Equal(t, tc.wantCF, transport.IsConnectionFailure(err), "IsConnectionFailure(%v) = %v, want %v", err, transport.IsConnectionFailure(err), tc.wantCF)
			require.Len(t, cb.dead, tc.wantDead, "onDead calls = %v, want %d", cb.dead, tc.wantDead)
			if tc.wantRescue == nil {
				require.Empty(t, cb.rescue, "onRescue calls = %v, want none", cb.rescue)
			} else {
				require.Equal(t, tc.wantRescue, cb.rescue, "onRescue calls = %v, want %v", cb.rescue, tc.wantRescue)
			}
		})
	}
}

func TestWatchAttemptReadConnectionFailureAfterSuccessKeepsFirstResult(t *testing.T) {
	inner := &fakeStream{readErr: &transport.ConnectionFailureError{Cause: io.EOF}}
	attempt, cb := newObservedAttempt(t, inner, context.Background())

	require.NoError(t, attempt.AwaitResponse(context.Background()), "healthy first response")
	require.Equal(t, []bool{true}, cb.rescue, "healthy response must be reported positive")

	for range 2 {
		_, err := attempt.Read(make([]byte, 4))
		require.ErrorIs(t, err, io.EOF, "read error = %v, want EOF cause preserved", err)
	}
	require.Len(t, cb.dead, 1, "onDead calls = %v, want one explicit connection failure report", cb.dead)
	require.Equal(t, []bool{true}, cb.rescue, "an already-consumed positive result must not get negative feedback")
}

func TestWatchAttemptAwaitResponseClassification(t *testing.T) {
	rejected := &transport.HandshakeRejectedError{StatusCode: 403, Status: "403 Forbidden"}
	page := &transport.ServerAnsweredWithPageError{ContentType: "text/html"}
	sentinel := errors.New("awaiter failed")
	expiredCtx, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	defer cancel()

	for _, tc := range []struct {
		name       string
		callerCtx  context.Context
		waitCtx    context.Context
		awaitErr   error
		wantDead   int
		wantRescue []bool
		wantErrIs  error
	}{
		{
			name:      "ordinary EOF with live wait ctx counts as failure",
			callerCtx: context.Background(), waitCtx: context.Background(), awaitErr: io.EOF,
			wantRescue: []bool{false}, wantErrIs: io.EOF,
		},
		{
			name:      "ordinary non-EOF error with live wait ctx counts as failure",
			callerCtx: context.Background(), waitCtx: context.Background(), awaitErr: sentinel,
			wantRescue: []bool{false}, wantErrIs: sentinel,
		},
		{
			name:      "awaiter deadline with live wait ctx counts as failure",
			callerCtx: context.Background(), waitCtx: context.Background(), awaitErr: context.DeadlineExceeded,
			wantRescue: []bool{false}, wantErrIs: context.DeadlineExceeded,
		},
		{
			name:      "ordinary EOF with expired wait ctx is neutral",
			callerCtx: context.Background(), waitCtx: expiredCtx, awaitErr: io.EOF,
			wantErrIs: io.EOF,
		},
		{
			name:      "canceled error with live wait ctx is neutral",
			callerCtx: context.Background(), waitCtx: context.Background(), awaitErr: context.Canceled,
			wantErrIs: context.Canceled,
		},
		{
			name:      "awaiter deadline with canceled caller ctx is neutral",
			callerCtx: canceledCtx, waitCtx: context.Background(), awaitErr: context.DeadlineExceeded,
			wantErrIs: context.DeadlineExceeded,
		},
		{
			name:      "CF+EOF outranks expired wait ctx",
			callerCtx: context.Background(), waitCtx: expiredCtx, awaitErr: &transport.ConnectionFailureError{Cause: io.EOF},
			wantDead: 1, wantRescue: []bool{false}, wantErrIs: io.EOF,
		},
		{
			name:      "CF+EOF outranks canceled caller ctx",
			callerCtx: canceledCtx, waitCtx: context.Background(), awaitErr: &transport.ConnectionFailureError{Cause: io.EOF},
			wantDead: 1, wantRescue: []bool{false}, wantErrIs: io.EOF,
		},
		{
			name:      "CF+canceled outranks canceled caller ctx",
			callerCtx: canceledCtx, waitCtx: context.Background(), awaitErr: &transport.ConnectionFailureError{Cause: context.Canceled},
			wantDead: 1, wantRescue: []bool{false}, wantErrIs: context.Canceled,
		},
		{
			name:      "internal dial timeout+EOF outranks expired wait ctx",
			callerCtx: context.Background(), waitCtx: expiredCtx, awaitErr: fmt.Errorf("%w: %w", transport.ErrInternalDialTimeout, io.EOF),
			wantDead: 1, wantRescue: []bool{false}, wantErrIs: transport.ErrInternalDialTimeout,
		},
		{
			name:      "dial retired+CF+EOF is neutral even with expired wait ctx",
			callerCtx: context.Background(), waitCtx: expiredCtx, awaitErr: fmt.Errorf("%w: %w", &transport.ConnectionFailureError{Cause: transport.ErrDialRetired}, io.EOF),
			wantErrIs: transport.ErrDialRetired,
		},
		{
			name:      "pool retired+CF+EOF is neutral even with expired wait ctx",
			callerCtx: context.Background(), waitCtx: expiredCtx, awaitErr: fmt.Errorf("%w: %w", &transport.ConnectionFailureError{Cause: transport.ErrPoolRetired}, io.EOF),
			wantErrIs: transport.ErrPoolRetired,
		},
		{
			name:      "rejected+CF+EOF is terminal and not reported negative",
			callerCtx: context.Background(), waitCtx: expiredCtx, awaitErr: fmt.Errorf("%w: %w", rejected, &transport.ConnectionFailureError{Cause: io.EOF}),
			wantErrIs: io.EOF,
		},
		{
			name:      "page+CF+EOF is terminal and positively reported",
			callerCtx: context.Background(), waitCtx: expiredCtx, awaitErr: fmt.Errorf("%w: %w", page, &transport.ConnectionFailureError{Cause: io.EOF}),
			wantRescue: []bool{true}, wantErrIs: io.EOF,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inner := &fakeStream{awaitErr: tc.awaitErr}
			attempt, cb := newObservedAttempt(t, inner, tc.callerCtx)
			err := attempt.AwaitResponse(tc.waitCtx)
			require.Error(t, err, "AwaitResponse = nil, want failure")
			require.ErrorIs(t, err, tc.wantErrIs, "AwaitResponse = %v, want %v", err, tc.wantErrIs)
			require.Len(t, cb.dead, tc.wantDead, "onDead calls = %v, want %d", cb.dead, tc.wantDead)
			if tc.wantRescue == nil {
				require.Empty(t, cb.rescue, "onRescue calls = %v, want none", cb.rescue)
			} else {
				require.Equal(t, tc.wantRescue, cb.rescue, "onRescue calls = %v, want %v", cb.rescue, tc.wantRescue)
			}
		})
	}
}

func TestWatchAttemptAwaitResponseSuccessThenConnectionFailureKeepsFirstResult(t *testing.T) {
	inner := &fakeStream{}
	attempt, cb := newObservedAttempt(t, inner, context.Background())

	require.NoError(t, attempt.AwaitResponse(context.Background()), "healthy first response")
	inner.awaitErr = &transport.ConnectionFailureError{Cause: io.EOF}
	err := attempt.AwaitResponse(context.Background())
	require.ErrorIs(t, err, io.EOF, "second AwaitResponse = %v, want EOF cause preserved", err)
	require.Len(t, cb.dead, 1, "onDead calls = %v, want one explicit connection failure report", cb.dead)
	require.Equal(t, []bool{true}, cb.rescue, "a late CF must not consume the already-reported positive first result")
}

func TestPrimaryFirstWriteEOFRetriesOnH3(t *testing.T) {
	for _, tc := range []struct {
		name     string
		writeErr error
	}{
		{name: "bare EOF", writeErr: io.EOF},
		{name: "connection failure with EOF", writeErr: &transport.ConnectionFailureError{Cause: io.EOF}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primary := &fakeTransport{stream: &fakeStream{writeErr: tc.writeErr}}
			secondary := &fakeTransport{}
			tr := newTestTransport(primary, secondary, nil)
			t.Cleanup(func() { _ = tr.Close() })

			stream, err := tr.Open(context.Background(), transport.OpenRequest{})
			require.NoError(t, err, "Open")
			n, writeErr := stream.Write([]byte("bootstrap"))
			require.Equal(t, 0, n, "written bytes = %d, want 0", n)
			require.ErrorIs(t, writeErr, io.ErrClosedPipe, "write error = %v, want retryable ErrClosedPipe", writeErr)
			require.ErrorIs(t, writeErr, io.EOF, "write error = %v, want original EOF preserved", writeErr)
			require.True(t, tr.ctl.stateSnapshot().h2Down, "a first-write EOF must mark h2 down")

			_, err = tr.Open(context.Background(), transport.OpenRequest{})
			require.NoError(t, err, "rescue Open")
			require.EqualValues(t, 1, secondary.opened.Load(), "retry after first-write EOF must land on h3: secondary opened %d", secondary.opened.Load())
		})
	}
}

func TestLateWriteEOFDoesNotJudgeH2(t *testing.T) {
	inner := &fakeStream{writeErr: io.EOF}
	primary := &fakeTransport{stream: inner}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)
	t.Cleanup(func() { _ = tr.Close() })

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	stream.MarkBootstrapSent()

	n, writeErr := stream.Write([]byte("late"))
	require.Equal(t, 0, n, "written bytes = %d, want 0", n)
	require.ErrorIs(t, writeErr, io.EOF, "write error = %v, want EOF preserved", writeErr)
	require.NotErrorIs(t, writeErr, io.ErrClosedPipe, "a post-bootstrap write EOF must not gain a retryable marker")
	require.False(t, tr.ctl.stateSnapshot().h2Down, "a post-bootstrap ordinary write EOF must not mark h2 down")

	before := primary.opened.Load()
	next, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "second Open")
	_ = next.Close()
	require.False(t, primary.opened.Load() != before+1 || secondary.opened.Load() != 0, "next Open must stay on h2: primary=%d secondary=%d", primary.opened.Load(), secondary.opened.Load())
}

func TestLateWriteConnectionFailureWithEOFStillMarksH2Down(t *testing.T) {
	inner := &fakeStream{writeErr: &transport.ConnectionFailureError{Cause: io.EOF}}
	primary := &fakeTransport{stream: inner}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)
	t.Cleanup(func() { _ = tr.Close() })

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	stream.MarkBootstrapSent()

	_, writeErr := stream.Write([]byte("late"))
	require.ErrorIs(t, writeErr, io.EOF, "write error = %v, want EOF cause preserved", writeErr)
	require.NotErrorIs(t, writeErr, io.ErrClosedPipe, "a post-bootstrap write error must keep its original type")
	require.True(t, tr.ctl.stateSnapshot().h2Down, "an explicit connection failure with EOF after bootstrap must mark h2 down")
}

func TestRescueFirstWriteEOFCountsTowardCooldown(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	secondary := &fakeTransport{stream: &fakeStream{writeErr: io.EOF}}
	tr := newTestTransport(primary, secondary, nil)
	t.Cleanup(func() { _ = tr.Close() })

	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.Error(t, err, "the first Open must surface the h2 error")
	}
	for i := 1; i <= config.HTTP3RescueFailThreshold; i++ {
		stream, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "rescue Open %d", i)
		n, writeErr := stream.Write([]byte("bootstrap"))
		require.Equal(t, 0, n, "rescue write %d bytes = %d, want 0", i, n)
		require.ErrorIs(t, writeErr, io.ErrClosedPipe, "rescue write %d error = %v, want retryable ClosedPipe", i, writeErr)
		require.ErrorIs(t, writeErr, io.EOF, "rescue write %d error = %v, want EOF preserved", i, writeErr)
		if i < config.HTTP3RescueFailThreshold {
			require.Equal(t, i, tr.ctl.stateSnapshot().h3Failures, "h3Failures after %d first-write EOFs = %d", i, tr.ctl.stateSnapshot().h3Failures)
			require.False(t, tr.ctl.h3CoolingDown(), "h3 cooldown must not arm before the failure threshold")
		}
	}
	require.EqualValues(t, config.HTTP3RescueFailThreshold, secondary.opened.Load(), "h3 opened %d times, want %d", secondary.opened.Load(), config.HTTP3RescueFailThreshold)
	require.True(t, tr.ctl.h3CoolingDown(), "rescue first-write EOFs reaching the threshold must arm h3 cooldown")
	require.Equal(t, diag.H3StateCooling, tr.Stats().H3State, "H3State = %q, want cooling", tr.Stats().H3State)

	_, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.Error(t, err, "expected a fast failure while h3 is cooling down")
	require.EqualValues(t, config.HTTP3RescueFailThreshold, secondary.opened.Load(), "h3 must not be retried during cooldown: %d opens", secondary.opened.Load())
}

// h3 首写 EOF 的负反馈在 Write 返回前就已上报；随后会话层的 Abort 未被底层处理时
// 会置位 reported，但不能让已经上报过的失败被迟到的健康响应覆盖。
func TestRescueFirstWriteEOFThenUnhandledAbortKeepsNegativeFeedback(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	secondary := &fakeTransport{stream: &fakeStream{writeErr: io.EOF, retireSet: true, retireOK: false}}
	tr := newTestTransport(primary, secondary, nil)
	t.Cleanup(func() { _ = tr.Close() })

	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.Error(t, err, "the first Open must surface the h2 error")
	}
	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "rescue Open")
	_, writeErr := stream.Write([]byte("bootstrap"))
	require.ErrorIs(t, writeErr, io.ErrClosedPipe, "write error = %v, want retryable ClosedPipe", writeErr)
	require.Equal(t, 1, tr.ctl.stateSnapshot().h3Failures, "first-write EOF must report negative feedback before any abort")

	require.False(t, abortUnresponsive(stream), "fake inner retire should report unhandled")
	require.Equal(t, 1, tr.ctl.stateSnapshot().h3Failures, "an unhandled Abort must not erase the negative feedback already reported by the failed first write")

	require.NoError(t, stream.AwaitResponse(context.Background()), "late healthy AwaitResponse")
	require.Equal(t, 1, tr.ctl.stateSnapshot().h3Failures, "a late healthy response must not clear the already-consumed negative first result")
}

func TestUpgradeStreamFirstWriteEOFReportsFailure(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	h.secondary.stream = &fakeStream{writeErr: io.EOF}

	stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open during upgraded phase")
	n, writeErr := stream.Write([]byte("bootstrap"))
	require.Equal(t, 0, n, "written bytes = %d, want 0", n)
	require.ErrorIs(t, writeErr, io.ErrClosedPipe, "write error = %v, want retryable ClosedPipe", writeErr)
	require.ErrorIs(t, writeErr, io.EOF, "write error = %v, want EOF preserved", writeErr)
	require.Equal(t, 1, h.tr.ctl.stateSnapshot().upgradeFailStreak, "upgradeFailStreak after first-write EOF = %d, want 1", h.tr.ctl.stateSnapshot().upgradeFailStreak)
	require.Equal(t, upgradeUpgraded, phaseOf(h.tr), "phase = %v, want upgraded until the probe decides", phaseOf(h.tr))
	require.False(t, h.tr.ctl.h3CoolingDown(), "upgrade stream failures must not arm rescue cooldown")
}
