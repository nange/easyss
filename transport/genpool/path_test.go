package genpool

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/transport"
)

func newControlledProbe() (chan chan pathProbeOutcome, func(context.Context) pathProbeOutcome) {
	calls := make(chan chan pathProbeOutcome, 8)
	return calls, func(context.Context) pathProbeOutcome {
		reply := make(chan pathProbeOutcome, 1)
		calls <- reply
		return <-reply
	}
}

func TestPathFailureUsesOneProbeAndWaitsForItsResult(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	calls, probe := newControlledProbe()
	g := newPathGuard(pathConfig{
		Clock: clock, Probe: probe, Timeout: time.Hour,
		BackoffMin: 10 * time.Second, BackoffMax: 40 * time.Second, StableAfter: 30 * time.Second,
	})
	t.Cleanup(g.close)

	g.noteFailure()
	g.noteFailure()
	reply := <-calls
	select {
	case <-calls:
		require.FailNow(t, "concurrent failures must share one probe")
	default:
	}

	waitCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, g.beforeOpen(waitCtx), context.DeadlineExceeded, "ordinary Open waits for confirmation")

	reply <- pathProbeReachable
	require.Eventually(t, func() bool { return g.beforeOpen(context.Background()) == nil }, time.Second, time.Millisecond)
	require.False(t, g.isDown())
}

func TestPathProbeFailureMarksDownAndRecoveryBacksOff(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	calls, probe := newControlledProbe()
	g := newPathGuard(pathConfig{
		Clock: clock, Probe: probe, Timeout: time.Hour,
		BackoffMin: 10 * time.Second, BackoffMax: 40 * time.Second, StableAfter: 30 * time.Second,
	})
	t.Cleanup(g.close)

	g.noteFailure()
	(<-calls) <- pathProbeUnreachable
	require.Eventually(t, g.isDown, time.Second, time.Millisecond)
	require.ErrorIs(t, g.beforeOpen(context.Background()), transport.ErrPathUnavailable)

	clock.Advance(9 * time.Second)
	select {
	case <-calls:
		require.FailNow(t, "recovery probe fired before backoff")
	default:
	}
	clock.Advance(time.Second)
	(<-calls) <- pathProbeUnreachable
	require.Eventually(t, g.isDown, time.Second, time.Millisecond)

	clock.Advance(10 * time.Second)
	select {
	case <-calls:
		require.FailNow(t, "second recovery used the un-doubled backoff")
	default:
	}
	clock.Advance(10 * time.Second)
	(<-calls) <- pathProbeReachable
	require.Eventually(t, func() bool { return g.beforeOpen(context.Background()) == nil }, time.Second, time.Millisecond)
}

func TestPathWithoutProbeUsesBoundedCooldownNotPathFailure(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	g := newPathGuard(pathConfig{
		Clock: clock, BackoffMin: 10 * time.Second, BackoffMax: 40 * time.Second, StableAfter: 30 * time.Second,
	})
	t.Cleanup(g.close)

	g.noteFailure()
	require.False(t, g.isDown(), "no probe means no path-failure verdict")
	waitCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, g.beforeOpen(waitCtx), context.DeadlineExceeded)

	clock.Advance(10 * time.Second)
	require.NoError(t, g.beforeOpen(context.Background()), "cooldown expiry permits one bounded trial generation")
}

func TestPathBackoffResetsOnlyAfterStableSuccess(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	calls, probe := newControlledProbe()
	g := newPathGuard(pathConfig{
		Clock: clock, Probe: probe, Timeout: time.Hour,
		BackoffMin: 10 * time.Second, BackoffMax: 40 * time.Second, StableAfter: 30 * time.Second,
	})
	t.Cleanup(g.close)

	g.noteFailure()
	(<-calls) <- pathProbeReachable
	require.Eventually(t, func() bool { return g.beforeOpen(context.Background()) == nil }, time.Second, time.Millisecond)
	g.mu.Lock()
	require.Equal(t, 10*time.Second, g.backoff)
	g.mu.Unlock()

	g.noteFailure()
	g.mu.Lock()
	require.Equal(t, 20*time.Second, g.backoff, "a failure soon after recovery must grow the backoff")
	g.mu.Unlock()
	(<-calls) <- pathProbeUnreachable
	require.Eventually(t, g.isDown, time.Second, time.Millisecond)
	clock.Advance(20 * time.Second)
	(<-calls) <- pathProbeReachable
	require.Eventually(t, func() bool { return g.beforeOpen(context.Background()) == nil }, time.Second, time.Millisecond)

	clock.Advance(30 * time.Second)
	g.noteFailure()
	g.mu.Lock()
	require.Equal(t, 10*time.Second, g.backoff, "a stable healthy window must reset the backoff")
	g.mu.Unlock()
	(<-calls) <- pathProbeReachable
	require.Eventually(t, func() bool { return g.beforeOpen(context.Background()) == nil }, time.Second, time.Millisecond)
}

func TestPathGuardCloseCancelsProbe(t *testing.T) {
	t.Parallel()
	entered := make(chan struct{})
	g := newPathGuard(pathConfig{Probe: func(ctx context.Context) pathProbeOutcome {
		close(entered)
		<-ctx.Done()
		return pathProbeInconclusive
	}})
	g.noteFailure()
	<-entered
	done := make(chan struct{})
	go func() {
		g.close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		require.FailNow(t, "Close did not cancel and wait for the confirmation probe")
	}
}
