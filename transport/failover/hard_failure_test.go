package failover

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/require"
)

func TestUpgradeHandshakeTimeoutRequestsUrgentProbe(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	h.secondary.stream = &fakeStream{
		awaitErr: &transport.HandshakeRejectedError{
			StatusCode: http.StatusRequestTimeout,
			Status:     "408 Request Timeout",
		},
	}

	stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err)
	require.Error(t, stream.AwaitResponse(context.Background()))

	h.tr.ctl.mu.Lock()
	pending, streak := h.tr.ctl.st.probeUrgentPending, h.tr.ctl.st.upgradeFailStreak
	h.tr.ctl.mu.Unlock()
	require.True(t, pending, "a 408 must request an attribution probe without waiting for a second failure")
	require.Zero(t, streak, "the hard failure must be consumed by the probe request")
	require.NoError(t, stream.Close())
}

func TestUpgradeReadConnectionFailureAfterSuccessRequestsUrgentProbe(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	h.secondary.stream = &fakeStream{
		readErr: confirmedConnectionFailure(errors.New("no recent network activity")),
	}

	stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err)
	require.NoError(t, stream.AwaitResponse(context.Background()), "the first response succeeds")
	_, err = stream.Read(make([]byte, 8))
	require.Error(t, err)
	require.True(t, transport.IsConnectionFailure(err), "read error = %v, want connection failure", err)

	h.tr.ctl.mu.Lock()
	pending := h.tr.ctl.st.probeUrgentPending
	h.tr.ctl.mu.Unlock()
	require.True(t, pending, "a confirmed connection failure after the first success must still reach the controller")
	require.NoError(t, stream.Close())
}

func TestUpgradeAwaitConnectionFailureRequestsUrgentProbe(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	h.secondary.stream = &fakeStream{
		awaitErr: confirmedConnectionFailure(errors.New("connection lost")),
	}

	stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err)
	require.Error(t, stream.AwaitResponse(context.Background()))

	h.tr.ctl.mu.Lock()
	pending := h.tr.ctl.st.probeUrgentPending
	h.tr.ctl.mu.Unlock()
	require.True(t, pending, "a confirmed connection failure during await must request an attribution probe")
	require.NoError(t, stream.Close())
}

func TestUpgradeBootstrapWriteConnectionFailureRequestsUrgentProbe(t *testing.T) {
	tests := []struct {
		name   string
		stream *fakeStream
	}{
		{
			name: "connection failure",
			stream: &fakeStream{
				writeErr:    confirmedConnectionFailure(errors.New("connection lost")),
				rawWriteErr: true,
			},
		},
		{
			name:   "path unavailable",
			stream: &fakeStream{writeErr: errors.New("path unavailable")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newUpgradeHarness(t)
			h.startUpgraded(t, time.Now())
			h.secondary.stream = tt.stream

			stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
			require.NoError(t, err)
			_, err = stream.Write([]byte("bootstrap"))
			require.Error(t, err)

			h.tr.ctl.mu.Lock()
			pending := h.tr.ctl.st.probeUrgentPending
			h.tr.ctl.mu.Unlock()
			require.True(t, pending, "a bootstrap write connection failure must request an attribution probe")
			require.NoError(t, stream.Close())
		})
	}
}

func TestUpgradeConfigRejectionDoesNotRequestUrgentProbe(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	h.secondary.stream = &fakeStream{
		awaitErr: &transport.HandshakeRejectedError{
			StatusCode: http.StatusNotFound,
			Status:     "404 Not Found",
		},
	}

	stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err)
	err = stream.AwaitResponse(context.Background())
	require.True(t, transport.IsHandshakeRejected(err), "AwaitResponse error = %v, want a non-timeout handshake rejection", err)

	h.tr.ctl.mu.Lock()
	pending, streak := h.tr.ctl.st.probeUrgentPending, h.tr.ctl.st.upgradeFailStreak
	h.tr.ctl.mu.Unlock()
	require.False(t, pending, "configuration rejections must not request an attribution probe")
	require.Zero(t, streak)
	require.NoError(t, stream.Close())
}

func TestUpgradeHardFailureSurvivesSuccessWhileProbeInFlight(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	now := time.Now()
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.probeInFlight = true
	h.tr.ctl.st.lastProbeAt = now
	h.tr.ctl.st.probeUrgentBackoffUntil = time.Time{}
	h.tr.ctl.mu.Unlock()
	h.secondary.stream = &fakeStream{
		awaitErr: &transport.HandshakeRejectedError{
			StatusCode: http.StatusRequestTimeout,
			Status:     "408 Request Timeout",
		},
	}
	stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err)
	require.Error(t, stream.AwaitResponse(context.Background()))
	h.tr.ctl.mu.Lock()
	pending := h.tr.ctl.st.probeUrgentPending
	backoff := h.tr.ctl.st.probeUrgentBackoffUntil
	h.tr.ctl.st.probeInFlight = false
	h.tr.ctl.mu.Unlock()
	require.True(t, pending, "the hard failure must stay pending while another probe is in flight")
	require.False(t, backoff.Before(now.Add(config.H3UpgradeStreamProbeMinInterval)),
		"the next urgent probe must respect the minimum interval, backoff=%v", backoff)

	h.secondary.stream = &fakeStream{}
	okStream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err)
	require.NoError(t, okStream.AwaitResponse(context.Background()))
	h.tr.ctl.mu.Lock()
	pending = h.tr.ctl.st.probeUrgentPending
	h.tr.ctl.mu.Unlock()
	require.True(t, pending, "a later successful stream must not clear the pending hard failure")
	require.NoError(t, okStream.Close())
	require.NoError(t, stream.Close())
}

func TestUrgentBackoffSurvivesSuccessfulInFlightProbe(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	now := time.Now()
	h.tr.ctl.mu.Lock()
	s := &h.tr.ctl.st
	s.probeInFlight = true
	s.probeTaskID = 42
	s.probeRound = 7
	s.lastProbeAt = now
	s.probeUrgentBackoffUntil = time.Time{}
	phase := s.upgrade
	epoch := s.upgradeEpoch
	evidence := s.probeEvidence
	round := s.probeRound
	taskID := s.probeTaskID
	h.tr.ctl.mu.Unlock()

	h.secondary.stream = &fakeStream{
		awaitErr: &transport.HandshakeRejectedError{
			StatusCode: http.StatusRequestTimeout,
			Status:     "408 Request Timeout",
		},
	}
	stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err)
	require.Error(t, stream.AwaitResponse(context.Background()))
	h.tr.ctl.mu.Lock()
	pending := h.tr.ctl.st.probeUrgentPending
	backoff := h.tr.ctl.st.probeUrgentBackoffUntil
	h.tr.ctl.mu.Unlock()
	require.True(t, pending)
	require.False(t, backoff.Before(now.Add(config.H3UpgradeStreamProbeMinInterval)),
		"backoff after in-flight hard failure = %v, want at least the minimum interval", backoff)

	h.tr.ctl.sendWithEnv(probeFinished{
		taskID: taskID,
		round:  round,
		launch: probeRoundLaunch{phase: phase, epoch: epoch, evidence: evidence},
		result: probeResult{
			h2: outcomeOK(20<<10, 60*time.Millisecond),
			h3: outcomeOK(400<<10, 80*time.Millisecond),
		},
	}, h.tr.ctl.observeFull(now))
	h.tr.ctl.mu.Lock()
	pending = h.tr.ctl.st.probeUrgentPending
	backoff = h.tr.ctl.st.probeUrgentBackoffUntil
	h.tr.ctl.mu.Unlock()
	require.True(t, pending, "the hard failure must stay pending after the successful probe")
	require.False(t, backoff.Before(now.Add(config.H3UpgradeStreamProbeMinInterval)),
		"successful probe must not clear the pending urgent minimum interval, backoff=%v", backoff)
	require.NoError(t, stream.Close())
}

func TestRescueReadConnectionFailureDoesNotPauseH3(t *testing.T) {
	primary := &fakeTransport{stream: &fakeStream{}}
	secondary := &fakeTransport{stream: &fakeStream{}}
	tr := newTestTransport(primary, secondary, nil)
	t.Cleanup(func() { _ = tr.Close() })
	tr.ctl.reportH2Failure(routeStamp{h2Gen: 0}, errors.New("h2 blocked"))
	require.True(t, tr.ctl.stateSnapshot().h2Down)

	for range 2 {
		secondary.stream = &fakeStream{readErr: confirmedConnectionFailure(errors.New("connection lost"))}
		stream, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err)
		require.NoError(t, stream.AwaitResponse(context.Background()))
		_, err = stream.Read(make([]byte, 8))
		require.Error(t, err)
		require.NoError(t, stream.Close())
	}
	tr.ctl.mu.Lock()
	failures := tr.ctl.st.h3Failures
	tr.ctl.mu.Unlock()
	require.Zero(t, failures, "multiple streams on one dead rescue connection must not trip the h3 cooldown")
	require.False(t, tr.ctl.h3CoolingDown())
}

func TestRescueHandshakeTimeoutCountsOneFailure(t *testing.T) {
	primary := &fakeTransport{stream: &fakeStream{}}
	secondary := &fakeTransport{stream: &fakeStream{}}
	tr := newTestTransport(primary, secondary, nil)
	t.Cleanup(func() { _ = tr.Close() })
	tr.ctl.reportH2Failure(routeStamp{h2Gen: 0}, errors.New("h2 blocked"))
	secondary.stream = &fakeStream{awaitErr: &transport.HandshakeRejectedError{
		StatusCode: http.StatusRequestTimeout,
		Status:     "408 Request Timeout",
	}}

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err)
	require.Error(t, stream.AwaitResponse(context.Background()))
	tr.ctl.mu.Lock()
	failures := tr.ctl.st.h3Failures
	tr.ctl.mu.Unlock()
	require.Equal(t, 1, failures, "a 408 in rescue must still count as one h3 failure")
	require.False(t, tr.ctl.h3CoolingDown())
	require.NoError(t, stream.Close())
}
