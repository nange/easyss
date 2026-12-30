package failover

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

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
	h.tr.ctl.mu.Lock()
	h.tr.ctl.st.probeInFlight = true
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
	h.tr.ctl.st.probeInFlight = false
	h.tr.ctl.mu.Unlock()
	require.True(t, pending, "the hard failure must stay pending while another probe is in flight")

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
