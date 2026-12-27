package http3

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/transport"
)

func TestRoundTripDoesNotWrapCallerCancelOrRetiredSentinel(t *testing.T) {
	t.Parallel()
	dead := errors.New("connection dead")

	t.Run("caller canceled", func(t *testing.T) {
		t.Parallel()
		p := &quicPool{rt: &stubRoundTripper{err: context.Canceled}, failure: dead}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.test/", nil)
		require.NoError(t, err)

		_, err = p.RoundTrip(req)
		require.ErrorIs(t, err, context.Canceled)
		require.False(t, transport.IsConnectionFailure(err), "caller cancellation must not become a connection failure")
	})

	t.Run("dial retired", func(t *testing.T) {
		t.Parallel()
		p := &quicPool{rt: &stubRoundTripper{err: transport.ErrDialRetired}, failure: dead}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.test/", nil)
		require.NoError(t, err)

		_, err = p.RoundTrip(req)
		require.ErrorIs(t, err, transport.ErrDialRetired)
		require.False(t, transport.IsConnectionFailure(err), "pool retirement must not become a connection failure")
	})
}
