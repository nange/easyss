package http2

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

func TestRoundTripDoesNotWrapRetiredSentinelAsConnectionFailure(t *testing.T) {
	t.Parallel()
	gate := &dialGate{used: true, dialing: true, failure: errors.New("connection dead")}
	tr := buildTransportWithGate(gate, nil, config.Timeouts{Base: time.Second, Dial: time.Second}.Normalize(), nil)
	p := &netHTTPPool{t: tr, gate: gate}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.test/", nil)
	require.NoError(t, err)

	_, err = p.RoundTrip(req)
	require.ErrorIs(t, err, transport.ErrPoolRetired)
	require.False(t, transport.IsConnectionFailure(err), "pool retirement must not become a connection failure")
}
