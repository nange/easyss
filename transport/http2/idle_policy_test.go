package http2

import (
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
)

func TestH2TransportLeavesIdleTimingToPolicy(t *testing.T) {
	tr := buildTransportWithGate(&retiredTestGen{}, nil, &utls.Config{},
		config.NewTimeouts(time.Second).Normalize(), nil)
	require.Zero(t, tr.IdleConnTimeout, "net/http must not keep a second idle timer inside the owner")
}
