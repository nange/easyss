package session

import (
	"testing"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewRequestDerivesEndpointFromProto(t *testing.T) {
	t.Parallel()

	cases := []struct {
		proto    protocol.Proto
		endpoint string
	}{
		{proto: protocol.ProtoTCP, endpoint: config.EndpointTCP},
		{proto: protocol.ProtoUDP, endpoint: config.EndpointUDP},
		{proto: protocol.ProtoICMP, endpoint: config.EndpointICMP},
	}
	for _, tc := range cases {
		t.Run(tc.endpoint, func(t *testing.T) {
			t.Parallel()

			req := NewRequest(tc.proto, "example.com:443", protocol.MethodAES256GCM)
			require.Equal(t, tc.endpoint, req.Endpoint(), "endpoint = %q, want %q", req.Endpoint(), tc.endpoint)
		})
	}

	{
		req := NewRequest(protocol.Proto(0), "example.com:443", protocol.MethodAES256GCM)
		assert.Empty(t, req.Endpoint(), "unknown proto endpoint = %q, want empty", req.Endpoint())
	}
}

func TestRequestConstructorsKeepEndpointAndProtoPaired(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		req  Request
	}{
		{name: "tcp", req: NewRequest(protocol.ProtoTCP, "example.com:443", protocol.MethodAES256GCM)},
		{name: "udp", req: NewRequest(protocol.ProtoUDP, "8.8.8.8:53", protocol.MethodAES256GCM)},
		{name: "icmp", req: NewRequest(protocol.ProtoICMP, "example.com", protocol.MethodAES256GCM)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := protocol.Handshake{Proto: tc.req.Proto}
			require.True(t, h.MatchesEndpoint(tc.req.Endpoint()), "endpoint %q does not match proto %d", tc.req.Endpoint(), tc.req.Proto)
		})
	}
}

func TestRequestBuilders(t *testing.T) {
	t.Parallel()

	base := NewRequest(protocol.ProtoTCP, "example.com:443", protocol.MethodAES256GCM)
	req := base.WithFrames(protocol.NewFrameDATA([]byte("hello"))).WithBatchWindow(1)

	require.False(t, len(base.Frames) != 0 || base.BatchWindowMS != 0, "builders must not mutate the receiver: frames=%d batch=%d", len(base.Frames), base.BatchWindowMS)
	{
		got, want := req.FirstPayloadBytes(), len("hello")
		assert.Equal(t, want, got, "firstPayloadBytes = %d, want %d", got, want)
	}
	assert.False(t, len(req.Frames) != 1 || string(req.Frames[0].Payload) != "hello", "frames = %v, want one DATA frame with payload %q", req.Frames, "hello")
	assert.Equal(t, 1, req.BatchWindowMS, "batchWindowMS = %d, want 1", req.BatchWindowMS)
	{
		got := (Request{}).FirstPayloadBytes()
		assert.Equal(t, 0, got, "empty request firstPayloadBytes = %d, want 0", got)
	}
}
