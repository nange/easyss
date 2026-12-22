package proxy

import (
	"testing"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewStreamRequestDerivesEndpointFromProto(t *testing.T) {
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

			req := newStreamRequest(tc.proto, "example.com:443", protocol.MethodAES256GCM)
			require.Equal(t, tc.endpoint, req.endpoint, "endpoint = %q, want %q", req.endpoint, tc.endpoint)
		})
	}

	{
		req := newStreamRequest(protocol.Proto(0), "example.com:443", protocol.MethodAES256GCM)
		assert.Empty(t, req.endpoint, "unknown proto endpoint = %q, want empty", req.endpoint)
	}
}

func TestStreamRequestConstructorsKeepEndpointAndProtoPaired(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		req  streamRequest
	}{
		{name: "tcp", req: tcpStreamRequest("example.com:443", protocol.MethodAES256GCM)},
		{name: "udp", req: udpStreamRequest("8.8.8.8:53", protocol.MethodAES256GCM)},
		{name: "icmp", req: icmpStreamRequest("example.com", protocol.MethodAES256GCM)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := protocol.Handshake{Proto: tc.req.proto}
			require.True(t, h.MatchesEndpoint(tc.req.endpoint), "endpoint %q does not match proto %d", tc.req.endpoint, tc.req.proto)
		})
	}
}

func TestStreamRequestBuilders(t *testing.T) {
	t.Parallel()

	base := tcpStreamRequest("example.com:443", protocol.MethodAES256GCM)
	req := base.withFrames(protocol.NewFrameDATA([]byte("hello"))).withBatchWindow(1)

	require.False(t, len(base.frames) != 0 || base.batchWindowMS != 0, "builders must not mutate the receiver: frames=%d batch=%d", len(base.frames), base.batchWindowMS)
	{
		got, want := req.firstPayloadBytes(), len("hello")
		assert.Equal(t, want, got, "firstPayloadBytes = %d, want %d", got, want)
	}
	assert.False(t, len(req.frames) != 1 || string(req.frames[0].Payload) != "hello", "frames = %v, want one DATA frame with payload %q", req.frames, "hello")
	assert.Equal(t, 1, req.batchWindowMS, "batchWindowMS = %d, want 1", req.batchWindowMS)
	{
		got := (streamRequest{}).firstPayloadBytes()
		assert.Equal(t, 0, got, "empty request firstPayloadBytes = %d, want 0", got)
	}
}
