package protocol

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFrameEncodeDecode(t *testing.T) {
	payload := []byte("hello world")
	f := NewFrameDATA(payload)

	buf := AppendFrame(nil, f)

	got, n, err := DecodeFrame(buf)
	require.NoError(t, err, "DecodeFrame")
	assert.Equal(t, len(buf), n, "consumed: got %d, want %d", n, len(buf))

	assert.Equal(t, FrameDATA, got.Type, "Type: got %d, want %d", got.Type, FrameDATA)
	assert.Equal(t, uint16(len(payload)), got.Length, "Length: got %d, want %d", got.Length, len(payload))
	assert.True(t, bytes.Equal(got.Payload, payload), "Payload: got %v, want %v", got.Payload, payload)
}

func TestAppendFrameDerivesLengthFromPayload(t *testing.T) {
	// Length 与 payload 不一致的 Frame（例如从线上解码出来的）也必须
	// 编码成格式正确的帧。
	f := Frame{Type: FrameDATA, Length: 99, Payload: []byte("abc")}
	buf := AppendFrame(nil, f)

	got, n, err := DecodeFrame(buf)
	require.NoError(t, err, "DecodeFrame")
	require.Equal(t, FrameHeaderSize+3, n, "consumed: got %d, want %d", n, FrameHeaderSize+3)
	assert.False(t, got.Type != FrameDATA || string(got.Payload) != "abc", "decoded %d/%q, want %d/%q", got.Type, got.Payload, FrameDATA, "abc")
}

func TestFrameHANDSHAKE(t *testing.T) {
	hs := Handshake{
		Version: Version3,
		Proto:   ProtoTCP,
		Method:  MethodAES256GCM,
		Target:  "example.com:443",
	}

	f := NewFrameHANDSHAKE(hs)
	assert.Equal(t, FrameHANDSHAKE, f.Type, "Type: got %d, want %d", f.Type, FrameHANDSHAKE)

	decoded, err := DecodeHandshake(f.Payload)
	require.NoError(t, err, "DecodeHandshake")

	assert.False(t, decoded.Version != hs.Version || decoded.Proto != hs.Proto || decoded.Method != hs.Method || decoded.Target != hs.Target, "handshake mismatch: got %+v, want %+v", decoded, hs)
}

func TestHandshakeMatchesEndpoint(t *testing.T) {
	hs := Handshake{Proto: ProtoTCP}
	assert.True(t, hs.MatchesEndpoint("/v3/tcp"), "expected match for /v3/tcp")
	assert.False(t, hs.MatchesEndpoint("/v3/udp"), "expected no match for /v3/udp")
}

func TestEncodeFrames(t *testing.T) {
	frames := []Frame{
		NewFrameDATA([]byte("hello")),
		NewFramePADDING(10),
		NewFrameFIN(),
	}
	plaintext := EncodeFrames(frames)

	remaining := plaintext
	var decoded []Frame
	for len(remaining) > 0 {
		f, n, err := DecodeFrame(remaining)
		require.NoError(t, err, "DecodeFrame")
		decoded = append(decoded, f)
		remaining = remaining[n:]
	}

	require.Len(t, decoded, 3, "got %d frames, want 3", len(decoded))
	assert.Equal(t, FrameDATA, decoded[0].Type, "frame 0 type: got %d, want %d", decoded[0].Type, FrameDATA)
	assert.Equal(t, FramePADDING, decoded[1].Type, "frame 1 type: got %d, want %d", decoded[1].Type, FramePADDING)
	assert.Equal(t, FrameFIN, decoded[2].Type, "frame 2 type: got %d, want %d", decoded[2].Type, FrameFIN)
}

func TestDATAGRAMFrame(t *testing.T) {
	payload := make([]byte, 1500)
	for i := range payload {
		payload[i] = byte(i % 256)
	}

	f := NewFrameDATAGRAM(payload)
	assert.Equal(t, FrameDATAGRAM, f.Type, "Type: got %d, want %d", f.Type, FrameDATAGRAM)
	assert.Equal(t, 1500, int(f.Length), "Length: got %d, want 1500", f.Length)
}

func TestFramePayloadConstructorsCopyInput(t *testing.T) {
	data := []byte("hello")
	dataFrame := NewFrameDATA(data)
	dgramFrame := NewFrameDATAGRAM(data)

	data[0] = 'x'

	require.Equal(t, "hello", string(dataFrame.Payload), "DATA payload was mutated: %q", dataFrame.Payload)
	require.Equal(t, "hello", string(dgramFrame.Payload), "DATAGRAM payload was mutated: %q", dgramFrame.Payload)
}
