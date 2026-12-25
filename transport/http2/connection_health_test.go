package http2

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/transport/connpool"
)

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

func newHealthForTest() (*h2ConnHealth, *connpool.Conn) {
	tok := connpool.NewConn(nopCloser{})
	return newH2ConnHealth(tok), tok
}

func activeEvidenceForTest(h *h2ConnHealth) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.activeEvidenceLocked()
}

func makeFrame(kind, flags byte, stream uint32, payload []byte) []byte {
	frame := make([]byte, h2FrameHeaderSize+len(payload))
	frame[0] = byte(len(payload) >> 16)
	frame[1] = byte(len(payload) >> 8)
	frame[2] = byte(len(payload))
	frame[3] = kind
	frame[4] = flags
	binary.BigEndian.PutUint32(frame[5:9], stream)
	copy(frame[h2FrameHeaderSize:], payload)
	return frame
}

func goAwayPayload(last uint32, code uint32) []byte {
	var p [8]byte
	binary.BigEndian.PutUint32(p[0:4], last&0x7fffffff)
	binary.BigEndian.PutUint32(p[4:8], code)
	return p[:]
}

var testH2Preface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

func openStreamForTest(h *h2ConnHealth, id uint32) {
	h.observeWrite(testH2Preface)
	h.observeWrite(makeFrame(h2FrameHeaders, 0, id, nil))
}

func TestConnHealthIgnoresIdleAndCompletedClose(t *testing.T) {
	t.Parallel()
	h, tok := newHealthForTest()
	openStreamForTest(h, 1)
	require.Equal(t, 1, activeEvidenceForTest(h))
	h.observeRead(makeFrame(h2FrameHeaders, h2FlagEndStream, 1, nil))
	h.observeRead(makeFrame(h2FrameHeaders, h2FlagEndStream, 3, nil)) // server trailers/extra END_STREAM on unknown stream
	require.Zero(t, activeEvidenceForTest(h))

	h.closing()
	h.readError(io.EOF)
	require.NoError(t, tok.Failure(), "complete streams and idle close must not be a failure")
	require.True(t, tok.Ended(), "a server-side close must still finish the connection evidence")
}

func TestConnHealthGracefulGoAwayDrainsUnprocessedStreams(t *testing.T) {
	t.Parallel()
	h, tok := newHealthForTest()
	openStreamForTest(h, 1)
	h.observeWrite(makeFrame(h2FrameHeaders, 0, 3, nil))

	// last=1: stream 3 was never processed and belongs to the graceful drain.
	h.observeRead(makeFrame(h2FrameGoAway, 0, 0, append(goAwayPayload(1, 0), []byte("debug-data")...)))
	h.observeRead(makeFrame(h2FrameData, h2FlagEndStream, 1, nil))
	h.closing()
	h.readError(io.EOF)
	require.NoError(t, tok.Failure(), "graceful GOAWAY plus completion of accepted streams is not a failure")
}

func TestConnHealthLateRequestAfterGracefulGoAwayIsNotCountedAsActive(t *testing.T) {
	t.Parallel()
	h, tok := newHealthForTest()
	h.observeRead(makeFrame(h2FrameGoAway, 0, 0, goAwayPayload(0, 0)))
	openStreamForTest(h, 1) // raced out after the server had already closed the door
	h.closing()
	require.NoError(t, tok.Failure(), "a stream opened after graceful GOAWAY is not an accepted in-flight stream")
}

// 本地环回下服务端可能先于写出方恢复执行而读回并完成响应；入站终态先到不能导致
// 后的出站 HEADERS 又把这条流登记为活跃。
func TestConnHealthInboundEndBeforeOutboundHeaderStaysCompleted(t *testing.T) {
	t.Parallel()
	h, tok := newHealthForTest()
	h.observeRead(makeFrame(h2FrameHeaders, h2FlagEndStream, 1, nil))
	openStreamForTest(h, 1)
	h.closing()
	require.NoError(t, tok.Failure(), "completed response raced ahead of outbound header observation")
}

func TestConnHealthEarlyTerminalSetIsBounded(t *testing.T) {
	t.Parallel()
	h, _ := newHealthForTest()
	for i := range 20_000 {
		id := uint32(1 + 2*i)
		h.observeRead(makeFrame(h2FrameHeaders, h2FlagEndStream, id, nil))
	}
	require.LessOrEqual(t, len(h.endedFirst), h2MaxEarlyEnded, "early terminal IDs from the peer must stay bounded")
}

type retryPartialWriteConn struct {
	net.Conn
	split   int
	written int
}

func (c *retryPartialWriteConn) Write(p []byte) (int, error) {
	c.written++
	if c.written == 1 {
		return c.split, os.ErrDeadlineExceeded
	}
	return len(p), nil
}

func TestConnHealthPartialDeadlineWriteRetryIsNotFailure(t *testing.T) {
	t.Parallel()
	h, tok := newHealthForTest()
	openStreamForTest(h, 1)
	frame := makeFrame(h2FrameHeaders, 0, 3, []byte("headers"))
	conn := &retryPartialWriteConn{split: 4}
	tracked := &trackedConn{Conn: conn, health: h}

	n, err := tracked.Write(frame)
	require.Equal(t, 4, n)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, tok.Failure(), "a retryable partial deadline write is not a connection failure")

	n, err = tracked.Write(frame[n:])
	require.NoError(t, err)
	require.Equal(t, len(frame)-4, n)
	require.NoError(t, tok.Failure())
	h.observeRead(makeFrame(h2FrameHeaders, h2FlagEndStream, 1, nil))
	h.observeRead(makeFrame(h2FrameHeaders, h2FlagEndStream, 3, nil))
	h.closing()
	require.NoError(t, tok.Failure(), "both streams completed normally after the retried write")
}

func TestConnHealthPartialOutboundHeadersFailOnIOError(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		terminate func(*h2ConnHealth)
	}{
		{"write error", func(h *h2ConnHealth) { h.writeError(io.ErrUnexpectedEOF) }},
		{"read error", func(h *h2ConnHealth) { h.readError(io.ErrUnexpectedEOF) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, tok := newHealthForTest()
			h.observeWrite(testH2Preface)
			frame := makeFrame(h2FrameHeaders, 0, 1, []byte("headers"))
			h.observeWrite(frame[:h2FrameHeaderSize-1])
			require.True(t, h.out.partial(), "test must stop inside the outbound frame header")
			require.Zero(t, activeEvidenceForTest(h), "an incomplete outbound header is not an active stream yet")
			require.NoError(t, tok.Failure(), "an unfinished frame alone is not failure evidence")

			tc.terminate(h)
			require.Error(t, tok.Failure(), "losing the connection inside a started outbound frame is a failure")
		})
	}
}

func TestConnHealthGracefulGoAwayWithPartialOutboundDataIsNotFailure(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		terminate func(*h2ConnHealth)
	}{
		{"write error", func(h *h2ConnHealth) { h.writeError(io.ErrUnexpectedEOF) }},
		{"read error", func(h *h2ConnHealth) { h.readError(io.EOF) }},
		{"close", func(h *h2ConnHealth) { h.closing() }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, tok := newHealthForTest()
			openStreamForTest(h, 1)
			data := makeFrame(h2FrameData, 0, 1, []byte("payload"))
			h.observeWrite(data[:h2FrameHeaderSize-1])
			h.observeRead(makeFrame(h2FrameGoAway, 0, 0, goAwayPayload(0, 0)))
			require.Zero(t, activeEvidenceForTest(h), "graceful GOAWAY drained the only stream")
			require.True(t, h.out.partial(), "test must leave an outbound DATA frame unfinished")

			tc.terminate(h)
			require.NoError(t, tok.Failure(), "graceful drain with a partially written outbound frame is not a failure")
		})
	}
}

func TestConnHealthGracefulGoAwayIgnoresLatePartialHeaders(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		terminate func(*h2ConnHealth)
	}{
		{"write error", func(h *h2ConnHealth) { h.writeError(io.ErrUnexpectedEOF) }},
		{"read error", func(h *h2ConnHealth) { h.readError(io.EOF) }},
		{"close", func(h *h2ConnHealth) { h.closing() }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, tok := newHealthForTest()
			h.observeRead(makeFrame(h2FrameGoAway, 0, 0, goAwayPayload(0, 0)))
			h.observeWrite(testH2Preface)
			frame := makeFrame(h2FrameHeaders, 0, 1, []byte("headers"))
			h.observeWrite(frame[:h2FrameHeaderSize-1])
			require.Zero(t, activeEvidenceForTest(h), "the late HEADERS was never accepted as an active stream")
			require.True(t, h.out.partial(), "test must leave a late outbound HEADERS unfinished")

			tc.terminate(h)
			require.NoError(t, tok.Failure(), "a request rejected by graceful GOAWAY is not an in-flight stream")
		})
	}
}

func TestConnHealthRetryablePartialWriteThenCloseIsNotFailure(t *testing.T) {
	t.Parallel()
	h, tok := newHealthForTest()
	h.observeWrite(testH2Preface)
	tracked := &trackedConn{
		Conn:   &retryPartialWriteConn{split: h2FrameHeaderSize - 1},
		health: h,
	}

	n, err := tracked.Write(makeFrame(h2FrameHeaders, 0, 1, []byte("headers")))
	require.Equal(t, h2FrameHeaderSize-1, n)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.True(t, h.out.partial(), "test must leave the retryable write inside a frame")
	require.NoError(t, tok.Failure())

	h.closing()
	require.NoError(t, tok.Failure(), "a retryable partial write must not become a failure on a later close")
}

type partialWriteErrorConn struct {
	net.Conn
	split int
}

func (c *partialWriteErrorConn) Write([]byte) (int, error) {
	return c.split, io.ErrUnexpectedEOF
}

func TestTrackedWritePartialOutboundHeaderFails(t *testing.T) {
	t.Parallel()
	h, tok := newHealthForTest()
	h.observeWrite(testH2Preface)
	tracked := &trackedConn{
		Conn:   &partialWriteErrorConn{split: h2FrameHeaderSize - 1},
		health: h,
	}

	n, err := tracked.Write(makeFrame(h2FrameHeaders, 0, 1, []byte("headers")))
	require.Equal(t, h2FrameHeaderSize-1, n)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.Zero(t, activeEvidenceForTest(h), "the stream is not registered before its HEADERS header is complete")
	require.Error(t, tok.Failure(), "a non-retryable partial write inside HEADERS must fail the connection")
}

func TestConnHealthGoAwayErrorCodeFailsConnection(t *testing.T) {
	t.Parallel()
	h, tok := newHealthForTest()
	openStreamForTest(h, 1)
	h.observeRead(makeFrame(h2FrameGoAway, 0, 0, goAwayPayload(1, 2)))
	require.Error(t, tok.Failure(), "GOAWAY with a non-zero error code is a connection failure")
}

func TestConnHealthServerResetEndsOnlyItsStream(t *testing.T) {
	t.Parallel()
	h, tok := newHealthForTest()
	openStreamForTest(h, 1)
	h.observeRead(makeFrame(h2FrameRSTStream, 0, 1, []byte{0, 0, 0, 8}))
	h.closing()
	require.NoError(t, tok.Failure(), "RST_STREAM followed by an idle close is not a connection failure")
}

func TestConnHealthReadFailureWithActiveStreamFailsBeforeH2Cleanup(t *testing.T) {
	t.Parallel()
	h, tok := newHealthForTest()
	openStreamForTest(h, 1)
	h.readError(io.ErrUnexpectedEOF)
	require.Error(t, tok.Failure(), "a raw connection error with an active stream must fail the connection")
}

func TestConnHealthTruncatedFrameFailsEvenWithoutActiveStream(t *testing.T) {
	t.Parallel()
	h, tok := newHealthForTest()
	h.observeWrite(testH2Preface)
	frame := makeFrame(h2FrameHeaders, h2FlagEndStream, 1, nil)
	h.observeRead(frame[:5])
	h.readError(io.ErrUnexpectedEOF)
	require.Error(t, tok.Failure(), "EOF inside a frame is a connection failure")
}

func TestConnHealthClosingWithActiveStreamFails(t *testing.T) {
	t.Parallel()
	h, tok := newHealthForTest()
	openStreamForTest(h, 1)
	h.closing()
	require.Error(t, tok.Failure(), "a connection closed under an active stream is a failure")
}

func TestConnHealthLocalAndIdleCloseNeverFails(t *testing.T) {
	t.Parallel()
	h, tok := newHealthForTest()
	openStreamForTest(h, 1)
	h.localCloseRequested()
	h.closing()
	h.readError(io.ErrClosedPipe)
	h.writeError(io.ErrClosedPipe)
	require.NoError(t, tok.Failure(), "an owner-requested close is not a failure even with active streams")
	require.True(t, tok.Ended(), "an owner-requested close must also finish subscriptions")
}

func TestConnHealthWriteFailureWithActiveStreamFails(t *testing.T) {
	t.Parallel()
	h, tok := newHealthForTest()
	openStreamForTest(h, 1)
	h.writeError(errors.New("socket write failed"))
	require.Error(t, tok.Failure(), "a write failure under an active stream must fail the connection")
}

func TestConnHealthParsesSplitPrefaceAndFrames(t *testing.T) {
	t.Parallel()
	h, tok := newHealthForTest()
	// Preface and request HEADERS arrive one byte at a time from the write loop.
	for _, b := range append(append([]byte{}, testH2Preface...), makeFrame(h2FrameHeaders, 0, 1, []byte("header-block"))...) {
		h.observeWrite([]byte{b})
	}
	// GOAWAY payload is split across the read loop; error code is in the last bytes.
	goAway := makeFrame(h2FrameGoAway, 0, 0, append(goAwayPayload(1, 2), []byte("debug")...))
	for i := range goAway {
		h.observeRead(goAway[i : i+1])
	}
	require.Error(t, tok.Failure(), "split GOAWAY frames must still be observed")
}

func TestConnHealthRequestHeaderWithEndStreamStillWaitsForResponse(t *testing.T) {
	t.Parallel()
	h, tok := newHealthForTest()
	h.observeWrite(testH2Preface)
	h.observeWrite(makeFrame(h2FrameHeaders, h2FlagEndStream, 1, []byte("headers")))
	h.closing()
	require.Error(t, tok.Failure(), "a request END_STREAM does not complete the exchange; response is still owed")
}
