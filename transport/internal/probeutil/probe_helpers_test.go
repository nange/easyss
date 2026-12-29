package probeutil

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/require"
)

func TestPayloadTimeoutScalesWithMultiplier(t *testing.T) {
	{
		got := PayloadTimeout(0)
		require.Equal(t, config.ProbeTimeout, got, "PayloadTimeout(0) = %v, want %v", got, config.ProbeTimeout)
	}
	{
		got := PayloadTimeout(config.H3UpgradeProbeMultiplier)
		require.Equal(t, config.H3UpgradeProbeTimeout, got, "PayloadTimeout(%d) = %v, want config.H3UpgradeProbeTimeout=%v", config.H3UpgradeProbeMultiplier, got, config.H3UpgradeProbeTimeout)
	}
	{
		got := PayloadTimeout(config.ProbeMaxMultiplier + 10)
		require.Equal(t, testMaxPayloadTimeout(), got, "PayloadTimeout(over max) = %v, want clamped %v", got, testMaxPayloadTimeout())
	}
}

func testMaxPayloadTimeout() time.Duration {
	return config.ProbeTimeout * config.ProbeMaxMultiplier
}

func TestEndpointAndOpenRequestShareMultiplierContract(t *testing.T) {
	{
		got := EndpointWithMultiplier("/v3/probe", 4)
		require.Equal(t, "/v3/probe?mult=4", got, "endpoint = %q", got)
	}
	{
		got := EndpointWithMultiplier("/v3/probe?x=1", 1)
		require.Equal(t, "/v3/probe?x=1&mult=1", got, "endpoint with existing query = %q", got)
	}
	req := OpenRequest("/v3/probe", "token", config.H3UpgradeProbeMultiplier)
	require.False(t, req.Endpoint != "/v3/probe?mult=4" || req.Salt != "token" || !req.Probe || !req.HighPriority || req.Target != "probe", "OpenRequest = %+v", req)

	httpReq, err := HTTPRequest(context.Background(), http.MethodHead, "https://example.com", "/v3/probe", "token", "UA")
	require.NoError(t, err)
	require.False(t, httpReq.Method != http.MethodHead || httpReq.URL.String() != "https://example.com/v3/probe" ||
		httpReq.Header.Get(config.HeaderXES) != "token" || httpReq.Header.Get("Cache-Control") != "no-store" ||
		httpReq.Header.Get("User-Agent") != "UA", "HTTPRequest = %s %s headers=%v", httpReq.Method, httpReq.URL, httpReq.Header)
}

func TestClassifyError(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want Outcome
	}{
		{"ok", nil, OutcomeOK},
		{"fallback page", &transport.ServerAnsweredWithPageError{ContentType: "text/html"}, OutcomeUnsupported},
		{"wrong probe content type", &transport.ProbeContentTypeError{ContentType: "application/json"}, OutcomeUnsupported},
		{"probe endpoint missing", &transport.HandshakeRejectedError{StatusCode: http.StatusNotFound}, OutcomeUnsupported},
		{"probe method unsupported", &transport.HandshakeRejectedError{StatusCode: http.StatusMethodNotAllowed}, OutcomeUnsupported},
		{"rate limited", &transport.HandshakeRejectedError{StatusCode: http.StatusTooManyRequests}, OutcomeRateLimited},
		{"handshake rejected", &transport.HandshakeRejectedError{StatusCode: http.StatusBadRequest}, OutcomeFailed},
		{"caller canceled", context.Canceled, OutcomeInconclusive},
		{"generic failure", errors.New("reset"), OutcomeFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			{
				got := ClassifyError(tc.err)
				require.Equal(t, tc.want, got, "ClassifyError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestClassifyResponse(t *testing.T) {
	ok := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{"application/octet-stream; charset=binary"}},
		ContentLength: MinBodySize,
	}
	{
		got := ClassifyResponse(ok)
		require.Equal(t, ResponseOK, got, "ClassifyResponse(ok) = %v, want OK", got)
	}
	unsupported := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{"text/html"}},
		ContentLength: MinBodySize,
	}
	{
		got := ClassifyResponse(unsupported)
		require.Equal(t, ResponseUnsupported, got, "ClassifyResponse(html) = %v, want Unsupported", got)
	}
	for _, resp := range []*http.Response{
		{StatusCode: http.StatusNotFound, Header: ok.Header, ContentLength: MinBodySize},
		{StatusCode: http.StatusMethodNotAllowed, Header: ok.Header, ContentLength: MinBodySize},
	} {
		got := ClassifyResponse(resp)
		require.Equal(t, ResponseUnsupported, got, "ClassifyResponse(%+v) = %v, want Unsupported", resp, got)
	}
	for _, resp := range []*http.Response{
		nil,
		{StatusCode: http.StatusTooManyRequests, Header: ok.Header, ContentLength: MinBodySize},
		{StatusCode: http.StatusOK, Header: ok.Header, ContentLength: -1},
		{StatusCode: http.StatusOK, Header: ok.Header, ContentLength: MaxBodySize + 1},
	} {
		{
			got := ClassifyResponse(resp)
			require.Equal(t, ResponseInconclusive, got, "ClassifyResponse(%+v) = %v, want Inconclusive", resp, got)
		}
	}
}

type chunkReader struct {
	chunks [][]byte
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if len(r.chunks) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.chunks[0])
	r.chunks = r.chunks[1:]
	return n, nil
}

func TestReadPayloadMeasuresAfterFirstChunkAndHonorsContext(t *testing.T) {
	reader := &chunkReader{chunks: [][]byte{make([]byte, 8), make([]byte, 12), make([]byte, 20)}}
	var firstAt time.Time
	var first int64
	calls := 0
	got := ReadPayload(context.Background(), reader, func(n int64, at time.Time) {
		calls++
		first, firstAt = n, at
	})
	require.ErrorIs(t, got.Err, io.EOF, "ReadPayload = %+v, want io.EOF after the payload", got)
	require.EqualValues(t, 40, got.Total, "ReadPayload = %+v, want total 40", got)
	require.True(t, got.Timed, "ReadPayload = %+v, want Timed", got)
	require.EqualValues(t, 8, got.First, "ReadPayload = %+v, want first chunk 8", got)
	require.Equal(t, 1, calls, "ReadPayload = %+v, onFirst calls = %d, want 1", got, calls)
	require.True(t, got.FirstAt.Equal(firstAt), "ReadPayload = %+v, FirstAt = %v, want %v", got, got.FirstAt, firstAt)
	require.EqualValues(t, 8, first, "ReadPayload = %+v, onFirst first = %d, want 8", got, first)
	{
		speed := got.Goodput(firstAt.Add(time.Second))
		require.InDelta(t, 32, speed, 1e-9, "Goodput = %v, want 32 (exclude first 8-byte chunk)", speed)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reader = &chunkReader{chunks: [][]byte{make([]byte, 8), make([]byte, 20)}}
	got = ReadPayload(ctx, reader, func(int64, time.Time) { cancel() })
	require.ErrorIs(t, got.Err, context.Canceled, "ReadPayload after cancel = %+v, want context.Canceled after first chunk", got)
	require.EqualValues(t, 8, got.Total, "ReadPayload after cancel = %+v, want Total 8 after first chunk", got)
}
