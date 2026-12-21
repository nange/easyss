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
)

func TestPayloadTimeoutScalesWithMultiplier(t *testing.T) {
	if got := PayloadTimeout(0); got != config.ProbeTimeout {
		t.Fatalf("PayloadTimeout(0) = %v, want %v", got, config.ProbeTimeout)
	}
	if got := PayloadTimeout(config.H3UpgradeProbeMultiplier); got != config.H3UpgradeProbeTimeout {
		t.Fatalf("PayloadTimeout(%d) = %v, want config.H3UpgradeProbeTimeout=%v",
			config.H3UpgradeProbeMultiplier, got, config.H3UpgradeProbeTimeout)
	}
	if got := PayloadTimeout(config.ProbeMaxMultiplier + 10); got != testMaxPayloadTimeout() {
		t.Fatalf("PayloadTimeout(over max) = %v, want clamped %v", got, testMaxPayloadTimeout())
	}
}

func testMaxPayloadTimeout() time.Duration {
	return config.ProbeTimeout * config.ProbeMaxMultiplier
}

func TestEndpointAndOpenRequestShareMultiplierContract(t *testing.T) {
	if got := EndpointWithMultiplier("/v3/probe", 4); got != "/v3/probe?mult=4" {
		t.Fatalf("endpoint = %q", got)
	}
	if got := EndpointWithMultiplier("/v3/probe?x=1", 1); got != "/v3/probe?x=1&mult=1" {
		t.Fatalf("endpoint with existing query = %q", got)
	}
	req := OpenRequest("/v3/probe", "token", config.H3UpgradeProbeMultiplier)
	if req.Endpoint != "/v3/probe?mult=4" || req.Salt != "token" || !req.Probe || !req.HighPriority || req.Target != "probe" {
		t.Fatalf("OpenRequest = %+v", req)
	}

	httpReq, err := HTTPRequest(context.Background(), http.MethodHead, "https://example.com", "/v3/probe", "token", "UA")
	if err != nil {
		t.Fatal(err)
	}
	if httpReq.Method != http.MethodHead || httpReq.URL.String() != "https://example.com/v3/probe" ||
		httpReq.Header.Get(config.HeaderXES) != "token" || httpReq.Header.Get("Cache-Control") != "no-store" ||
		httpReq.Header.Get("User-Agent") != "UA" {
		t.Fatalf("HTTPRequest = %s %s headers=%v", httpReq.Method, httpReq.URL, httpReq.Header)
	}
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
		{"rate limited", &transport.HandshakeRejectedError{StatusCode: http.StatusTooManyRequests}, OutcomeRateLimited},
		{"handshake rejected", &transport.HandshakeRejectedError{StatusCode: http.StatusBadRequest}, OutcomeFailed},
		{"caller canceled", context.Canceled, OutcomeInconclusive},
		{"generic failure", errors.New("reset"), OutcomeFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyError(tc.err); got != tc.want {
				t.Fatalf("ClassifyError(%v) = %v, want %v", tc.err, got, tc.want)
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
	if got := ClassifyResponse(ok); got != ResponseOK {
		t.Fatalf("ClassifyResponse(ok) = %v, want OK", got)
	}
	unsupported := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{"text/html"}},
		ContentLength: MinBodySize,
	}
	if got := ClassifyResponse(unsupported); got != ResponseUnsupported {
		t.Fatalf("ClassifyResponse(html) = %v, want Unsupported", got)
	}
	for _, resp := range []*http.Response{
		nil,
		{StatusCode: http.StatusTooManyRequests, Header: ok.Header, ContentLength: MinBodySize},
		{StatusCode: http.StatusOK, Header: ok.Header, ContentLength: -1},
		{StatusCode: http.StatusOK, Header: ok.Header, ContentLength: MaxBodySize + 1},
	} {
		if got := ClassifyResponse(resp); got != ResponseInconclusive {
			t.Fatalf("ClassifyResponse(%+v) = %v, want Inconclusive", resp, got)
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
	if got.Err != io.EOF || got.Total != 40 || !got.Timed || got.First != 8 || calls != 1 || !got.FirstAt.Equal(firstAt) || first != 8 {
		t.Fatalf("ReadPayload = %+v, first=%d firstAt=%v calls=%d", got, first, firstAt, calls)
	}
	if speed := got.Goodput(firstAt.Add(time.Second)); speed != 32 {
		t.Fatalf("Goodput = %v, want 32 (exclude first 8-byte chunk)", speed)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reader = &chunkReader{chunks: [][]byte{make([]byte, 8), make([]byte, 20)}}
	got = ReadPayload(ctx, reader, func(int64, time.Time) { cancel() })
	if !errors.Is(got.Err, context.Canceled) || got.Total != 8 {
		t.Fatalf("ReadPayload after cancel = %+v, want context.Canceled after first chunk", got)
	}
}
