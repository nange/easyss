package http2

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/transport/connpool"
)

type headerGateRoundTripper struct {
	trace    chan *httptrace.ClientTrace
	returned chan struct{}
}

func (rt *headerGateRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.trace <- httptrace.ContextClientTrace(req.Context())
	close(rt.returned)
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("")),
		Request:    req,
	}, nil
}

func TestNetHTTPPoolWaitsForHeaderBindingBeforeReturningResponse(t *testing.T) {
	t.Parallel()
	rt := &headerGateRoundTripper{
		trace:    make(chan *httptrace.ClientTrace, 1),
		returned: make(chan struct{}),
	}
	tr := &http.Transport{}
	tr.RegisterProtocol("bindingtest", rt)
	pool := &netHTTPPool{t: tr}
	ctx := connpool.WithStreamEvidence(context.Background(), &testStreamEvidence{})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "bindingtest://example/", nil)
	require.NoError(t, err)

	type result struct {
		resp *http.Response
		err  error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := pool.RoundTrip(req)
		done <- result{resp: resp, err: err}
	}()
	trace := <-rt.trace
	<-rt.returned
	require.NotNil(t, trace)
	require.NotNil(t, trace.WroteHeaders)
	select {
	case got := <-done:
		require.FailNowf(t, "response returned before WroteHeaders callback", "err = %v", got.err)
	case <-time.After(30 * time.Millisecond):
	}

	trace.WroteHeaders()
	select {
	case got := <-done:
		require.NoError(t, got.err)
		require.NotNil(t, got.resp)
		_ = got.resp.Body.Close()
	case <-time.After(2 * time.Second):
		require.FailNow(t, "RoundTrip did not return after header binding completed")
	}
}

type preWriteErrorRoundTripper struct{}

func (preWriteErrorRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("injected before headers")
}

func TestNetHTTPPoolDoesNotWaitForHeadersWhenRequestFailsBeforeWrite(t *testing.T) {
	t.Parallel()
	tr := &http.Transport{}
	tr.RegisterProtocol("bindingtest", preWriteErrorRoundTripper{})
	pool := &netHTTPPool{t: tr}
	ctx := connpool.WithStreamEvidence(context.Background(), &testStreamEvidence{})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "bindingtest://example/", nil)
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() {
		_, err := pool.RoundTrip(req)
		done <- err
	}()
	select {
	case err := <-done:
		require.ErrorContains(t, err, "injected before headers")
	case <-time.After(2 * time.Second):
		require.FailNow(t, "RoundTrip waited for a WroteHeaders callback that cannot run")
	}
}

func TestWithH2StreamEvidenceBindsFromWroteHeaderFieldBeforeWroteHeaders(t *testing.T) {
	t.Parallel()
	h, _ := newHealthForTest()
	tracked := &trackedConn{health: h}
	ev := &testStreamEvidence{}
	binding := newH2StreamBinding(ev)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://example/", nil)
	require.NoError(t, err)
	req = withH2StreamEvidence(req, binding)
	trace := httptrace.ContextClientTrace(req.Context())
	require.NotNil(t, trace)
	trace.GotConn(httptrace.GotConnInfo{Conn: tracked})
	trace.WroteHeaderField(":method", []string{http.MethodPost})

	h.observeWrite(testH2Preface)
	h.observeWrite(makeFrame(h2FrameHeaders, 0, 1, nil))
	require.True(t, binding.bound.Load(), "the stream must bind before WroteHeaders returns")
	require.Same(t, ev, h.streams[1])
	require.NotNil(t, h.bindings[1])
	require.Equal(t, 1, activeEvidenceForTest(h))
	select {
	case <-binding.headersDone:
		require.FailNow(t, "WroteHeaders finished before the callback ran")
	default:
	}

	trace.WroteHeaders()
	select {
	case <-binding.headersDone:
	case <-time.After(time.Second):
		require.FailNow(t, "WroteHeaders did not close the binding barrier")
	}
	require.Same(t, ev, h.streams[1])
	require.True(t, binding.bound.Load())
}
