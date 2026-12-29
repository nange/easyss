package failover

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/require"
)

type probeTestStream struct {
	data     []byte
	awaitErr error
	readErr  error
	closed   bool
}

func (s *probeTestStream) Read(p []byte) (int, error) {
	if len(s.data) > 0 {
		n := copy(p, s.data)
		s.data = s.data[n:]
		return n, nil
	}
	if s.readErr != nil {
		err := s.readErr
		s.readErr = nil
		return 0, err
	}
	return 0, io.EOF
}
func (s *probeTestStream) Write(p []byte) (int, error) { return len(p), nil }
func (s *probeTestStream) CloseWrite() error           { return nil }
func (s *probeTestStream) Close() error                { s.closed = true; return nil }

func (s *probeTestStream) AwaitResponse(context.Context) error { return s.awaitErr }
func (s *probeTestStream) ConnAlive(context.Context) (bool, bool) {
	return false, false
}
func (s *probeTestStream) MarkBootstrapSent()                    {}
func (s *probeTestStream) Draining() bool                        { return false }
func (s *probeTestStream) Abort(transport.AbortDisposition) bool { return false }

type probeTestTransport struct {
	stream transport.Attempt
	req    transport.OpenRequest
	opens  int
	// deadline 是最近一次 Open 收到的 ctx 截止时间，用来断言单次探测的预算。
	deadline time.Time
}

func (t *probeTestTransport) Open(ctx context.Context, req transport.OpenRequest) (transport.Attempt, error) {
	t.opens++
	t.req = req
	t.deadline, _ = ctx.Deadline()
	if t.stream == nil {
		return nil, errors.New("no stream")
	}
	return t.stream, nil
}
func (t *probeTestTransport) CloseIdle()                      {}
func (t *probeTestTransport) Close() error                    { return nil }
func (t *probeTestTransport) Stats() transport.TransportStats { return transport.TransportStats{} }

type probeSequenceTransport struct {
	streams []transport.Attempt
	reqs    []transport.OpenRequest
}

func (t *probeSequenceTransport) Open(_ context.Context, req transport.OpenRequest) (transport.Attempt, error) {
	t.reqs = append(t.reqs, req)
	if len(t.streams) == 0 {
		return nil, errors.New("no stream")
	}
	stream := t.streams[0]
	t.streams = t.streams[1:]
	return stream, nil
}
func (t *probeSequenceTransport) CloseIdle()                      {}
func (t *probeSequenceTransport) Close() error                    { return nil }
func (t *probeSequenceTransport) Stats() transport.TransportStats { return transport.TransportStats{} }

func TestProbeTransportMeasuresAndMarksProbeStream(t *testing.T) {
	stream := &probeTestStream{data: make([]byte, config.H3UpgradeProbeMinBody+1024)}
	tr := &probeTestTransport{stream: stream}

	out := probeTransport(context.Background(), tr, config.EndpointProbe, "token")
	require.Equal(t, probeOK, out.status, "probe status = %v, want OK", out.status)
	require.False(t, out.rtt <= 0 || out.bps <= 0, "probe outcome = %+v, want positive RTT and goodput", out)
	wantEndpoint := config.EndpointProbe + "?" + config.ProbeMultiplierQueryParam + "=" + strconv.Itoa(config.H3UpgradeProbeMultiplier)
	require.False(t, !tr.req.Probe || tr.req.Endpoint != wantEndpoint || tr.req.Salt != "token" || !tr.req.HighPriority, "probe OpenRequest = %+v, want Probe + endpoint %q + salt + priority", tr.req, wantEndpoint)
	require.True(t, stream.closed, "probe stream must be closed")
}

func TestProbeTransportClassifiesFailures(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		stream *probeTestStream
		want   probeStatus
	}{
		{
			name:   "unsupported endpoint",
			stream: &probeTestStream{awaitErr: &transport.ServerAnsweredWithPageError{ContentType: "text/html"}},
			want:   probeUnsupported,
		},
		{
			name:   "unexpected payload content type",
			stream: &probeTestStream{awaitErr: &transport.ProbeContentTypeError{ContentType: "application/json"}},
			want:   probeUnsupported,
		},
		{
			name:   "rate limited",
			stream: &probeTestStream{readErr: &transport.HandshakeRejectedError{StatusCode: http.StatusTooManyRequests, Status: "429"}},
			want:   probeRateLimited,
		},
		{
			name:   "missing endpoint",
			stream: &probeTestStream{awaitErr: &transport.HandshakeRejectedError{StatusCode: 404, Status: "404"}},
			want:   probeUnsupported,
		},
		{
			name:   "method unsupported",
			stream: &probeTestStream{awaitErr: &transport.HandshakeRejectedError{StatusCode: http.StatusMethodNotAllowed, Status: "405"}},
			want:   probeUnsupported,
		},
		{
			name:   "rejected",
			stream: &probeTestStream{awaitErr: &transport.HandshakeRejectedError{StatusCode: http.StatusBadRequest, Status: "400"}},
			want:   probeFailed,
		},
		{
			name:   "timeout",
			stream: &probeTestStream{awaitErr: context.DeadlineExceeded},
			want:   probeFailed,
		},
		{
			name:   "canceled is inconclusive",
			stream: &probeTestStream{awaitErr: context.Canceled},
			want:   probeInconclusive,
		},
		{
			name:   "short body is inconclusive",
			stream: &probeTestStream{data: []byte("short")},
			want:   probeInconclusive,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := &probeTestTransport{stream: tc.stream}
			{
				got := probeTransport(ctx, tr, config.EndpointProbe, "token")
				require.Equal(t, tc.want, got.status, "status = %v, want %v", got.status, tc.want)
			}
		})
	}
}

// 周期探针先以基础载荷预热建立连接，再用与 trial 相同的放大载荷（4×128KB）计时测量。
func TestProbePeriodicTransportWarmsThenMeasures(t *testing.T) {
	require.False(t, config.H3UpgradeProbeMultiplier != 4 || config.H3UpgradeProbeWarmupMultiplier != 1, "probe multipliers = measure %d, warmup %d; want 4 / 1", config.H3UpgradeProbeMultiplier, config.H3UpgradeProbeWarmupMultiplier)
	first := &probeTestStream{data: make([]byte, config.H3UpgradeProbeMinBody+1024)}
	second := &probeTestStream{data: make([]byte, config.H3UpgradeProbeMinBody+1024)}
	tr := &probeSequenceTransport{streams: []transport.Attempt{first, second}}

	out := probePeriodicTransport(context.Background(), tr, config.EndpointProbe, "token")
	require.Equal(t, probeOK, out.status, "probe status = %v, want OK", out.status)
	require.Len(t, tr.reqs, 2, "probe opens = %d, want warmup + measurement", len(tr.reqs))
	wantEndpoints := []string{
		config.EndpointProbe + "?" + config.ProbeMultiplierQueryParam + "=" + strconv.Itoa(config.H3UpgradeProbeWarmupMultiplier),
		config.EndpointProbe + "?" + config.ProbeMultiplierQueryParam + "=" + strconv.Itoa(config.H3UpgradeProbeMultiplier),
	}
	for i, req := range tr.reqs {
		wantEndpoint := wantEndpoints[i]
		require.False(t, !req.Probe || req.Endpoint != wantEndpoint || req.Salt != "token" || !req.HighPriority, "probe request %d = %+v, want Probe + endpoint %q + salt + priority", i, req, wantEndpoint)
	}
	require.False(t, !first.closed || !second.closed, "both warmup and measured streams must be closed")
}

func TestProbePeriodicTransportStopsOnWarmupFailure(t *testing.T) {
	first := &probeTestStream{awaitErr: &transport.ServerAnsweredWithPageError{ContentType: "text/html"}}
	second := &probeTestStream{data: make([]byte, config.H3UpgradeProbeMinBody+1024)}
	tr := &probeSequenceTransport{streams: []transport.Attempt{first, second}}

	out := probePeriodicTransport(context.Background(), tr, config.EndpointProbe, "token")
	require.Equal(t, probeUnsupported, out.status, "probe status = %v, want unsupported", out.status)
	require.Len(t, tr.reqs, 1, "probe opens = %d, want only the failed warmup", len(tr.reqs))
}

// 预热请求（mult=1）承担建连/握手与首 RTT，预算不能按载荷倍率缩到 ProbeTimeout；
// 正式测量仍按倍率同比例放大。
func TestProbeWarmupKeepsFullTimeoutBudget(t *testing.T) {
	warm := &probeTestTransport{stream: &probeTestStream{data: make([]byte, config.ProbePayloadSize)}}
	before := time.Now()
	{
		out := probeTransportMultiplier(context.Background(), warm, config.EndpointProbe, "token", config.H3UpgradeProbeWarmupMultiplier)
		require.Equal(t, probeOK, out.status, "warmup status = %v, want OK", out.status)
	}
	require.False(t, warm.deadline.IsZero(), "warmup Open received no deadline")
	{
		got := warm.deadline.Sub(before)
		require.GreaterOrEqual(t, got, config.H3UpgradeProbeTimeout-100*time.Millisecond, "warmup budget = %v, want at least H3UpgradeProbeTimeout=%v", got, config.H3UpgradeProbeTimeout)
	}

	measure := &probeTestTransport{stream: &probeTestStream{data: make([]byte, config.ProbePayloadSize*config.H3UpgradeProbeMultiplier)}}
	before = time.Now()
	{
		out := probeTransportMultiplier(context.Background(), measure, config.EndpointProbe, "token", config.H3UpgradeProbeMultiplier)
		require.Equal(t, probeOK, out.status, "measure status = %v, want OK", out.status)
	}
	{
		got := measure.deadline.Sub(before)
		require.False(t, got < config.H3UpgradeProbeTimeout-100*time.Millisecond || got > config.H3UpgradeProbeTimeout+time.Second, "measure budget = %v, want H3UpgradeProbeTimeout=%v", got, config.H3UpgradeProbeTimeout)
	}
}
