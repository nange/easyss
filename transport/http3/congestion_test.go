package http3

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"testing"

	qhttp3 "github.com/apernet/quic-go/http3"
	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/http3/congestion"
)

func TestNewRejectsInvalidCongestion(t *testing.T) {
	t.Parallel()

	tlsCfg := &tls.Config{NextProtos: []string{"h3"}}
	_, err := New(Config{TLSConfig: tlsCfg, Congestion: "cubic"})
	require.Error(t, err)

	tr, err := New(Config{TLSConfig: tlsCfg, Congestion: "brutal"})
	require.NoError(t, err, "client defaults provide brutal bandwidth")
	require.NoError(t, tr.Close())
}

type congestionTestAddr string

func (a congestionTestAddr) Network() string { return "udp" }
func (a congestionTestAddr) String() string  { return string(a) }

func newCongestionTestPool(t *testing.T) *quicPool {
	t.Helper()
	p := &quicPool{tr: &qhttp3.Transport{}}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func addCongestionTestConn(t *testing.T, p *quicPool, local string, cc *congestion.Conn) *managedQuicConn {
	t.Helper()
	require.True(t, p.install(nil, nil, nil, cc))
	p.mu.Lock()
	m := p.connMgr
	if m != nil {
		m.localAddr = local
	}
	p.mu.Unlock()
	require.NotNil(t, m)
	return m
}

func TestApplyPeerBPS(t *testing.T) {
	t.Parallel()

	f, err := congestion.New(congestion.Config{Mode: congestion.ModeAuto, MaxTxBPS: config.MbpsToBPS(30)})
	require.NoError(t, err)
	first := &managedQuicConn{cc: f.NewConn()}
	second := &managedQuicConn{cc: f.NewConn()}

	first.applyPeerBPS(2_500_000)
	require.Equal(t, uint64(2_500_000), first.peerBPS)
	require.Equal(t, uint64(2_500_000), first.cc.TargetBPS())
	require.Equal(t, config.MbpsToBPS(30), second.cc.TargetBPS(), "peer limit belongs to the connection that negotiated it")
	require.Zero(t, second.peerBPS)

	second.applyPeerBPS(2_500_000)
	require.Equal(t, uint64(2_500_000), second.peerBPS, "the same value must still apply to another connection")
	require.Equal(t, uint64(2_500_000), second.cc.TargetBPS())

	first.applyPeerBPS(100_000_000)
	require.Equal(t, config.MbpsToBPS(30), first.cc.TargetBPS(),
		"peer value above local max must be capped by local max")
	require.Equal(t, uint64(2_500_000), second.cc.TargetBPS(), "updating one connection must not touch another")
}

type stubRoundTripper struct {
	req  *http.Request
	resp *http.Response
	err  error
	conn net.Conn
}

func (s *stubRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	s.req = req
	if s.conn != nil {
		if trace := httptrace.ContextClientTrace(req.Context()); trace != nil && trace.GotConn != nil {
			trace.GotConn(httptrace.GotConnInfo{Conn: s.conn})
		}
	}
	return s.resp, s.err
}

func TestRoundTripNegotiatesBandwidth(t *testing.T) {
	t.Parallel()

	f, err := congestion.New(congestion.Config{
		Mode:     congestion.ModeAuto,
		MaxTxBPS: config.MbpsToBPS(30),
		MaxRxBPS: config.MbpsToBPS(50),
	})
	require.NoError(t, err)
	cc := f.NewConn()

	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}}
	resp.Header.Set(congestion.HeaderTX, "2500000")
	stub := &stubRoundTripper{
		conn: &lifecycleAddrConn{local: congestionTestAddr("test-conn")},
		resp: resp,
	}
	p := newCongestionTestPool(t)
	p.cfg = Config{MaxRxBPS: config.MbpsToBPS(50)}
	p.rt = stub
	addCongestionTestConn(t, p, "test-conn", cc)

	req, err := http.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil)
	require.NoError(t, err)
	got, err := p.RoundTrip(req)
	require.NoError(t, err)
	require.Same(t, resp, got)
	require.Equal(t, "6250000", stub.req.Header.Get(congestion.HeaderRX))
	require.Equal(t, config.MbpsToBPS(20), cc.TargetBPS())

	stub.resp = &http.Response{StatusCode: http.StatusOK, Header: http.Header{}}
	req, err = http.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil)
	require.NoError(t, err)
	_, err = p.RoundTrip(req)
	require.NoError(t, err)
	require.Equal(t, config.MbpsToBPS(20), cc.TargetBPS(), "missing x-es-tx must keep the previous target")
}

// 一代只允许一条物理连接：第二次安装必须被拒绝，迟到响应仍只更新原连接控制器。
func TestSecondConnectionInstallIsRejectedAndKeepsCurrentController(t *testing.T) {
	t.Parallel()

	f, err := congestion.New(congestion.Config{Mode: congestion.ModeAuto, MaxTxBPS: config.MbpsToBPS(30)})
	require.NoError(t, err)
	p := newCongestionTestPool(t)
	oldConn := addCongestionTestConn(t, p, "old", f.NewConn())

	started := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}
	resp.Header.Set(congestion.HeaderTX, strconv.FormatUint(config.MbpsToBPS(20), 10))
	p.rt = &gatedRoundTripper{
		conn:    &lifecycleAddrConn{local: congestionTestAddr("old")},
		started: started,
		release: release,
		resp:    resp,
	}

	type roundTripResult struct {
		resp *http.Response
		err  error
	}
	done := make(chan roundTripResult, 1)
	go func() {
		req, reqErr := http.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil)
		if reqErr != nil {
			done <- roundTripResult{err: reqErr}
			return
		}
		got, roundTripErr := p.RoundTrip(req)
		done <- roundTripResult{resp: got, err: roundTripErr}
	}()
	<-started

	require.False(t, p.install(nil, nil, nil, f.NewConn()), "a second physical connection must not be installed in one generation")
	p.mu.Lock()
	require.Same(t, oldConn, p.connMgr, "the original connection must remain the generation's only connection")
	p.mu.Unlock()
	require.Equal(t, int64(1), oldConn.inflight.Load(), "the in-flight request remains attached to the original connection")

	close(release)
	got := <-done
	require.NoError(t, got.err)
	require.Same(t, resp, got.resp)
	require.Equal(t, config.MbpsToBPS(20), oldConn.cc.TargetBPS(), "the late response must update the connection that carried it")
	stats, ok := p.CongestionStats()
	require.True(t, ok)
	require.Equal(t, config.MbpsToBPS(20), stats.TargetBPS)
	require.NoError(t, got.resp.Body.Close())
}

func TestStreamLevelRoundTripErrorIsNotConnectionFailure(t *testing.T) {
	t.Parallel()
	f, err := congestion.New(congestion.Config{Mode: congestion.ModeAuto, MaxTxBPS: config.MbpsToBPS(30)})
	require.NoError(t, err)
	p := newCongestionTestPool(t)
	addCongestionTestConn(t, p, "old", f.NewConn())
	p.rt = &stubRoundTripper{
		conn: &lifecycleAddrConn{local: congestionTestAddr("old")},
		err:  errors.New("request rejected"),
	}
	req, err := http.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil)
	require.NoError(t, err)
	_, err = p.RoundTrip(req)
	require.Error(t, err)
	require.False(t, transport.IsConnectionFailure(err), "a stream-level error must not be reported as a failed physical connection")
}

type gatedRoundTripper struct {
	conn    net.Conn
	started chan struct{}
	release chan struct{}
	resp    *http.Response
}

func (rt *gatedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if trace := httptrace.ContextClientTrace(req.Context()); trace != nil && trace.GotConn != nil {
		trace.GotConn(httptrace.GotConnInfo{Conn: rt.conn})
	}
	close(rt.started)
	<-rt.release
	return rt.resp, nil
}

func TestRoundTripWithoutRXAdvertisesNothing(t *testing.T) {
	t.Parallel()

	stub := &stubRoundTripper{resp: &http.Response{StatusCode: http.StatusOK, Header: http.Header{}}}
	p := &quicPool{cfg: Config{}, rt: stub}

	req, err := http.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil)
	require.NoError(t, err)
	_, err = p.RoundTrip(req)
	require.NoError(t, err)
	require.Empty(t, stub.req.Header.Get(congestion.HeaderRX))
}
