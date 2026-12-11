package http3

import (
	"crypto/tls"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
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

func TestApplyPeerBPS(t *testing.T) {
	t.Parallel()

	f, err := congestion.New(congestion.Config{Mode: congestion.ModeAuto, MaxTxBPS: config.MbpsToBPS(30)})
	require.NoError(t, err)
	cc := f.NewConn()
	p := &quicPool{cc: cc}

	p.applyPeerBPS(2_500_000)
	require.Equal(t, uint64(2_500_000), cc.TargetBPS())

	p.applyPeerBPS(100_000_000)
	require.Equal(t, config.MbpsToBPS(30), cc.TargetBPS(),
		"peer value above local max must be capped by local max")
}

type stubRoundTripper struct {
	req  *http.Request
	resp *http.Response
	err  error
}

func (s *stubRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	s.req = req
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
	stub := &stubRoundTripper{resp: resp}
	p := &quicPool{cfg: Config{MaxRxBPS: config.MbpsToBPS(50)}, cc: cc, rt: stub}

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

func TestRoundTripWithoutRXAdvertisesNothing(t *testing.T) {
	t.Parallel()

	f, err := congestion.New(congestion.Config{Mode: congestion.ModeAuto, MaxTxBPS: config.MbpsToBPS(30)})
	require.NoError(t, err)
	stub := &stubRoundTripper{resp: &http.Response{StatusCode: http.StatusOK, Header: http.Header{}}}
	p := &quicPool{cfg: Config{}, cc: f.NewConn(), rt: stub}

	req, err := http.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil)
	require.NoError(t, err)
	_, err = p.RoundTrip(req)
	require.NoError(t, err)
	require.Empty(t, stub.req.Header.Get(congestion.HeaderRX))
}
