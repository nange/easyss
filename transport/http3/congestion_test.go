package http3

import (
	"crypto/tls"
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
