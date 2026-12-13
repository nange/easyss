package congestion

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
)

func TestNewDefaultsAndValidation(t *testing.T) {
	t.Parallel()

	_, err := New(Config{})
	require.Error(t, err, "auto needs a resolved max tx bandwidth")

	f, err := New(Config{Mode: ModeAuto, MaxTxBPS: config.MbpsToBPS(30)})
	require.NoError(t, err)
	require.Equal(t, ModeAuto, f.Mode())
	require.Equal(t, config.MbpsToBPS(30), f.EffectiveMaxTxBPS())
	require.NotNil(t, f.NewConn().Controller())

	f, err = New(Config{Mode: ModeAuto, MaxTxBPS: config.MbpsToBPS(100)})
	require.NoError(t, err)
	require.Equal(t, config.MbpsToBPS(100), f.EffectiveMaxTxBPS())

	_, err = New(Config{Mode: ModeBrutal})
	require.Error(t, err)
	f, err = New(Config{Mode: ModeBrutal, MaxTxBPS: config.MbpsToBPS(100)})
	require.NoError(t, err)
	require.Equal(t, config.MbpsToBPS(100), f.EffectiveMaxTxBPS())

	f, err = New(Config{Mode: ModeBBR})
	require.NoError(t, err)
	require.Zero(t, f.EffectiveMaxTxBPS())
	require.NotNil(t, f.NewConn().Controller())

	_, err = New(Config{Mode: "cubic"})
	require.Error(t, err)
}

func TestHandleTargetBPS(t *testing.T) {
	t.Parallel()

	h := newHandle(config.MbpsToBPS(50))
	require.Equal(t, config.MbpsToBPS(50), h.TargetBPS())

	h.SetPeerBPS(config.MbpsToBPS(20))
	require.Equal(t, config.MbpsToBPS(20), h.TargetBPS())

	h.SetPeerBPS(config.MbpsToBPS(80))
	require.Equal(t, config.MbpsToBPS(50), h.TargetBPS(), "peer higher than local max must not raise the target")

	h.SetPeerBPS(0)
	require.Equal(t, config.MbpsToBPS(50), h.TargetBPS(), "zero peer value must be ignored")

	require.Zero(t, newHandle(0).TargetBPS())
}

func TestHandleLocalBinds(t *testing.T) {
	t.Parallel()

	h := newHandle(config.MbpsToBPS(50))
	require.True(t, h.LocalBinds(), "no peer declaration: local max binds")

	h.SetPeerBPS(config.MbpsToBPS(20))
	require.False(t, h.LocalBinds(), "smaller peer declaration binds the target")

	h.SetPeerBPS(config.MbpsToBPS(80))
	require.True(t, h.LocalBinds(), "peer above local max does not bind")

	require.True(t, newHandle(0).LocalBinds())
}

func TestParseBPSClamps(t *testing.T) {
	t.Parallel()

	for _, value := range []string{"", "  ", "abc", "0", "-1"} {
		_, ok := ParseBPS(value)
		require.False(t, ok, value)
	}

	bps, ok := ParseBPS("1000")
	require.True(t, ok)
	require.Equal(t, MinPeerBPS, bps)

	bps, ok = ParseBPS("999999999999")
	require.True(t, ok)
	require.Equal(t, MaxPeerBPS, bps)

	bps, ok = ParseBPS("6250000")
	require.True(t, ok)
	require.Equal(t, uint64(6_250_000), bps)
}

type fakeNegotiator struct {
	bps        uint64
	advertised uint64
}

func (f *fakeNegotiator) SetPeerBPS(bps uint64) { f.bps = bps }
func (f *fakeNegotiator) AdvertiseBPS() uint64  { return f.advertised }

func TestNegotiatorContext(t *testing.T) {
	t.Parallel()

	_, ok := NegotiatorFromContext(context.Background())
	require.False(t, ok)

	n := &fakeNegotiator{advertised: 5_000_000}
	ctx := WithNegotiator(context.Background(), n)
	got, ok := NegotiatorFromContext(ctx)
	require.True(t, ok)
	require.Same(t, n, got)

	rx := http.Header{}
	rx.Set(HeaderRX, "6250000")
	ApplyPeerRX(ctx, rx)
	require.Equal(t, uint64(6_250_000), n.bps)

	ApplyPeerRX(ctx, http.Header{})
	require.Equal(t, uint64(6_250_000), n.bps, "missing header must not change the target")

	header := http.Header{}
	SetAdvertiseHeader(ctx, header)
	require.Equal(t, "5000000", header.Get(HeaderTX))

	empty := &fakeNegotiator{}
	header = http.Header{}
	SetAdvertiseHeader(WithNegotiator(context.Background(), empty), header)
	require.Empty(t, header.Get(HeaderTX))
}

// auto 的探索上限只压目标，不改本端/对端语义：撤掉上限后要回到原来的 min 结果。
func TestHandleAutoCap(t *testing.T) {
	t.Parallel()

	h := newHandle(config.MbpsToBPS(200))
	h.SetCapBPS(config.MbpsToBPS(4))
	require.Equal(t, config.MbpsToBPS(4), h.TargetBPS())
	require.Equal(t, config.MbpsToBPS(200), h.RawTargetBPS())
	require.True(t, h.LocalBinds(), "探索上限不改变 local_binds 的语义")

	h.SetCapBPS(config.MbpsToBPS(500))
	require.Equal(t, config.MbpsToBPS(200), h.TargetBPS(), "cap above local max must not raise the target")
	require.Zero(t, h.CapBPS())

	h.SetCapBPS(config.MbpsToBPS(4))
	h.SetPeerBPS(config.MbpsToBPS(2))
	require.Equal(t, config.MbpsToBPS(2), h.TargetBPS(), "peer declaration below the cap still wins")

	h.SetCapBPS(0)
	require.Equal(t, config.MbpsToBPS(2), h.TargetBPS())
	require.False(t, h.LocalBinds(), "peer declaration still binds after the cap is gone")
}

// Conn.handle 在 bbr 模式下是 nil，SetCapBPS 必须和同包其它方法一样对 nil 安全。
func TestHandleNilCapIsSafe(t *testing.T) {
	t.Parallel()

	var h *Handle
	h.SetCapBPS(1)
	require.Zero(t, h.CapBPS())
	require.Zero(t, h.TargetBPS())
	require.Zero(t, h.RawTargetBPS())
	require.True(t, h.LocalBinds())
}
