package http3

import (
	"net"
	"testing"

	"github.com/apernet/quic-go"
	qhttp3 "github.com/apernet/quic-go/http3"
	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/transport"
)

// Close 与拨号是并发路径：握手收尾晚于 Close 时，这次拨号装进来的 socket 必须被拒收，
// 否则 UDP socket 与 quic.Transport 的收发 goroutine 再也没人能关。
func TestInstallAfterCloseIsRejected(t *testing.T) {
	p := &quicPool{tr: &qhttp3.Transport{}}
	{
		err := p.Close()
		require.NoError(t, err, "Close")
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err, "ListenPacket")
	t.Cleanup(func() { _ = pc.Close() })
	qt := &quic.Transport{Conn: pc}

	require.False(t, p.install(qt, pc, nil, nil), "a closed pool must not adopt a new socket")
	p.mu.Lock()
	require.Empty(t, p.conns, "a closed pool must not keep the socket")
	require.Nil(t, p.connMgr)
	p.mu.Unlock()
}

func TestQuicPoolClaimsOnlyOneDial(t *testing.T) {
	p := &quicPool{tr: &qhttp3.Transport{}}
	t.Cleanup(func() { _ = p.Close() })

	_, err := p.beginDial()
	require.NoError(t, err)
	require.True(t, p.Available(), "the first dial is in progress")
	_, err = p.beginDial()
	require.ErrorIs(t, err, transport.ErrPoolRetired, "a second dial in one generation must be rejected")
	p.dials.Done()
	require.False(t, p.Available())
	require.False(t, p.install(nil, nil, nil, nil), "an exhausted generation must not install a connection")
}
