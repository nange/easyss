package http3

import (
	"net"
	"testing"

	"github.com/apernet/quic-go"
	qhttp3 "github.com/apernet/quic-go/http3"
	"github.com/stretchr/testify/require"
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
