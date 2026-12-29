package proxy

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestUDPPoolKeysIncludeRelayID 固定会话池键按 ASSOCIATE 隔离：同一个本地源地址被新
// relay 复用时，旧 relay 的 proxy/direct/DNS 条目都不能被命中。
func TestUDPPoolKeysIncludeRelayID(t *testing.T) {
	t.Parallel()

	src := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 43210}
	const dst = "142.250.0.1:443"
	r1 := &udpRelay{id: 1}
	r2 := &udpRelay{id: 2}

	tests := []struct {
		name string
		k1   string
		k2   string
	}{
		{"direct", r1.directKey(src.String(), dst), r2.directKey(src.String(), dst)},
		{"proxy", r1.proxyKey(src.String(), dst), r2.proxyKey(src.String(), dst)},
		{"dns", dnsExchangeKey(r1.id, src, "8.8.8.8:53"), dnsExchangeKey(r2.id, src, "8.8.8.8:53")},
	}
	for _, tc := range tests {
		assert.NotEqual(t, tc.k2, tc.k1, "%s key collides across relay IDs: %q", tc.name, tc.k1)
	}
}

func TestUDPPoolRemoveRelayOnlyDropsItsEntries(t *testing.T) {
	t.Parallel()

	p := newUDPPool(udpPoolOptions{IdleTimeout: time.Minute})
	t.Cleanup(p.close)

	src := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 43210}
	r1 := &udpRelay{id: 11}
	r2 := &udpRelay{id: 12}

	r1Proxy := r1.proxyKey(src.String(), "198.51.100.1:443")
	r1DNS := dnsExchangeKey(r1.id, src, "8.8.8.8:53")
	r2Proxy := r2.proxyKey(src.String(), "198.51.100.1:443")
	p.exchanges[r1Proxy] = newUDPExchangeForTest(newBlockingStream())
	p.exchanges[r1DNS] = newUDPExchangeForTest(newBlockingStream())
	p.exchanges[r2Proxy] = newUDPExchangeForTest(newBlockingStream())

	r1Direct := r1.directKey(src.String(), "198.51.100.2:443")
	r2Direct := r2.directKey(src.String(), "198.51.100.2:443")
	c1a, c1b := net.Pipe()
	c2a, c2b := net.Pipe()
	t.Cleanup(func() {
		_ = c1b.Close()
		_ = c2b.Close()
	})
	p.direct[r1Direct] = &directUDPConn{conn: c1a}
	p.direct[r2Direct] = &directUDPConn{conn: c2a}

	p.removeRelay(r1.id)

	for _, key := range []string{r1Proxy, r1DNS} {
		{
			_, ok := p.exchanges[key]
			assert.False(t, ok, "exchange %q of the removed relay is still registered", key)
		}
	}
	{
		_, ok := p.direct[r1Direct]
		assert.False(t, ok, "direct session %q of the removed relay is still registered", r1Direct)
	}
	{
		_, ok := p.exchanges[r2Proxy]
		assert.True(t, ok, "exchange %q of another relay was removed", r2Proxy)
	}
	{
		_, ok := p.direct[r2Direct]
		assert.True(t, ok, "direct session %q of another relay was removed", r2Direct)
	}
}

// TestDirectUDPNewRelayDoesNotReuseOldSessionAfterSourcePortReuse 复现端口复用竞态：
// 旧 relay 的池条目尚未清理（旧 relay socket 已关闭）时，新 relay 用同一客户端源地址
// 访问同一目标，必须创建自己的直连会话并收到回包，不能命中旧条目。
func TestDirectUDPNewRelayDoesNotReuseOldSessionAfterSourcePortReuse(t *testing.T) {
	echoAddr, stopEcho := startUDPEcho(t)
	defer stopEcho()

	srv := newDirectUDPTestServer(t, func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	})

	clientConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err, "listen client udp")
	t.Cleanup(func() { _ = clientConn.Close() })
	clientAddr := clientConn.LocalAddr().(*net.UDPAddr)

	oldRelay := newDisposableUDPRelay(t, srv, clientAddr)
	oldKey := oldRelay.directKey(clientAddr.String(), echoAddr)
	{
		err := srv.directUDPRelay(oldRelay, echoAddr, []byte("old"), clientAddr.String())
		require.NoError(t, err, "directUDPRelay(old)")
	}
	{
		got := readDirectUDPReply(t, clientConn, echoAddr)
		require.Equal(t, "old", got, "old relay reply = %q, want %q", got, "old")
	}
	oldDC, ok := srv.udp.directFor(oldKey)
	require.True(t, ok, "old direct session not registered")

	// 旧 relay 的 UDP socket 已随控制连接结束，但池条目还在清理前的宽限窗口里。
	{
		err := oldRelay.socket.Close()
		require.NoError(t, err, "close old relay socket")
	}

	newRelay := newDisposableUDPRelay(t, srv, clientAddr)
	require.NotEqual(t, oldRelay.id, newRelay.id, "new relay reused relay id %d", newRelay.id)
	newKey := newRelay.directKey(clientAddr.String(), echoAddr)
	require.NotEqual(t, oldKey, newKey, "new relay reused pool key %q", newKey)
	{
		err := srv.directUDPRelay(newRelay, echoAddr, []byte("new"), clientAddr.String())
		require.NoError(t, err, "directUDPRelay(new)")
	}
	{
		got := readDirectUDPReply(t, clientConn, echoAddr)
		require.Equal(t, "new", got, "new relay reply = %q, want %q", got, "new")
	}
	newDC, ok := srv.udp.directFor(newKey)
	require.False(t, !ok || newDC == nil, "new direct session not registered")
	require.NotSame(t, oldDC, newDC, "new relay reused the old direct session")

	srv.udp.removeRelay(oldRelay.id)
	{
		_, ok := srv.udp.directFor(oldKey)
		require.False(t, ok, "old relay cleanup left its direct session behind")
	}
	{
		_, ok := srv.udp.directFor(newKey)
		require.True(t, ok, "old relay cleanup removed the new relay's direct session")
	}

	{
		err := srv.directUDPRelay(newRelay, echoAddr, []byte("again"), clientAddr.String())
		require.NoError(t, err, "directUDPRelay(new, again)")
	}
	{
		got := readDirectUDPReply(t, clientConn, echoAddr)
		require.Equal(t, "again", got, "new relay reply after old cleanup = %q, want %q", got, "again")
	}
}

func readDirectUDPReply(t *testing.T, conn *net.UDPConn, wantTarget string) string {
	t.Helper()
	{
		err := conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		require.NoError(t, err, "set read deadline")
	}
	buf := make([]byte, 4096)
	n, _, err := conn.ReadFromUDP(buf)
	require.NoError(t, err, "read relayed reply")
	target, data := parseUDPFrame(t, buf[:n])
	require.Equal(t, wantTarget, target, "reply target = %q, want %q", target, wantTarget)
	return string(data)
}

func udpPoolCounts(s *Socks5Server) (exchanges, direct int) {
	s.udp.mu.RLock()
	defer s.udp.mu.RUnlock()
	return len(s.udp.exchanges), len(s.udp.direct)
}
