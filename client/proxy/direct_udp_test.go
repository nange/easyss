package proxy

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordingDialer 包装一个普通的 UDP dialer：记录每个拨号得到的连接，并延迟每次拨号，
// 使并发的数据报处理器在直连 UDP 中继路径的（查 map -> 拨号 -> 插入）窗口内重叠。
// 正确的 singleflight 只放一个 Dial 进入，测试侧无法用 barrier 等到第二个拨号，故保留固定窗口。
type recordingDialer struct {
	mu    sync.Mutex
	conns []net.Conn
	delay time.Duration
}

func (d *recordingDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	time.Sleep(d.delay)
	c, err := net.Dial(network, addr)
	if err == nil {
		d.mu.Lock()
		d.conns = append(d.conns, c)
		d.mu.Unlock()
	}
	return c, err
}

func (d *recordingDialer) dialed() []net.Conn {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]net.Conn(nil), d.conns...)
}

func newDirectUDPTestServer(t *testing.T, dial func(context.Context, string, string) (net.Conn, error)) *Socks5Server {
	t.Helper()
	h := newTestStreamHandler(&mockTransport{})
	srv, err := NewSocks5Server(Socks5Options{
		ListenAddr: "127.0.0.1:0",
		Handler:    h,
		Method:     protocol.MethodAES256GCM,
		Timeouts: config.Timeouts{
			Base:       30 * time.Second,
			Dial:       10 * time.Second,
			StreamIdle: 30 * time.Second,
		},
		DirectDialContext: dial,
	})
	require.NoError(t, err, "NewSocks5Server")
	t.Cleanup(func() { srv.udp.close() })
	return srv
}

// startSilentRemoteUDP 启动一个本地 UDP"远端"，它静默丢弃所有数据报，因此中继的读
// 循环不会收到数据、也就不会产生回包。用例仍然登记一个带真实 socket 的中继
// （见 newDisposableUDPRelay），使它具备完整的回包能力而不是靠"不会回包"侥幸通过。
func startSilentRemoteUDP(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err, "listen remote udp")
	t.Cleanup(func() { pc.Close() }) //nolint:errcheck
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	return pc.LocalAddr().String()
}

// TestDirectUDPRelayConcurrentDial 守住同一个 (client, target) 键并发时只拨一个 socket：
// 查 map 与插入之间的竞争会让孤儿 socket 的清理删掉仍在使用的条目，长流每约 60s 换一次 socket。
func TestDirectUDPRelayConcurrentDial(t *testing.T) {
	dst := startSilentRemoteUDP(t)

	d := &recordingDialer{delay: 80 * time.Millisecond}
	srv := newDirectUDPTestServer(t, d.dial)

	clientAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 43210}
	relay := newDisposableUDPRelay(t, srv, clientAddr)
	key := relay.directKey(clientAddr.String(), dst)

	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if err := srv.directUDPRelay(relay, dst, []byte{1}, clientAddr.String()); err != nil {
				assert.NoError(t, err, "directUDPRelay")
			}
		})
	}
	wg.Wait()

	{
		got := len(d.dialed())
		require.Equal(t, 1, got, "dialed %d UDP sockets for one session, want 1 (duplicate dial orphans a socket and its read goroutine)", got)
	}

	dc, ok := srv.udp.directFor(key)
	require.False(t, !ok || dc == nil, "direct UDP session not registered in the map")
}

// TestDirectUDPRelayStaleReadLoopKeepsLiveEntry 验证读循环为一个不再属于自己的 socket
// 退出时，绝不能删除活跃会话的 map 条目。修复前，循环的 defer 会盲目删除条目，
// 导致会话被静默丢弃，而其 socket 却继续残留。
func TestDirectUDPRelayStaleReadLoopKeepsLiveEntry(t *testing.T) {
	dst := startSilentRemoteUDP(t)

	d := &recordingDialer{delay: 0}
	srv := newDirectUDPTestServer(t, d.dial)

	clientAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 43211}
	relay := newDisposableUDPRelay(t, srv, clientAddr)
	key := relay.directKey(clientAddr.String(), dst)

	{
		err := srv.directUDPRelay(relay, dst, []byte{1}, clientAddr.String())
		require.NoError(t, err, "directUDPRelay")
	}
	live, ok := srv.udp.directFor(key)
	require.False(t, !ok || live == nil, "live session missing before stale loop test")

	// 一个同键但不属于 map 条目的过期 socket（这正是重复拨号竞争产生的结果）：
	// 它的读循环必须退出，且不得驱逐活跃会话。
	staleConn, err := srv.directDialContext(context.Background(), "udp", dst)
	require.NoError(t, err, "dial stale conn")
	stale := &directUDPConn{conn: staleConn}
	staleDone := make(chan struct{})
	go func() {
		defer close(staleDone)
		srv.directUDPReadLoop(relay, dst, key, stale)
	}()
	_ = staleConn.Close()

	select {
	case <-staleDone:
	case <-time.After(2 * time.Second):
		require.Fail(t, "stale read loop did not exit")
	}
	_, ok = srv.udp.directFor(key)
	require.True(t, ok, "stale read loop deleted the live session's map entry")

	// 阳性对照：所属读循环退出时仍必须清理自己的条目。
	_ = live.conn.Close()
	require.Eventually(t, func() bool {
		_, exists := srv.udp.directFor(key)
		return !exists
	}, 2*time.Second, 10*time.Millisecond, "owned read loop did not delete its map entry on exit")
}
