package proxy

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/protocol"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// blockingStream 是一个 transport.Stream，其 Read 会阻塞直到 Close 被调用，
// 模拟一个从不应答的服务器（例如静默丢弃查询的上游 DNS 服务器）。
// Write 总是成功，因此 bootstrap 握手可以完成。
type blockingStream struct {
	transport.StreamBase

	mu     sync.Mutex
	closed bool
	wake   chan struct{}
}

func newBlockingStream() *blockingStream {
	return &blockingStream{wake: make(chan struct{})}
}

func (s *blockingStream) Read(p []byte) (int, error) {
	<-s.wake
	return 0, net.ErrClosed
}

func (s *blockingStream) Write(p []byte) (int, error) { return len(p), nil }

func (s *blockingStream) CloseWrite() error { return nil }

func (s *blockingStream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		close(s.wake)
	}
	return nil
}

func (s *blockingStream) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

var _ transport.Stream = (*blockingStream)(nil)

const testDNSRespTimeout = 200 * time.Millisecond

// newTimeoutTestServer 构建一个 Socks5Server：其代理 DNS 交换使用
// testDNSRespTimeout 作为响应读空闲超时，其传输层提供给定的流。
func newTimeoutTestServer(t *testing.T, streams []transport.Stream) *Socks5Server {
	t.Helper()
	h := newTestStreamHandler(&mockTransport{streams: streams})
	srv, err := NewSocks5Server(Socks5Options{
		ListenAddr: "127.0.0.1:0",
		Handler:    h,
		Method:     protocol.MethodAES256GCM,
		Timeouts: config.Timeouts{
			Base:       30 * time.Second,
			Dial:       10 * time.Second,
			StreamIdle: 30 * time.Second,
			DNSResp:    testDNSRespTimeout,
		},
	})
	require.NoError(t, err, "NewSocks5Server")
	return srv
}

func hasExchange(s *Socks5Server, key string) bool {
	_, ok := s.udp.exchangeFor(key)
	return ok
}

// waitExchangeReaped 轮询直到该键从会话池中消失（由 receiveLoop 退出时移除）
// 或截止时间到期。
func waitExchangeReaped(t *testing.T, s *Socks5Server, key string) {
	t.Helper()
	require.Eventually(t, func() bool {
		return !hasExchange(s, key)
	}, 2*time.Second, 10*time.Millisecond, "exchange %q not reaped within deadline", key)
}

// TestUDPExchangeDNSResponseTimeout 验证当 DNS 响应读空闲超时（dnsInterceptor.respTimeout）
// 到期后，没有服务器响应的
// 代理 DNS 交换会被关闭（流被关闭、键被移除），这样静默的上游 DNS 服务器就无法堆积
// HTTP/2 流和 receiveLoop 协程。
func TestUDPExchangeDNSResponseTimeout(t *testing.T) {
	bs := newBlockingStream()
	srv := newTimeoutTestServer(t, []transport.Stream{bs})

	key := "127.0.0.1:12345_8.8.8.8:53"
	ue, created, err := srv.udp.acquireExchange(context.Background(), key, "8.8.8.8:53", []byte("dns query payload"))
	require.NoError(t, err, "acquireExchange")
	require.True(t, created, "expected exchange to be created")

	go srv.udp.receiveLoop(ue, key, testDNSRespTimeout, nil)

	require.True(t, hasExchange(srv, key), "expected exchange to be registered before the timeout")

	waitExchangeReaped(t, srv, key)

	assert.True(t, bs.isClosed(), "expected exchange stream to be closed after response timeout")
}

// TestUDPExchangeNoTimeoutWhenDisabled 验证 respTimeout=0（非 DNS 的 UDP 路径）时，
// 即使超过 DNS 响应读空闲超时，交换也不会被处理：长时间的下行静默绝不能终止常规
// UDP 会话。
func TestUDPExchangeNoTimeoutWhenDisabled(t *testing.T) {
	bs := newBlockingStream()
	srv := newTimeoutTestServer(t, []transport.Stream{bs})

	key := "127.0.0.1:12345_8.8.8.8:443"
	ue, created, err := srv.udp.acquireExchange(context.Background(), key, "8.8.8.8:443", []byte("udp payload"))
	require.NoError(t, err, "acquireExchange")
	require.True(t, created, "expected exchange to be created")

	go srv.udp.receiveLoop(ue, key, 0, nil)

	require.Never(t, func() bool {
		return !hasExchange(srv, key) || bs.isClosed()
	}, testDNSRespTimeout*2, 10*time.Millisecond, "exchange was reaped or stream closed when response timeout is disabled")
	require.True(t, hasExchange(srv, key), "exchange must not be reaped when the response timeout is disabled")
	assert.False(t, bs.isClosed(), "stream must not be closed when the response timeout is disabled")

	// 收尾：关闭交换使阻塞的 receiveLoop 退出并清理键，然后等待协程结束。
	ue.Close() //nolint:errcheck
	waitExchangeReaped(t, srv, key)
}

// TestUDPResponseTimeoutSkipsFreshExchange 钉住回调的"回看最近收包"分支：AfterFunc 的
// 回调一旦开始执行，Reset 无法取消它；刚收到数据报的交换不得被这次超时关掉，否则后续
// Send 只会得到 ErrClosed，查询被静默丢弃。
func TestUDPResponseTimeoutSkipsFreshExchange(t *testing.T) {
	const timeout = time.Second
	ue := &UDPExchange{stream: newBlockingStream()}
	var lastRecv atomic.Int64

	lastRecv.Store(time.Now().UnixNano())
	newUDPResponseTimeout(ue, "fresh", timeout, &lastRecv)()
	require.False(t, ue.closed.Load(), "a freshly active exchange must not be closed by a late timeout callback")

	lastRecv.Store(time.Now().Add(-2 * timeout).UnixNano())
	newUDPResponseTimeout(ue, "idle", timeout, &lastRecv)()
	require.True(t, ue.closed.Load(), "an idle exchange must be closed by the timeout callback")
}
