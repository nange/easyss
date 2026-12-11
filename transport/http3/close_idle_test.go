package http3

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	qhttp3 "github.com/apernet/quic-go/http3"
	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

// 关闭必须等到响应体结束：http3.Transport 在响应头到达时就把请求数清零，正在流式
// 读响应体的连接会被它整条关掉（CONNECTION_CLOSE 0x0），同连接所有流一起断。
func TestCloseIdleConnectionsKeepsStreamingConnection(t *testing.T) {
	t.Parallel()

	p := &quicPool{rt: &stubRoundTripper{resp: &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader("payload")),
	}}}
	req, err := http.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil)
	require.NoError(t, err)

	resp, err := p.RoundTrip(req)
	require.NoError(t, err)
	require.Equal(t, int64(1), p.inflight.Load(), "the response body is still streaming")

	// tr 留 nil 当哨兵：守卫失效时会直接 panic，测试因此失败。
	p.CloseIdleConnections()

	got, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "payload", string(got))
	require.Equal(t, int64(0), p.inflight.Load(), "EOF releases the generation")

	p.tr = &qhttp3.Transport{}
	p.CloseIdleConnections()
}

func TestCloseIdleConnectionsReleasedOnBodyClose(t *testing.T) {
	t.Parallel()

	p := &quicPool{rt: &stubRoundTripper{resp: &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader("payload")),
	}}}
	req, err := http.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil)
	require.NoError(t, err)

	resp, err := p.RoundTrip(req)
	require.NoError(t, err)
	require.Equal(t, int64(1), p.inflight.Load())

	require.NoError(t, resp.Body.Close())
	require.NoError(t, resp.Body.Close())
	require.Equal(t, int64(0), p.inflight.Load(), "Close must release exactly once")
}

// 响应头之前出错时不能把计数留在 1：那一代从此再也不会被回收。
func TestRoundTripErrorReleasesInflight(t *testing.T) {
	t.Parallel()

	p := &quicPool{rt: &stubRoundTripper{err: io.ErrUnexpectedEOF}}
	req, err := http.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil)
	require.NoError(t, err)

	_, err = p.RoundTrip(req)
	require.Error(t, err)
	require.Equal(t, int64(0), p.inflight.Load())
}

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

// 读错误是这条流的终态：调用方不 Close 也必须归还计数，否则这一代的空闲回收永久失效。
func TestReadErrorReleasesInflight(t *testing.T) {
	t.Parallel()

	p := &quicPool{rt: &stubRoundTripper{resp: &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       io.NopCloser(failingReader{err: io.ErrUnexpectedEOF}),
	}}}
	req, err := http.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil)
	require.NoError(t, err)

	resp, err := p.RoundTrip(req)
	require.NoError(t, err)
	require.Equal(t, int64(1), p.inflight.Load())

	_, err = io.ReadAll(resp.Body)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.Equal(t, int64(0), p.inflight.Load(), "a read error ends the stream even without Close")
}

func readWithinTimeout(t *testing.T, r io.Reader, n int) []byte {
	t.Helper()
	type result struct {
		buf []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		buf := make([]byte, n)
		_, err := io.ReadFull(r, buf)
		done <- result{buf: buf, err: err}
	}()
	select {
	case got := <-done:
		require.NoError(t, got.err)
		return got.buf
	case <-time.After(10 * time.Second):
		t.Fatalf("reading %d bytes timed out", n)
		return nil
	}
}

// startStreamingH3Server 起一个本地 h3 服务端：读 4 字节回 "pong" 并 flush，
// release 之后再回 "tail"，用来验证"响应体流动中"的连接存活。
func startStreamingH3Server(t *testing.T) (int, func()) {
	t.Helper()
	cert := selfSignedCert(t)
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	tail := make(chan struct{})
	var once sync.Once
	srv := &qhttp3.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			buf := make([]byte, 4)
			if _, err := io.ReadFull(r.Body, buf); err != nil {
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("pong"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-tail
			_, _ = w.Write([]byte("tail"))
		}),
		TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}},
		QUICConfig: &quic.Config{},
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.LocalAddr().(*net.UDPAddr).Port, func() { once.Do(func() { close(tail) }) }
}

// 适配器守卫的回归锁：不经过引擎的 active 判断，直接对这一代的池下发。
func TestQuicPoolCloseIdleKeepsStreamingBody(t *testing.T) {
	port, release := startStreamingH3Server(t)
	p := &quicPool{cfg: Config{ServerURL: fmt.Sprintf("https://127.0.0.1:%d", port)}}
	p.tr = &qhttp3.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 测试服务器自签证书
			NextProtos:         []string{"h3"},
		},
		QUICConfig: &quic.Config{KeepAlivePeriod: config.HTTP3KeepAlivePeriod},
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, quicCfg *quic.Config) (*quic.Conn, error) {
			return p.dial(ctx, addr, tlsCfg, quicCfg)
		},
	}
	p.rt = p.tr
	t.Cleanup(func() { _ = p.Close() })

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		p.cfg.ServerURL+config.EndpointTCP, strings.NewReader("ping"))
	require.NoError(t, err)
	resp, err := p.RoundTrip(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	require.Equal(t, []byte("pong"), readWithinTimeout(t, resp.Body, 4))

	p.CloseIdleConnections()

	release()
	require.Equal(t, []byte("tail"), readWithinTimeout(t, resp.Body, 4))
}

// 请求上下文结束是兜底的归还时机：调用方既不读也不关时，这一代的回收也不能永久失效。
func TestRequestCancelReleasesInflight(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	p := &quicPool{rt: &stubRoundTripper{resp: &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader("payload")),
	}}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.com/v3/tcp", nil)
	require.NoError(t, err)

	resp, err := p.RoundTrip(req)
	require.NoError(t, err)
	require.Equal(t, int64(1), p.inflight.Load())

	cancel()
	require.Eventually(t, func() bool { return p.inflight.Load() == 0 },
		time.Second, 10*time.Millisecond, "cancelling the request must release the generation")

	require.NoError(t, resp.Body.Close())
	require.Equal(t, int64(0), p.inflight.Load(), "release must stay idempotent")
}

// 复刻线上事故：下载（响应体持续流动）期间，客户端每 8×timeout 一次的 CloseIdle
// 不得关闭承载它的连接，否则这条流与同连接的其他流会一起以 H3 0x0 中断。
func TestCloseIdleKeepsStreamingTunnel(t *testing.T) {
	port, release := startStreamingH3Server(t)

	tr, err := New(Config{
		ServerURL: fmt.Sprintf("https://127.0.0.1:%d", port),
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 测试服务器自签证书
			NextProtos:         []string{"h3"},
		},
		Timeouts: config.Timeouts{Base: 3 * time.Second},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
		HighPriority: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = stream.Close() })

	_, err = stream.Write([]byte("ping"))
	require.NoError(t, err)
	awaiter, ok := stream.(transport.ResponseAwaiter)
	require.True(t, ok, "h3 stream must implement transport.ResponseAwaiter")
	waitCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, awaiter.AwaitResponse(waitCtx))
	require.Equal(t, []byte("pong"), readWithinTimeout(t, stream, 4))

	// 240s 定时器到点的语义：响应体还在流动时下发空闲回收。
	tr.CloseIdle()

	release()
	require.Equal(t, []byte("tail"), readWithinTimeout(t, stream, 4))
}
