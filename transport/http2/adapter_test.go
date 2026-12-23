package http2

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

// newH2TestServer 起一个只接受 h2 的测试服务端，并把每个请求的协议回报给测试。
func newH2TestServer(t *testing.T) (*httptest.Server, <-chan string) {
	t.Helper()
	protoCh := make(chan string, 8)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case protoCh <- r.Proto:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	srv.EnableHTTP2 = true
	srv.Config.Protocols = &http.Protocols{}
	srv.Config.Protocols.SetHTTP2(true)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, protoCh
}

// 写记录在 shaper 的写锁内做网络写：没有写超时，一条阻塞的连接会把同连接上的
// 所有流以及关闭路径一起钉住。
func TestBuildTransportBoundsWriteStalls(t *testing.T) {
	timeouts := config.Timeouts{Base: 42 * time.Second}.Normalize()

	tr := buildTransport(nil, nil, timeouts, nil)
	require.NotNil(t, tr.HTTP2, "HTTP2 config must be set")
	{
		got := tr.HTTP2.WriteByteTimeout
		require.Equal(t, timeouts.Base, got, "WriteByteTimeout = %v, want %v", got, timeouts.Base)
	}
}

// 适配器的拨号必须真的用 uTLS 并协商出 h2：这是 h2 路径唯一的指纹来源，重建连接池
// 时（判死/轮换）必须保持同一套拨号参数。
func TestUTLSDialNegotiatesHTTP2(t *testing.T) {
	srv, protoCh := newH2TestServer(t)

	tr, err := New(Config{
		ServerURL: srv.URL,
		TLSConfig: &utls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 测试服务器自签证书
			NextProtos:         config.NextProtos,
		},
		Timeouts: config.Timeouts{Base: time.Second},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
		HighPriority: true,
		Target:       "example.com:443",
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = stream.Close() })

	select {
	case got := <-protoCh:
		require.Equal(t, "HTTP/2.0", got, "server saw %s, want HTTP/2.0", got)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the server never received the bootstrap request")
	}
}

// dialCtx 是适配器自己的拨号预算：它先于调用方 ctx 到期时，即使底层拨号错误没有
// 包装 ctx.Err()，错误链也必须带上 DeadlineExceeded，上层才能判为 h2 路径故障
// 而不是调用方收尾。调用方 ctx 已结束时不做这种归一化。
func TestInternalDialTimeoutCarriesDeadlineExceeded(t *testing.T) {
	timeouts := config.Timeouts{Base: 3 * time.Second, Dial: 20 * time.Millisecond}.Normalize()
	dialContext := func(ctx context.Context, network, addr string) (net.Conn, error) {
		<-ctx.Done()
		return nil, errors.New("simulated blackhole dial")
	}
	tr := buildTransport(nil, nil, timeouts, dialContext)

	_, err := tr.DialTLSContext(context.Background(), "tcp", "example.com:443")
	require.Error(t, err, "expected a dial timeout error")
	require.ErrorIs(t, err, context.DeadlineExceeded, "dial error = %v, want the internal dialCtx DeadlineExceeded in the chain", err)
	require.ErrorIs(t, err, transport.ErrInternalDialTimeout, "dial error = %v, want the internal dial timeout source marker", err)

	callerCtx, cancel := context.WithCancel(context.Background())
	cancel()
	{
		_, err := tr.DialTLSContext(callerCtx, "tcp", "example.com:443")
		require.NotErrorIs(t, err, context.DeadlineExceeded, "caller-finished dial error = %v, must not be attributed to the internal deadline", err)
		require.NotErrorIs(t, err, transport.ErrInternalDialTimeout, "caller-finished dial error = %v, must not be attributed to the internal deadline", err)
	}
}

// 真实 http2 适配器必须在 GotConn 时回报连接身份，ConnAlive 才能把同连接 HEAD
// 的结论归给本流；否则每次 bootstrap 响应迟到都会退化为 unknown 并触发重试。
func TestAdapterStreamConnAliveUsesGotConnIdentity(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == config.EndpointProbe {
			w.WriteHeader(http.StatusOK)
			return
		}
		buf := make([]byte, 1)
		if _, err := io.ReadFull(r.Body, buf); err == nil {
			once.Do(func() { close(started) })
		}
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	srv.EnableHTTP2 = true
	srv.Config.Protocols = &http.Protocols{}
	srv.Config.Protocols.SetHTTP2(true)
	srv.StartTLS()
	t.Cleanup(func() {
		close(release)
		srv.Close()
	})

	tr, err := New(Config{
		ServerURL:    srv.URL,
		MaxSlotCount: 1,
		TLSConfig: &utls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 测试服务器自签证书
			NextProtos:         config.NextProtos,
		},
		Timeouts:   config.Timeouts{Base: time.Second},
		ProbeToken: "unused",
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
	{
		_, err := stream.Write([]byte("x"))
		require.NoError(t, err, "write bootstrap")
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		require.FailNow(t, "server never observed the in-flight request; GotConn should have fired")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	alive, known := stream.ConnAlive(ctx)
	require.False(t, !known || !alive, "ConnAlive = (%v, %v), want (true, true) through the real adapter identity", alive, known)
}
