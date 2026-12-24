package http2

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/require"
	xhttp2 "golang.org/x/net/http2"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

type failureConnContextKey struct{}

// 真实 h2 读循环在断开时先唤醒流、后执行 trackedConn.Close；故障归因由适配器按
// 返回的错误类型判定，不能等连接后来关闭。
func TestHTTP2ConnectionFailureIsReportedBeforeStreamError(t *testing.T) {
	serverConn := make(chan net.Conn, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadFull(r.Body, make([]byte, 4)); err != nil {
			return
		}
		serverConn <- r.Context().Value(failureConnContextKey{}).(net.Conn)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
	}))
	srv.EnableHTTP2 = true
	srv.Config.Protocols = &http.Protocols{}
	srv.Config.Protocols.SetHTTP2(true)
	srv.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, failureConnContextKey{}, c)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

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
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = stream.Close() })

	_, err = stream.Write([]byte("boot"))
	require.NoError(t, err)
	require.NoError(t, stream.AwaitResponse(context.Background()))
	buf := make([]byte, 5)
	_, err = io.ReadFull(stream, buf)
	require.NoError(t, err)
	require.Equal(t, "hello", string(buf))

	select {
	case conn := <-serverConn:
		require.NoError(t, conn.Close())
	case <-time.After(2 * time.Second):
		require.FailNow(t, "server did not capture the h2 connection")
	}

	_, err = stream.Read(make([]byte, 1))
	require.Error(t, err)
	require.True(t, transport.IsConnectionFailure(err), "abrupt h2 connection loss = %T %v, want explicit connection failure", err, err)
}

// 服务端先回应 200，再在上传过程中断开：写端可能先被管道关闭，但连接所有者已经
// 从协议流和入站帧确认失效，随后读端仍必须得到 ConnectionFailureError。
func TestHTTP2UploadConnectionLossStillReportedAfterPipeClose(t *testing.T) {
	serverConn := make(chan net.Conn, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadFull(r.Body, make([]byte, 4)); err != nil {
			return
		}
		serverConn <- r.Context().Value(failureConnContextKey{}).(net.Conn)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
	}))
	srv.EnableHTTP2 = true
	srv.Config.Protocols = &http.Protocols{}
	srv.Config.Protocols.SetHTTP2(true)
	srv.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, failureConnContextKey{}, c)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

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
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = stream.Close() })

	_, err = stream.Write([]byte("boot"))
	require.NoError(t, err)
	require.NoError(t, stream.AwaitResponse(context.Background()))

	select {
	case conn := <-serverConn:
		require.NoError(t, conn.Close())
	case <-time.After(2 * time.Second):
		require.FailNow(t, "server did not capture the h2 connection")
	}

	writeErr := make(chan error, 1)
	go func() {
		_, err := stream.Write(make([]byte, 8<<20))
		writeErr <- err
	}()
	select {
	case err = <-writeErr:
		require.Error(t, err, "upload after server disconnect must fail")
	case <-time.After(2 * time.Second):
		require.FailNow(t, "upload write was not released by the disconnect")
	}

	_, err = stream.Read(make([]byte, 1))
	require.Error(t, err)
	require.True(t, transport.IsConnectionFailure(err), "read after pipe-close-first = %T %v, want connection failure", err, err)
}

// 服务端正常排空并发送 GOAWAY 后关闭连接，即便客户端尚未读完已完整的响应体，也
// 不能产生连接故障证据。
func TestHTTP2GracefulGOAWAYIsNotConnectionFailure(t *testing.T) {
	responseDone := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadFull(r.Body, make([]byte, 4)); err != nil {
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("complete-body"))
		close(responseDone)
	}))
	srv.EnableHTTP2 = true
	srv.Config.Protocols = &http.Protocols{}
	srv.Config.Protocols.SetHTTP2(true)
	srv.StartTLS()
	t.Cleanup(srv.Close)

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
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = stream.Close() })
	failures := make(chan error, 1)
	stream.(transport.ConnectionFailureNotifier).OnConnectionFailure(func(err error) {
		select {
		case failures <- err:
		default:
		}
	})

	_, err = stream.Write([]byte("boot"))
	require.NoError(t, err)
	require.NoError(t, stream.AwaitResponse(context.Background()))
	select {
	case <-responseDone:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "server did not finish the response")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	require.NoError(t, srv.Config.Shutdown(shutdownCtx), "graceful server shutdown")
	cancel()

	body, err := io.ReadAll(stream)
	require.NoError(t, err)
	require.Equal(t, "complete-body", string(body))
	select {
	case cause := <-failures:
		require.FailNowf(t, "graceful GOAWAY produced a connection failure", "cause = %v", cause)
	case <-time.After(50 * time.Millisecond):
	}
}

// 服务端只重置一条流是可恢复的流级结果；随后连接正常关闭也不能把它提升成路径故障。
func TestHTTP2StreamResetDoesNotProduceConnectionFailure(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadFull(r.Body, make([]byte, 4)); err != nil {
			return
		}
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		panic(http.ErrAbortHandler)
	}))
	srv.EnableHTTP2 = true
	srv.Config.Protocols = &http.Protocols{}
	srv.Config.Protocols.SetHTTP2(true)
	srv.StartTLS()
	t.Cleanup(srv.Close)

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
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = stream.Close() })
	failures := make(chan error, 1)
	stream.(transport.ConnectionFailureNotifier).OnConnectionFailure(func(err error) {
		select {
		case failures <- err:
		default:
		}
	})

	_, err = stream.Write([]byte("boot"))
	require.NoError(t, err)
	require.NoError(t, stream.AwaitResponse(context.Background()))
	_, err = stream.Read(make([]byte, 1))
	require.Error(t, err)
	require.False(t, transport.IsConnectionFailure(err), "stream reset = %T %v, must stay a stream-level error", err, err)
	var streamErr xhttp2.StreamError
	require.ErrorAs(t, err, &streamErr, "server RST_STREAM must remain distinguishable as a stream-level result")

	srv.Close()
	select {
	case cause := <-failures:
		require.FailNowf(t, "stream reset followed by close produced a connection failure", "cause = %v", cause)
	case <-time.After(50 * time.Millisecond):
	}
}
