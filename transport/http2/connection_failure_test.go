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

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

type failureConnContextKey struct{}

// 真实 h2 读循环在断开时先唤醒流、后执行 trackedConn.Close；故障证据必须在连接级
// Read/Write 首次看到错误时就登记，否则流会把这次断连永久当成普通 I/O 错误。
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
