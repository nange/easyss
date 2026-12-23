package http3

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	qhttp3 "github.com/apernet/quic-go/http3"
	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

// GOAWAY 后同代重拨 m2；旧流 A 在 m2 握手期间读完，m1 随之关闭并退役整代。
// m2 仍须装入已退役的池把触发重拨的请求 B 送完，并在 B 结束后随池排空回收。
func TestGoAwayRedialCompletesAfterOldConnEnds(t *testing.T) {
	releaseA := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseA) }) }
	t.Cleanup(release)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r.Body, buf); err != nil {
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		if r.Header.Get("x-es") == "A" {
			_, _ = w.Write([]byte("pong"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			select {
			case <-releaseA:
			case <-r.Context().Done():
				return
			}
			_, _ = w.Write([]byte("tail"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			return
		}
		_, _ = w.Write([]byte("pong"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	})

	cert := selfSignedCert(t)
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h3"},
	}, &quic.Config{})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
	})

	srvOld := &qhttp3.Server{Handler: handler}
	srvNew := &qhttp3.Server{Handler: handler}
	var useNew atomic.Bool
	var mu sync.Mutex
	var accepted []*quic.Conn
	go func() {
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			mu.Lock()
			accepted = append(accepted, conn)
			mu.Unlock()
			srv := srvOld
			if useNew.Load() {
				srv = srvNew
			}
			go func() { _ = srv.ServeQUICConn(conn) }()
		}
	}()
	acceptedConns := func() []*quic.Conn {
		mu.Lock()
		defer mu.Unlock()
		return append([]*quic.Conn(nil), accepted...)
	}

	redialEntered := make(chan struct{})
	redialGate := make(chan struct{})
	var redialEnterOnce, redialGateOnce sync.Once
	releaseRedial := func() { redialGateOnce.Do(func() { close(redialGate) }) }
	t.Cleanup(releaseRedial)

	var resolves atomic.Int32
	serverAddr := ln.Addr().(*net.UDPAddr)
	tr, err := New(Config{
		ServerURL: "https://" + ln.Addr().String(),
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 测试服务器自签证书
			NextProtos:         []string{"h3"},
		},
		Timeouts: config.Timeouts{Base: 2 * time.Second},
		ResolveAddrs: func(ctx context.Context) ([]*net.UDPAddr, error) {
			if resolves.Add(1) == 2 {
				// 拖住同代重拨，让旧流 A 在 m2 拨号期间读完、m1 随之关闭。
				redialEnterOnce.Do(func() { close(redialEntered) })
				select {
				case <-redialGate:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return []*net.UDPAddr{serverAddr}, nil
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	streamA, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint: config.EndpointTCP, Salt: "A", HighPriority: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = streamA.Close() })
	_, err = streamA.Write([]byte("ping"))
	require.NoError(t, err)
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 5*time.Second)
	require.NoError(t, streamA.AwaitResponse(waitCtx))
	waitCancel()
	require.Equal(t, []byte("pong"), readWithinTimeout(t, streamA, 4))
	require.Equal(t, 1, tr.Stats().H3Conns, "test setup: m1 must be the slot's registered connection")

	// 服务端对 m1 发 GOAWAY：后续请求必须在同一代里重拨 m2。
	go func() { _ = srvOld.Shutdown(context.Background()) }()
	useNew.Store(true)
	// GOAWAY 由服务端在后台 Shutdown 时异步发送，客户端没有可观测的接收信号；B 的请求体
	// 不可重放，必须等 GOAWAY 生效，否则会撞上服务端拒绝新流的窗口并得到不可重试错误。
	time.Sleep(500 * time.Millisecond)

	streamB, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint: config.EndpointTCP, Salt: "B", HighPriority: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = streamB.Close() })
	// 首写会阻塞到 m2 拨通，必须在后台写才能让 A 在重拨途中结束。
	go func() { _, _ = streamB.Write([]byte("ping")) }()

	select {
	case <-redialEntered:
	case <-time.After(3 * time.Second):
		require.FailNow(t, "same-generation redial never started")
	}
	release()
	require.Equal(t, []byte("tail"), readWithinTimeout(t, streamA, 4))
	_ = streamA.Close()
	// 等客户端槽位完成换代后再放行 m2：否则 m2 可能装进尚未退役的旧池，
	// 覆盖不到“退役池接收同代重拨”的路径。
	require.Eventually(t, func() bool { return tr.Stats().H3Conns == 0 }, 3*time.Second, 10*time.Millisecond,
		"old generation did not retire after its last stream ended")
	releaseRedial()

	waitCtx, waitCancel = context.WithTimeout(context.Background(), 5*time.Second)
	defer waitCancel()
	require.NoError(t, streamB.AwaitResponse(waitCtx), "触发同代重拨的请求不应失败")
	require.Equal(t, []byte("pong"), readWithinTimeout(t, streamB, 4))
	require.GreaterOrEqual(t, len(acceptedConns()), 2, "应拨出替代连接 m2")

	// B 结束后退役池随在飞请求归零回收 m2 及其 socket，不留给无人引用的旧代。
	_ = streamB.Close()
	require.Eventually(t, func() bool {
		conns := acceptedConns()
		return len(conns) >= 2 && conns[1].Context().Err() != nil
	}, 3*time.Second, 20*time.Millisecond, "替代连接应在最后一条在飞请求结束后回收")
}
