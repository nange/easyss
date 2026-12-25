package http2

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/connpool"
)

func newEvidenceTestTransport(t *testing.T, serverURL string) (transport.Transport, *captureH2Factory) {
	t.Helper()
	timeouts := config.Timeouts{Base: 2 * time.Second}.Normalize()
	cf := &captureH2Factory{inner: &factory{
		tlsCfg: &utls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 测试自签证书
			NextProtos:         config.NextProtos,
		},
		timeouts: timeouts,
		dial:     defaultDialContext,
	}}
	tr, err := connpool.NewH2(connpool.H2Config{
		Factory:         cf,
		ServerURL:       serverURL,
		MaxSlotCount:    1,
		StreamThreshold: 1,
		Timeouts:        timeouts,
	})
	require.NoError(t, err, "NewH2")
	t.Cleanup(func() { _ = tr.Close() })
	return tr, cf
}

func openEvidenceStream(t *testing.T, tr transport.Transport, ctx context.Context) transport.Attempt {
	t.Helper()
	stream, err := tr.Open(ctx, transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0c2FsdA",
		HighPriority: true,
	})
	require.NoError(t, err, "Open")
	t.Cleanup(func() { _ = stream.Close() })
	return stream
}

func collectFailure(ch <-chan error) bool {
	select {
	case err := <-ch:
		_ = err
		return true
	default:
		return false
	}
}

func onlyTrackedConn(t *testing.T, p *capturePool) *trackedConn {
	t.Helper()
	p.gate.mu.Lock()
	defer p.gate.mu.Unlock()
	require.Len(t, p.gate.conns, 1, "test expects exactly one tracked connection")
	var conn *trackedConn
	for c := range p.gate.conns {
		conn = c
	}
	return conn
}

// 真实 h2 池：写端因半关闭后的 ErrClosedPipe 进入 awaitingOwner，调用方随即 Close；
// 清理 RST 到达后普通 CloseIdle 不能把这条连接判成故障。证据仍为 Pending 时适配器
// 不向 stdlib 下发空闲关闭；父上下文取消使证据真正 LocalEnded 后再由上层周期回收。
func TestHTTP2CloseIdleDefersPendingEvidenceThenReclaims(t *testing.T) {
	firstFlushed := make(chan struct{})
	firstCtxDone := make(chan struct{})
	releaseFirst := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseFirst) }) }
	t.Cleanup(release)
	var requests atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			close(firstFlushed)
			go func() {
				<-r.Context().Done()
				close(firstCtxDone)
			}()
			<-releaseFirst
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte("ok"))
	}))
	srv.EnableHTTP2 = true
	srv.Config.Protocols = &http.Protocols{}
	srv.Config.Protocols.SetHTTP2(true)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	tr, cf := newEvidenceTestTransport(t, srv.URL)
	parentCtx, parentCancel := context.WithCancel(context.Background())
	t.Cleanup(parentCancel)
	stream := openEvidenceStream(t, tr, parentCtx)
	failures := make(chan error, 4)
	stream.(transport.ConnectionFailureNotifier).OnConnectionFailure(func(err error) {
		select {
		case failures <- err:
		default:
		}
	})
	_, err := stream.Write([]byte("boot"))
	require.NoError(t, err, "bootstrap write")
	require.NoError(t, stream.AwaitResponse(context.Background()), "AwaitResponse")
	select {
	case <-firstFlushed:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "first response was not flushed")
	}
	body := make([]byte, 2)
	_, err = io.ReadFull(stream, body)
	require.NoError(t, err, "read response body")
	require.Equal(t, "ok", string(body))

	require.NoError(t, stream.CloseWrite(), "CloseWrite")
	_, err = stream.Write([]byte("late"))
	require.ErrorIs(t, err, io.ErrClosedPipe, "write after CloseWrite must be an unattributed pipe error")
	pools := cf.snapshot()
	require.Len(t, pools, 1)
	pool := pools[0]
	require.Zero(t, pool.t.IdleConnTimeout, "stdlib spontaneous idle close must be disabled")
	require.False(t, pool.gate.idleCloseAllowed(), "pending stream evidence must defer idle close")

	require.NoError(t, stream.Close(), "caller Close must return while awaiting the owner verdict")
	select {
	case <-firstCtxDone:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "cleanup RST_STREAM never reached the server")
	}
	conn := onlyTrackedConn(t, pool)
	require.Equal(t, 1, activeEvidenceForTest(conn.health), "cleanup RST must not clear pending evidence")
	require.False(t, conn.tok.Ended(), "pending evidence must keep the token unresolved")

	// 直接走适配器的普通 CloseIdle：存在未决证据时必须跳过，连接不能被故障归因关闭。
	pool.CloseIdleConnections()
	require.False(t, collectFailure(failures), "deferred CloseIdle produced a connection failure")
	require.Never(t, func() bool { return collectFailure(failures) }, 50*time.Millisecond, 5*time.Millisecond)
	require.Zero(t, pool.closes.Load(), "pool must not be closed by a deferred CloseIdle")
	require.False(t, conn.tok.Ended(), "connection must stay unresolved while evidence is pending")
	require.Equal(t, 1, activeEvidenceForTest(conn.health))
	require.Len(t, pool.gate.conns, 1, "connection must still be available for reuse")

	// 上层既有 CloseIdle 周期同样必须保留未决证据：不换代、不关闭池、不判死。
	tr.CloseIdle()
	require.False(t, collectFailure(failures), "upper CloseIdle while evidence is pending produced a failure")
	require.Zero(t, pool.closes.Load(), "upper CloseIdle must not retire a generation with pending evidence")
	require.Len(t, cf.snapshot(), 1, "pending evidence must defer the idle slot shrink")
	require.False(t, conn.tok.Ended(), "upper CloseIdle must leave the token unresolved")
	require.Same(t, conn, onlyTrackedConn(t, pool), "deferred slot must keep its current connection")

	// 连接仍可正常承载下一条流，说明推迟空闲回收没有破坏既有可得性。
	second := openEvidenceStream(t, tr, context.Background())
	_, err = second.Write([]byte("boot"))
	require.NoError(t, err, "second bootstrap write")
	require.NoError(t, second.AwaitResponse(context.Background()), "second AwaitResponse")
	got, err := io.ReadAll(second)
	require.NoError(t, err, "second read")
	require.Equal(t, "ok", string(got))
	require.NoError(t, second.Close())
	require.False(t, collectFailure(failures), "healthy reuse produced a connection failure")
	require.Same(t, conn, onlyTrackedConn(t, pool), "second stream must reuse the deferred connection")

	// 父上下文取消让等待所有者结论的流形成本地结论，证据才真正 LocalEnded。
	parentCancel()
	require.Eventually(t, func() bool { return pool.gate.idleCloseAllowed() }, time.Second, time.Millisecond,
		"local conclusion must release the idle-close deferral")
	require.False(t, conn.tok.Ended(), "local conclusion of one stream must not finish a healthy token")
	tr.CloseIdle()
	require.Eventually(t, func() bool { return pool.closes.Load() == 1 }, 2*time.Second, 2*time.Millisecond,
		"upper CloseIdle must reclaim the idle generation after evidence settled")
	require.False(t, collectFailure(failures), "normal idle reclaim after LocalEnded must not be a failure")
	require.NoError(t, conn.tok.Failure(), "normal idle reclaim after LocalEnded must keep the token normal")

	// 上层周期回收后代仍可正常承载流。
	third := openEvidenceStream(t, tr, context.Background())
	_, err = third.Write([]byte("boot"))
	require.NoError(t, err, "third bootstrap write")
	require.NoError(t, third.AwaitResponse(context.Background()), "third AwaitResponse")
	got, err = io.ReadAll(third)
	require.NoError(t, err, "third read")
	require.Equal(t, "ok", string(got))
	require.NoError(t, third.Close())
}

// 真实连接断开（读循环拿到真实错误）仍必须经健康观察在流错误返回前确认并通知第二个流，
// 证明空闲回收的推迟只针对未决证据，不会掩盖真实故障。
func TestHTTP2RealReadFailureStillNotifiesSecondConnection(t *testing.T) {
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

	// 独立传输与令牌：真实错误仍要经健康裁决送达流观察者，不被空闲回收推迟逻辑掩盖。
	tr, cf := newEvidenceTestTransport(t, srv.URL)
	stream := openEvidenceStream(t, tr, context.Background())
	failures := make(chan error, 4)
	stream.(transport.ConnectionFailureNotifier).OnConnectionFailure(func(err error) {
		select {
		case failures <- err:
		default:
		}
	})
	_, err := stream.Write([]byte("boot"))
	require.NoError(t, err, "bootstrap write")
	require.NoError(t, stream.AwaitResponse(context.Background()), "AwaitResponse")

	var srvConn net.Conn
	select {
	case srvConn = <-serverConn:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "server did not capture the h2 connection")
	}
	require.NoError(t, srvConn.Close(), "server abruptly closes the h2 TCP connection")

	_, err = stream.Read(make([]byte, 1))
	require.Error(t, err, "read after real disconnect")
	require.True(t, transport.IsConnectionFailure(err), "real disconnect = %T %v, want explicit connection failure", err, err)
	select {
	case cause := <-failures:
		require.True(t, transport.IsConnectionFailure(cause), "cause = %T %v, want explicit connection failure", cause, cause)
	case <-time.After(2 * time.Second):
		require.FailNow(t, "real connection failure was not delivered to the stream observer")
	}
	require.Eventually(t, func() bool {
		pools := cf.snapshot()
		if len(pools) == 0 {
			return true
		}
		return pools[0].gate.idleCloseAllowed()
	}, time.Second, time.Millisecond, "failed connection must not remain deferred as pending evidence")
}

// tok.Close 经完整构造的 trackedConn 关闭实现：仍承载流证据时健康器判故障并通知，
// 身份是当前连接时换代、从 gate 移除、底层只关一次；新代随后仍可正常承载流。
func TestHTTP2TokCloseRunsTrackedHealthAndAdvancesGeneration(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadFull(r.Body, make([]byte, 4)); err != nil {
			return
		}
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
	srv.StartTLS()
	t.Cleanup(srv.Close)

	tr, cf := newEvidenceTestTransport(t, srv.URL)
	stream := openEvidenceStream(t, tr, context.Background())
	failures := make(chan error, 4)
	stream.(transport.ConnectionFailureNotifier).OnConnectionFailure(func(err error) {
		select {
		case failures <- err:
		default:
		}
	})
	_, err := stream.Write([]byte("boot"))
	require.NoError(t, err, "bootstrap write")
	require.NoError(t, stream.AwaitResponse(context.Background()), "AwaitResponse")
	pools := cf.snapshot()
	require.Len(t, pools, 1)
	oldPool := pools[0]
	conn := onlyTrackedConn(t, oldPool)
	tok := conn.tok
	require.NotNil(t, tok, "connection must expose its token")
	require.Equal(t, 1, activeEvidenceForTest(conn.health), "in-flight stream evidence before tok.Close")

	require.NoError(t, tok.Close(), "tok.Close")
	require.ErrorContains(t, tok.Failure(), "active streams", "tok.Close must form the health verdict")
	require.True(t, tok.Ended())
	select {
	case cause := <-failures:
		require.True(t, transport.IsConnectionFailure(cause), "cause = %T %v, want connection failure", cause, cause)
	default:
		require.FailNow(t, "tok.Close failure verdict was not delivered to the stream observer")
	}
	require.Eventually(t, func() bool { return len(cf.snapshot()) == 2 }, time.Second, time.Millisecond,
		"closing the current token identity must advance exactly one generation")
	pools = cf.snapshot()
	newPool := pools[1]
	require.Empty(t, failureCount(failures), "no duplicate failure notification after tok.Close")
	oldPool.gate.mu.Lock()
	require.Empty(t, oldPool.gate.conns, "closed trackedConn must be removed from the old gate")
	oldPool.gate.mu.Unlock()

	replacement := openEvidenceStream(t, tr, context.Background())
	_, err = replacement.Write([]byte("boot"))
	require.NoError(t, err, "replacement bootstrap write")
	require.NoError(t, replacement.AwaitResponse(context.Background()), "replacement AwaitResponse")
	require.Eventually(t, func() bool {
		newPool.gate.mu.Lock()
		defer newPool.gate.mu.Unlock()
		return len(newPool.gate.conns) == 1
	}, time.Second, time.Millisecond, "replacement stream must use the new generation's connection")
	require.NoError(t, replacement.Close())

	require.NoError(t, stream.Close())
	require.Eventually(t, func() bool { return oldPool.closes.Load() == 1 }, 2*time.Second, 2*time.Millisecond,
		"retired generation must close exactly once after the last lease is released")
	require.Empty(t, failureCount(failures))
}

func failureCount(ch <-chan error) []error {
	var out []error
	for {
		select {
		case err := <-ch:
			out = append(out, err)
		default:
			return out
		}
	}
}

// 普通空闲关闭在流已完整结束后仍必须正常：stdlib CloseIdle 会关闭阻塞在读循环里的
// trackedConn，关闭中断产生的 deadline 由中断序列归因，不得把空闲回收误判成故障。
func TestHTTP2IdleCloseAfterCompletedStreamIsNormal(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadFull(r.Body, make([]byte, 4)); err != nil {
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte("ok"))
	}))
	srv.EnableHTTP2 = true
	srv.Config.Protocols = &http.Protocols{}
	srv.Config.Protocols.SetHTTP2(true)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	tr, cf := newEvidenceTestTransport(t, srv.URL)
	stream := openEvidenceStream(t, tr, context.Background())
	failures := make(chan error, 4)
	stream.(transport.ConnectionFailureNotifier).OnConnectionFailure(func(err error) {
		select {
		case failures <- err:
		default:
		}
	})
	_, err := stream.Write([]byte("boot"))
	require.NoError(t, err, "bootstrap write")
	require.NoError(t, stream.AwaitResponse(context.Background()), "AwaitResponse")
	body, err := io.ReadAll(stream)
	require.NoError(t, err, "read completed stream")
	require.Equal(t, "ok", string(body))
	require.NoError(t, stream.Close())
	pools := cf.snapshot()
	require.Len(t, pools, 1)
	pool := pools[0]
	conn := onlyTrackedConn(t, pool)
	require.Eventually(t, func() bool { return activeEvidenceForTest(conn.health) == 0 }, time.Second, time.Millisecond,
		"completed stream must leave no active connection evidence")
	require.True(t, pool.gate.idleCloseAllowed(), "completed stream allows ordinary idle close")

	// 周期性调用普通 CloseIdle，直到 stdlib 把空闲连接移出池并通过 trackedConn 关闭它。
	require.Eventually(t, func() bool {
		pool.CloseIdleConnections()
		return conn.tok.Ended()
	}, time.Second, 5*time.Millisecond, "ordinary idle close did not finish the idle connection")
	require.NoError(t, conn.tok.Failure(), "ordinary idle close must keep the token normal")
	require.False(t, collectFailure(failures), "ordinary idle close produced a failure notification")
	pool.gate.mu.Lock()
	require.Empty(t, pool.gate.conns, "closed idle connection must leave the gate")
	pool.gate.mu.Unlock()
}
