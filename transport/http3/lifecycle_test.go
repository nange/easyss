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
	"github.com/nange/easyss/v3/transport/connpool"
)

// GOAWAY 后旧连接仍可能在排空活动流；重试拨出的新连接不能关闭旧连接的 transport/socket。
func TestGoAwayRedialKeepsOldStreamAlive(t *testing.T) {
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
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			accepted.Add(1)
			srv := srvOld
			if useNew.Load() {
				srv = srvNew
			}
			go func() { _ = srv.ServeQUICConn(conn) }()
		}
	}()

	tr, err := New(Config{
		ServerURL: "https://" + ln.Addr().String(),
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 测试服务器自签证书
			NextProtos:         []string{"h3"},
		},
		Timeouts: config.Timeouts{Base: 2 * time.Second},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	open := func(salt string) transport.Attempt {
		t.Helper()
		stream, err := tr.Open(context.Background(), transport.OpenRequest{
			Endpoint:     config.EndpointTCP,
			Salt:         salt,
			HighPriority: true,
		})
		require.NoError(t, err)
		_, err = stream.Write([]byte("ping"))
		require.NoError(t, err)
		waitCtx, waitCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer waitCancel()
		require.NoError(t, stream.AwaitResponse(waitCtx))
		return stream
	}
	openBestEffort := func(salt string) (transport.Attempt, error) {
		stream, err := tr.Open(context.Background(), transport.OpenRequest{
			Endpoint:     config.EndpointTCP,
			Salt:         salt,
			HighPriority: true,
		})
		if err != nil {
			return nil, err
		}
		if _, err := stream.Write([]byte("ping")); err != nil {
			_ = stream.Close()
			return nil, err
		}
		waitCtx, waitCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer waitCancel()
		if err := stream.AwaitResponse(waitCtx); err != nil {
			_ = stream.Close()
			return nil, err
		}
		return stream, nil
	}

	streamA := open("A")
	t.Cleanup(func() { _ = streamA.Close() })
	require.Equal(t, []byte("pong"), readWithinTimeout(t, streamA, 4))

	go func() { _ = srvOld.Shutdown(context.Background()) }()
	useNew.Store(true)

	var streamB transport.Attempt
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	retry := time.NewTicker(100 * time.Millisecond)
	defer retry.Stop()
waitForRedial:
	for {
		select {
		case <-timeout.C:
			break waitForRedial
		case <-retry.C:
			stream, err := openBestEffort("B")
			if err == nil && accepted.Load() >= 2 {
				streamB = stream
				break waitForRedial
			}
			if stream != nil {
				_ = stream.Close()
			}
		}
	}
	require.NotNil(t, streamB, "client did not redial a second connection after GOAWAY")
	t.Cleanup(func() { _ = streamB.Close() })

	release()
	require.Equal(t, []byte("tail"), readWithinTimeout(t, streamA, 4))
}

type lifecycleRecordingGen struct {
	mu         sync.Mutex
	current    *connpool.Conn
	registered []*connpool.Conn
	retired    []*connpool.Conn
	advances   int
}

func (g *lifecycleRecordingGen) RegisterConn(c io.Closer) *connpool.Conn {
	tok := connpool.NewConn(c)
	g.mu.Lock()
	g.current = tok
	g.registered = append(g.registered, tok)
	g.mu.Unlock()
	return tok
}

// Retire 复刻 slotTransport.retireGeneration 的 CAS：只有仍是当前身份才换代。
func (g *lifecycleRecordingGen) Retire(expect *connpool.Conn) {
	g.mu.Lock()
	g.retired = append(g.retired, expect)
	if g.current == expect {
		g.current = nil
		g.advances++
	}
	g.mu.Unlock()
}

func (g *lifecycleRecordingGen) snapshot() (current *connpool.Conn, registered, retired []*connpool.Conn, advances int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.current, append([]*connpool.Conn(nil), g.registered...),
		append([]*connpool.Conn(nil), g.retired...), g.advances
}

type lifecycleTrackedPacketConn struct {
	net.PacketConn
	closed atomic.Int32
}

func (c *lifecycleTrackedPacketConn) Close() error {
	c.closed.Add(1)
	return c.PacketConn.Close()
}

func startLifecycleQUICServer(t *testing.T) *net.UDPAddr {
	t.Helper()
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
	go func() {
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			go func() { <-conn.Context().Done() }()
		}
	}()
	return ln.Addr().(*net.UDPAddr)
}

func dialLifecycleQUIC(t *testing.T, addr *net.UDPAddr) (*quic.Transport, *lifecycleTrackedPacketConn, *quic.Conn) {
	t.Helper()
	raw, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	pc := &lifecycleTrackedPacketConn{PacketConn: raw}
	qt := &quic.Transport{Conn: pc}
	t.Cleanup(func() { _ = pc.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := qt.Dial(ctx, addr, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // 测试服务器自签证书
		NextProtos:         []string{"h3"},
	}, &quic.Config{})
	if err != nil {
		_ = qt.Close()
	}
	require.NoError(t, err, "dial QUIC")
	return qt, pc, conn
}

// 同代先换上新连接、仍有旧流的旧连接随后才关闭时，旧身份不得把新连接所在代退役。
func TestLateOldConnCloseDoesNotRetireNewConn(t *testing.T) {
	addr := startLifecycleQUICServer(t)
	g := &lifecycleRecordingGen{}
	p := &quicPool{g: g, tr: &qhttp3.Transport{}}
	t.Cleanup(func() { _ = p.Close() })

	qt1, pc1, conn1 := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt1, pc1, conn1, nil))
	p.mu.Lock()
	p.connMgr.inflight.Store(1) // 旧连接仍承载一条流，安装替代者时不能立即回收
	p.mu.Unlock()
	qt2, pc2, conn2 := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt2, pc2, conn2, nil))
	require.Equal(t, int32(0), pc1.closed.Load(), "installing a replacement closed the old socket")
	require.NoError(t, conn1.Context().Err())

	_, registered, _, _ := g.snapshot()
	require.Len(t, registered, 2)
	tok1, tok2 := registered[0], registered[1]

	require.NoError(t, tok1.Close())
	require.Eventually(t, func() bool {
		_, _, retired, _ := g.snapshot()
		return len(retired) >= 1
	}, 2*time.Second, 10*time.Millisecond)

	current, _, retired, advances := g.snapshot()
	require.Same(t, tok1, retired[0])
	require.Same(t, tok2, current)
	require.Zero(t, advances, "late close of the old connection retired the replacement generation")
	require.NoError(t, conn2.Context().Err())
	require.Positive(t, pc1.closed.Load(), "old connection resources were not reclaimed")

	_ = conn2.CloseWithError(0, "")
	require.Eventually(t, func() bool {
		_, _, _, a := g.snapshot()
		return a == 1
	}, 2*time.Second, 10*time.Millisecond)
}

// 同代可并存旧连接与新连接；Close 必须收走全部 connection/socket，而不是只关最后一个。
func TestCloseReclaimsAllConnectionsAndSockets(t *testing.T) {
	addr := startLifecycleQUICServer(t)
	g := &lifecycleRecordingGen{}
	p := &quicPool{g: g, tr: &qhttp3.Transport{}}

	qt1, pc1, conn1 := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt1, pc1, conn1, nil))
	p.mu.Lock()
	p.connMgr.inflight.Store(1) // 旧连接仍有在飞流，才能与替代连接并存到 p.Close
	p.mu.Unlock()
	qt2, pc2, conn2 := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt2, pc2, conn2, nil))
	require.Zero(t, pc1.closed.Load())
	require.Zero(t, pc2.closed.Load())

	require.NoError(t, p.Close())
	require.Positive(t, pc1.closed.Load(), "old connection socket escaped Close")
	require.Positive(t, pc2.closed.Load(), "current connection socket escaped Close")
	require.Eventually(t, func() bool {
		return conn1.Context().Err() != nil && conn2.Context().Err() != nil
	}, 2*time.Second, 10*time.Millisecond)

	_, registered, retired, advances := g.snapshot()
	require.Len(t, registered, 2)
	require.Len(t, retired, 2, "every closed connection must retire its own token")
	require.Equal(t, 1, advances)
}

// 同代换上新连接时，已经没有旧流可承载的旧连接应立即回收，不再等 pool 的全局 inflight 归零。
func TestInstallReplacementReclaimsIdleOldConnection(t *testing.T) {
	addr := startLifecycleQUICServer(t)
	g := &lifecycleRecordingGen{}
	p := &quicPool{g: g, tr: &qhttp3.Transport{}}
	t.Cleanup(func() { _ = p.Close() })

	qt1, pc1, conn1 := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt1, pc1, conn1, nil))
	qt2, pc2, conn2 := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt2, pc2, conn2, nil))

	require.Eventually(t, func() bool {
		return pc1.closed.Load() > 0 && conn1.Context().Err() != nil
	}, 2*time.Second, 10*time.Millisecond, "idle old connection was not reclaimed when replaced")
	require.Zero(t, pc2.closed.Load())
	require.NoError(t, conn2.Context().Err())
	p.mu.Lock()
	retired := p.retired
	p.mu.Unlock()
	require.False(t, retired, "reclaiming an old replacement must not retire the live generation")
}

// 退役池不再接受迟到拨号；被拒绝的新连接和 socket 必须就地回收，不能挂到池上。
func TestRetiredPoolRejectsLateInstall(t *testing.T) {
	addr := startLifecycleQUICServer(t)
	g := &lifecycleRecordingGen{}
	p := &quicPool{g: g, tr: &qhttp3.Transport{}}
	t.Cleanup(func() { _ = p.Close() })
	qt1, pc1, conn1 := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt1, pc1, conn1, nil))
	_, registered, _, _ := g.snapshot()
	require.Len(t, registered, 1)
	require.NoError(t, registered[0].Close())
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return len(p.conns) == 0
	}, 2*time.Second, 10*time.Millisecond)
	p.mu.Lock()
	require.False(t, p.retired, "adapter must not retire the pool without the slot owner")
	p.mu.Unlock()
	// 生产由槽位 owner 在 Gen.Retire 换代后同步调用 RetireNewDials。
	p.RetireNewDials()

	qt, pc, conn := dialLifecycleQUIC(t, addr)

	require.False(t, p.installOrClose(qt, pc, conn, nil))
	require.Positive(t, pc.closed.Load(), "rejected dial socket was not closed")
	require.Eventually(t, func() bool { return conn.Context().Err() != nil },
		2*time.Second, 10*time.Millisecond)

	p.mu.Lock()
	require.Empty(t, p.conns)
	require.Nil(t, p.connMgr)
	p.mu.Unlock()
	_, registered, _, _ = g.snapshot()
	require.Len(t, registered, 1, "retired pool must not register a late dial")
}

// 换代先标记旧池不再接收新拨号：在标记前已经滑入、且自身没有在飞流的迟到连接由
// closeDrained 当场收走，标记后完成的拨号也不得再登记；仍有在飞流的旧连接只等待
// 自己的流归零，不被其他连接拖延。
func TestRetireNewDialsReclaimsRacedInstallAndRejectsNextDial(t *testing.T) {
	addr := startLifecycleQUICServer(t)
	g := &lifecycleRecordingGen{}
	p := &quicPool{g: g, tr: &qhttp3.Transport{}}
	t.Cleanup(func() { _ = p.Close() })

	qt1, pc1, conn1 := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt1, pc1, conn1, nil))
	p.mu.Lock()
	m1 := p.connMgr
	p.mu.Unlock()
	require.NotNil(t, m1)
	m1.inflight.Store(1) // 旧连接上还有一条在飞流，退役后它应保持存活直到该流结束
	p.inflight.Store(1)

	// 槽位已换代但 RetireNewDials 尚未执行：m2 在这个窗口里完成安装。
	qt2, pc2, conn2 := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt2, pc2, conn2, nil))
	p.RetireNewDials()

	// 退役已生效：新的完成拨号必须当场回收，不能挂进 p.conns。
	qt3, pc3, conn3 := dialLifecycleQUIC(t, addr)
	require.False(t, p.installOrClose(qt3, pc3, conn3, nil))
	require.Positive(t, pc3.closed.Load(), "dial after retire leaked its socket")
	require.Eventually(t, func() bool { return conn3.Context().Err() != nil },
		2*time.Second, 10*time.Millisecond)

	// m2 没有自己的在飞流：即使 m1 上还有流，它也必须在退役时立即回收。
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.retired && len(p.conns) == 1
	}, 2*time.Second, 10*time.Millisecond, "the idle late dial must not wait for another connection's stream")
	require.Positive(t, pc2.closed.Load(), "idle m2 installed in the retire window leaked its socket")
	require.Eventually(t, func() bool { return conn2.Context().Err() != nil },
		2*time.Second, 10*time.Millisecond)
	_, registered, _, _ := g.snapshot()
	require.Len(t, registered, 2, "rejected dial must not register")

	// m1 自己的在飞流归零后才关闭，且不依赖 pool 上是否还有其他连接。
	m1.inflight.Store(0)
	p.inflight.Store(0)
	p.closeDrained()
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return len(p.conns) == 0
	}, 2*time.Second, 10*time.Millisecond)
	require.Positive(t, pc1.closed.Load())
	require.Eventually(t, func() bool { return conn1.Context().Err() != nil },
		2*time.Second, 10*time.Millisecond)
}

// GOAWAY 后旧流仍在 m1 上；失效 m2 上的新流只能关 m2，不能按池失效把旧流一起断掉。
func TestInvalidateNewConnKeepsOldStreamAlive(t *testing.T) {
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
		<-r.Context().Done()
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
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			accepted.Add(1)
			srv := srvOld
			if useNew.Load() {
				srv = srvNew
			}
			go func() { _ = srv.ServeQUICConn(conn) }()
		}
	}()

	tr, err := New(Config{
		ServerURL: "https://" + ln.Addr().String(),
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 测试服务器自签证书
			NextProtos:         []string{"h3"},
		},
		Timeouts: config.Timeouts{Base: 2 * time.Second},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	open := func(salt string) transport.Attempt {
		t.Helper()
		stream, err := tr.Open(context.Background(), transport.OpenRequest{
			Endpoint:     config.EndpointTCP,
			Salt:         salt,
			HighPriority: true,
		})
		require.NoError(t, err)
		_, err = stream.Write([]byte("ping"))
		require.NoError(t, err)
		waitCtx, waitCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer waitCancel()
		require.NoError(t, stream.AwaitResponse(waitCtx))
		return stream
	}
	openBestEffort := func(salt string) (transport.Attempt, error) {
		stream, err := tr.Open(context.Background(), transport.OpenRequest{
			Endpoint:     config.EndpointTCP,
			Salt:         salt,
			HighPriority: true,
		})
		if err != nil {
			return nil, err
		}
		if _, err := stream.Write([]byte("ping")); err != nil {
			_ = stream.Close()
			return nil, err
		}
		waitCtx, waitCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer waitCancel()
		if err := stream.AwaitResponse(waitCtx); err != nil {
			_ = stream.Close()
			return nil, err
		}
		return stream, nil
	}

	streamA := open("A")
	t.Cleanup(func() { _ = streamA.Close() })
	require.Equal(t, []byte("pong"), readWithinTimeout(t, streamA, 4))

	go func() { _ = srvOld.Shutdown(context.Background()) }()
	useNew.Store(true)
	var streamB transport.Attempt
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	retry := time.NewTicker(100 * time.Millisecond)
	defer retry.Stop()
waitForRedial:
	for {
		select {
		case <-timeout.C:
			break waitForRedial
		case <-retry.C:
			stream, err := openBestEffort("B")
			if err == nil && accepted.Load() >= 2 {
				streamB = stream
				break waitForRedial
			}
			if stream != nil {
				_ = stream.Close()
			}
		}
	}
	require.NotNil(t, streamB, "client did not redial a second connection after GOAWAY")
	t.Cleanup(func() { _ = streamB.Close() })
	require.Equal(t, []byte("pong"), readWithinTimeout(t, streamB, 4))

	require.True(t, streamB.Abort(transport.AbortDead), "new stream must resolve its own connection token")
	release()
	require.Equal(t, []byte("tail"), readWithinTimeout(t, streamA, 4))
}

type lifecycleAddrConn struct {
	net.Conn
	local net.Addr
}

func (c *lifecycleAddrConn) LocalAddr() net.Addr { return c.local }

func TestManagedConnResolvesLocalAddrAndCountsBytes(t *testing.T) {
	addr := startLifecycleQUICServer(t)
	g := &lifecycleRecordingGen{}
	p := &quicPool{g: g, tr: &qhttp3.Transport{}}
	t.Cleanup(func() { _ = p.Close() })
	qt, pc, conn := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt, pc, conn, nil))

	p.mu.Lock()
	m := p.connMgr
	p.mu.Unlock()
	require.NotNil(t, m)
	require.Same(t, m.tok, p.ResolveConn(&lifecycleAddrConn{local: conn.LocalAddr()}))

	m.tok.AddBytes(42)
	require.Equal(t, int64(42), m.tok.BytesUsed())
}

// 真实 h3 流必须经 GotConn 绑定到承载它的那条 QUIC 连接，ConnAlive 才会采信同连接 HEAD；
// 身份解析断链时这里会退化为 unknown，导致所有迟到的 bootstrap 响应都被当成超时重试。
func TestH3StreamConnAliveUsesActualConnectionIdentity(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == config.EndpointProbe {
			w.WriteHeader(http.StatusOK)
			return
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r.Body, buf); err == nil {
			once.Do(func() { close(started) })
		}
		<-release
		w.WriteHeader(http.StatusOK)
	})
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{selfSignedCert(t)},
		NextProtos:   []string{"h3"},
	}, &quic.Config{})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		close(release)
		_ = ln.Close()
	})
	srv := &qhttp3.Server{Handler: handler}
	go func() {
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			go func() { _ = srv.ServeQUICConn(conn) }()
		}
	}()

	tr, err := New(Config{
		ServerURL: "https://" + ln.Addr().String(),
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 测试服务器自签证书
			NextProtos:         []string{"h3"},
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
	_, err = stream.Write([]byte("ping"))
	require.NoError(t, err)
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		require.FailNow(t, "server never observed the in-flight h3 request")
	}

	liveCtx, cancelLive := context.WithTimeout(context.Background(), time.Second)
	defer cancelLive()
	alive, known := stream.ConnAlive(liveCtx)
	require.True(t, known, "h3 stream must have a verified connection identity for ConnAlive")
	require.True(t, alive, "HEAD /v3/probe on the stream's connection must count as alive")
}
