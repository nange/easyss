package http2

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/require"
	xhttp2 "golang.org/x/net/http2"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/connpool"
)

type testStreamEvidence struct {
	localEnded  atomic.Bool
	binding     atomic.Pointer[testProtocolBinding]
	callbacksMu sync.Mutex
	callbacks   []func()
}

func (e *testStreamEvidence) LocalEnded() bool { return e.localEnded.Load() }

type testProtocolBinding struct {
	active atomic.Bool
}

func (b *testProtocolBinding) End() { b.active.Store(false) }

func (e *testStreamEvidence) BindProtocol(_ *connpool.Conn, onLocalEnd func()) (connpool.ProtocolBinding, bool) {
	b := &testProtocolBinding{}
	b.active.Store(true)
	e.binding.Store(b)
	if e.localEnded.Load() {
		return b, true
	}
	if onLocalEnd != nil {
		e.callbacksMu.Lock()
		e.callbacks = append(e.callbacks, onLocalEnd)
		e.callbacksMu.Unlock()
	}
	return b, e.localEnded.Load()
}

func (e *testStreamEvidence) markLocalEnded() {
	if !e.localEnded.CompareAndSwap(false, true) {
		return
	}
	e.callbacksMu.Lock()
	callbacks := append([]func(){}, e.callbacks...)
	e.callbacks = nil
	e.callbacksMu.Unlock()
	for _, fn := range callbacks {
		fn()
	}
}

func newBoundHealth(t *testing.T) (*h2ConnHealth, *connpool.Conn, *testStreamEvidence) {
	t.Helper()
	h, tok := newHealthForTest()
	openStreamForTest(h, 1)
	ev := &testStreamEvidence{}
	h.bindStreamEvidence(ev)
	require.Equal(t, 1, activeEvidenceForTest(h))
	return h, tok, ev
}

func TestConnHealthProtocolBindingEndsWithActiveEvidence(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		end  func(*h2ConnHealth, *testStreamEvidence)
	}{
		{name: "inbound_end_stream", end: func(h *h2ConnHealth, _ *testStreamEvidence) {
			h.observeRead(makeFrame(h2FrameHeaders, h2FlagEndStream, 1, nil))
		}},
		{name: "inbound_reset", end: func(h *h2ConnHealth, _ *testStreamEvidence) {
			h.observeRead(makeFrame(h2FrameRSTStream, 0, 1, []byte{0, 0, 0, 8}))
		}},
		{name: "outbound_local_reset", end: func(h *h2ConnHealth, ev *testStreamEvidence) {
			ev.markLocalEnded()
			h.observeWrite(makeFrame(h2FrameRSTStream, 0, 1, []byte{0, 0, 0, 8}))
		}},
		{name: "graceful_goaway", end: func(h *h2ConnHealth, _ *testStreamEvidence) {
			h.observeRead(makeFrame(h2FrameGoAway, 0, 0, goAwayPayload(0, 0)))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _, ev := newBoundHealth(t)
			binding := ev.binding.Load()
			require.NotNil(t, binding)
			require.True(t, binding.active.Load(), "binding starts active")
			tc.end(h, ev)
			require.False(t, binding.active.Load(), "removing the protocol stream must end its binding")
			require.Zero(t, activeEvidenceForTest(h))
		})
	}
}

func TestConnHealthBindDoesNotOverwriteBoundStream(t *testing.T) {
	t.Parallel()
	h, _, first := newBoundHealth(t)
	firstBinding := first.binding.Load()
	require.NotNil(t, firstBinding)
	require.True(t, firstBinding.active.Load())

	second := &testStreamEvidence{}
	h.bindStreamEvidence(second)
	require.True(t, firstBinding.active.Load(), "a failed new request must not end the bound stream's handle")
	require.Nil(t, second.binding.Load(), "the new evidence must not take over the old stream ID")
	require.Same(t, first, h.streams[1])
	require.Equal(t, 1, activeEvidenceForTest(h))
}

func TestConnHealthReservedEvidenceBindsWhenHeadersHeadObserved(t *testing.T) {
	t.Parallel()
	h, _, first := newBoundHealth(t)
	second := &testStreamEvidence{}
	binding := newH2StreamBinding(second)
	h.reserveStreamEvidence(binding)
	h.observeWrite(makeFrame(h2FrameHeaders, 0, 3, nil))

	require.True(t, binding.bound.Load())
	require.Same(t, second, h.streams[3])
	require.NotNil(t, h.bindings[3])
	require.Same(t, first, h.streams[1])
	require.Equal(t, 2, activeEvidenceForTest(h))
}

func TestConnHealthReservedEvidenceTakesEarlyLocalVerdict(t *testing.T) {
	t.Parallel()
	h, _, first := newBoundHealth(t)
	second := &testStreamEvidence{}
	second.markLocalEnded()
	binding := newH2StreamBinding(second)
	h.reserveStreamEvidence(binding)
	h.observeWrite(makeFrame(h2FrameHeaders, 0, 3, nil))

	require.True(t, binding.bound.Load())
	require.Nil(t, h.streams[3], "a locally ended stream must not leave unbound active evidence")
	require.Same(t, first, h.streams[1])
	require.Equal(t, 1, activeEvidenceForTest(h))
}

func TestConnHealthUnwrittenReservationDoesNotTakeOverOldStream(t *testing.T) {
	t.Parallel()
	h, _, first := newBoundHealth(t)
	firstBinding := first.binding.Load()
	require.NotNil(t, firstBinding)
	second := &testStreamEvidence{}
	binding := newH2StreamBinding(second)
	h.reserveStreamEvidence(binding)
	h.finishHeaderBinding(binding)

	require.False(t, binding.bound.Load())
	require.Nil(t, second.binding.Load())
	require.True(t, firstBinding.active.Load(), "the old bound stream must stay intact")
	require.Same(t, first, h.streams[1])
	require.Equal(t, 1, activeEvidenceForTest(h))
}

// 未形成本地结论的流出站 RST 是内部/清理流量，不能抹掉协议活跃证据。
func TestConnHealthOutboundRSTKeepsPendingEvidence(t *testing.T) {
	t.Parallel()
	h, tok, _ := newBoundHealth(t)
	h.observeWrite(makeFrame(h2FrameRSTStream, 0, 1, []byte{0, 0, 0, 8}))
	require.Equal(t, 1, activeEvidenceForTest(h), "non-local outbound RST must not clear active evidence")

	h.closing()
	require.Error(t, tok.Failure(), "close after aborted cleanup RST must still be a connection failure")
}

// 本地结论已定后，出站 RST 只是正常收尾，必须清除活跃证据且不能误报。
func TestConnHealthLocallyEndedOutboundRSTClearsEvidence(t *testing.T) {
	t.Parallel()
	h, tok, ev := newBoundHealth(t)
	ev.markLocalEnded()
	h.observeWrite(makeFrame(h2FrameRSTStream, 0, 1, []byte{0, 0, 0, 8}))
	require.Zero(t, activeEvidenceForTest(h))

	h.closing()
	require.NoError(t, tok.Failure())
	require.True(t, tok.Ended())
}

// 本地结论已定但收尾 RST 尚未被观察到（或根本不发）时，连接关闭也不能把它算作证据。
func TestConnHealthLocallyEndedStreamWithoutRSTIsNotEvidence(t *testing.T) {
	t.Parallel()
	h, tok, ev := newBoundHealth(t)
	ev.markLocalEnded()
	h.closing()
	require.NoError(t, tok.Failure())
	require.True(t, tok.Ended())
}

// 尚未绑定流状态的出站 RST 保守地保留证据：绑定迟到时仍由健康观察器判定。
func TestConnHealthUnboundOutboundRSTKeepsEvidence(t *testing.T) {
	t.Parallel()
	h, tok := newHealthForTest()
	openStreamForTest(h, 1)
	h.observeWrite(makeFrame(h2FrameRSTStream, 0, 1, []byte{0, 0, 0, 8}))
	require.Equal(t, 1, activeEvidenceForTest(h))

	h.closing()
	require.Error(t, tok.Failure())
}

// 本地结论不需要等新帧到达就排除该流的活跃证据；协议集合本身只在帧事件时变化。
func TestConnHealthLocalEndExcludesEvidenceWithoutNewFrame(t *testing.T) {
	t.Parallel()
	h, tok := newHealthForTest()
	ev1 := &testStreamEvidence{}
	openStreamForTest(h, 1)
	h.bindStreamEvidence(ev1)
	h.observeWrite(makeFrame(h2FrameHeaders, 0, 3, nil))
	ev2 := &testStreamEvidence{}
	h.bindStreamEvidence(ev2)
	require.Equal(t, 2, activeEvidenceForTest(h))

	ev1.markLocalEnded()
	require.Equal(t, 1, activeEvidenceForTest(h), "first local conclusion must exclude its evidence without a new frame")
	ev2.markLocalEnded()
	require.Zero(t, activeEvidenceForTest(h), "all locally ended streams must be excluded from evidence")

	h.closing()
	require.NoError(t, tok.Failure())
}

// 真实服务端 PING 超时；卡住 trackedConn.Close 直到服务端收到标准库清理写出的 RST。
// 此时活跃证据必须仍被保留，释放关闭后连接所有者才能明确判死并送达通知。
func TestHTTP2LostPingEvidenceSurvivesRSTBeforeClose(t *testing.T) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{selfSignedForTest(t)},
		NextProtos:   []string{"h2"},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	rstSeen := make(chan struct{}, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		if err := c.(*tls.Conn).Handshake(); err != nil {
			return
		}
		_, _ = io.ReadFull(c, make([]byte, 24))
		fr := xhttp2.NewFramer(c, c)
		_ = fr.WriteSettings()
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			if _, ok := f.(*xhttp2.RSTStreamFrame); ok {
				select {
				case rstSeen <- struct{}{}:
				default:
				}
			}
			// 忽略 PING，强制标准库走 closeForLostPing。
		}
	}()

	closeEntered := make(chan struct{})
	releaseClose := make(chan struct{})
	var closeOnce, releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseClose) }) }
	defer release()
	tr, err := New(Config{
		ServerURL: "https://" + ln.Addr().String(),
		TLSConfig: &utls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 测试自签证书
			NextProtos:         config.NextProtos,
		},
		Timeouts: config.Timeouts{Base: 300 * time.Millisecond},
		closeHook: func() {
			closeOnce.Do(func() { close(closeEntered) })
			<-releaseClose
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0c2FsdA",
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

	readErr := make(chan error, 1)
	go func() {
		_, err := stream.Read(make([]byte, 1))
		readErr <- err
	}()

	select {
	case <-closeEntered:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "lost ping did not enter trackedConn.Close")
	}
	// trackedConn.Close 仍被屏障挡住，health.closing 尚未执行；先让清理 RST 到达服务端。
	select {
	case <-rstSeen:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "standard-library cleanup did not emit RST_STREAM before close observation")
	}
	release()

	select {
	case cause := <-failures:
		require.True(t, transport.IsConnectionFailure(cause), "cause = %T %v, want explicit connection failure", cause, cause)
		require.ErrorContains(t, cause, "active streams")
	case <-time.After(2 * time.Second):
		require.FailNow(t, "lost-ping close was recorded as normal after cleanup RST cleared active")
	}
	select {
	case err := <-readErr:
		require.Error(t, err)
	case <-time.After(2 * time.Second):
		require.FailNow(t, "lost-ping close did not wake the in-flight read")
	}
	require.NoError(t, stream.Close())
}

type captureH2Gen struct {
	mu   sync.Mutex
	toks []*connpool.Conn
}

func (g *captureH2Gen) RegisterConn(c io.Closer) *connpool.Conn {
	tok := connpool.NewConn(c)
	g.mu.Lock()
	g.toks = append(g.toks, tok)
	g.mu.Unlock()
	return tok
}

func (g *captureH2Gen) Retire(*connpool.Conn) {}

func (g *captureH2Gen) token() *connpool.Conn {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.toks) == 0 {
		return nil
	}
	return g.toks[0]
}

// 适配器必须真正通过 WroteHeaders 把协议流 ID 绑定到池的流级证据状态；本地结论已定后，
// 关闭响应体触发的出站 RST 才能清除活跃计数而不误伤连接。
func TestHTTP2RoundTripBindsStreamEvidenceAndLocalEndClearsIt(t *testing.T) {
	responseStarted := make(chan struct{})
	releaseHandler := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseHandler) }) }
	defer release()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		close(responseStarted)
		<-releaseHandler
	}))
	srv.EnableHTTP2 = true
	srv.Config.Protocols = &http.Protocols{}
	srv.Config.Protocols.SetHTTP2(true)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	gate := &dialGate{}
	gen := &captureH2Gen{}
	tr := buildTransportWithGate(gen, gate, &utls.Config{
		InsecureSkipVerify: true, //nolint:gosec // 测试自签证书
		NextProtos:         config.NextProtos,
	}, config.Timeouts{Base: time.Second}.Normalize(), defaultDialContext)
	pool := &netHTTPPool{t: tr, gate: gate}
	t.Cleanup(func() { _ = pool.Close() })

	ev := &testStreamEvidence{}
	ctx := connpool.WithStreamEvidence(context.Background(), ev)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/v3/tcp", nil)
	require.NoError(t, err)
	resp, err := pool.RoundTrip(req)
	require.NoError(t, err)
	select {
	case <-responseStarted:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "server did not send response headers")
	}

	tok := gen.token()
	require.NotNil(t, tok)
	gate.mu.Lock()
	var conn *trackedConn
	for c := range gate.conns {
		conn = c
	}
	gate.mu.Unlock()
	require.NotNil(t, conn)
	require.Eventually(t, func() bool {
		conn.health.mu.Lock()
		defer conn.health.mu.Unlock()
		_, bound := conn.health.streams[conn.health.outboundID]
		return bound
	}, time.Second, time.Millisecond,
		"WroteHeaders must bind this request's stream ID to the pool evidence state")
	conn.health.mu.Lock()
	bound := conn.health.streams[conn.health.outboundID]
	conn.health.mu.Unlock()
	require.Same(t, ev, bound, "WroteHeaders must bind this request's stream ID to the pool evidence state")
	require.Equal(t, 1, activeEvidenceForTest(conn.health))

	ev.markLocalEnded()
	require.NoError(t, resp.Body.Close())
	require.Eventually(t, func() bool { return activeEvidenceForTest(conn.health) == 0 }, time.Second, time.Millisecond,
		"outbound RST after a local conclusion must clear the active protocol stream")
	require.False(t, ev.binding.Load().active.Load(), "the pool's protocol binding must end with the active stream")
	release()
	require.NoError(t, tok.Failure())
}
