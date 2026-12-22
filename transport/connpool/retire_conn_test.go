package connpool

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

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

type retireTrackPool struct {
	stubPool
	retireNewDials atomic.Int32
	closeIdle      atomic.Int32
	closes         atomic.Int32
}

func (p *retireTrackPool) RetireNewDials()       { p.retireNewDials.Add(1) }
func (p *retireTrackPool) CloseIdleConnections() { p.closeIdle.Add(1) }
func (p *retireTrackPool) Close() error          { p.closes.Add(1); return nil }

// 软退役必须只换代并封住旧池的拨号入口：本流仍在飞时不关闭旧连接，等最后一个流结束
// 后才回收旧池。
func TestPoolStreamRetireConnAdvancesGenerationWithoutClosingConnection(t *testing.T) {
	oldPool := &retireTrackPool{}
	slot := &transportSlot{}
	slot.newGen = func() *slotTransport {
		return &slotTransport{slot: slot, pool: &stubPool{}}
	}
	gen := &slotTransport{slot: slot, pool: oldPool}
	slot.gen.Store(gen)
	conn := &countingConn{}
	sc := NewConn(conn)
	gen.conn.Store(sc)

	s := &poolStream{slot: slot}
	s.gen.Store(gen)
	s.conn.Store(sc)
	// 本流仍在飞（RoundTrip 已返回、流尚未结束）。
	s.beginAttempt(gen)
	s.afterRoundTrip(false)

	if !s.RetireConn() {
		t.Fatal("RetireConn = false, want true")
	}
	if got := conn.closes.Load(); got != 0 {
		t.Fatalf("connection closes = %d, want 0 (soft retire must not close the old connection while in flight)", got)
	}
	if slot.generation() == gen {
		t.Fatal("the slot must move to a new generation so the retry opens a new connection")
	}
	if slot.connIdentity() != nil {
		t.Fatal("the new generation must start without a connection")
	}
	if got := oldPool.retireNewDials.Load(); got != 1 {
		t.Fatalf("old pool RetireNewDials calls = %d, want 1", got)
	}
	if got := oldPool.closeIdle.Load(); got != 0 {
		t.Fatalf("old pool CloseIdleConnections calls = %d, want 0", got)
	}
	if got := oldPool.closes.Load(); got != 0 {
		t.Fatalf("old pool Close calls = %d, want 0 while the stream is in flight", got)
	}

	// 旧代上的流再次退役：不得顶掉新代，也不得关闭新代已经拨出的连接。
	newGen := slot.generation()
	newConn := &countingConn{}
	newSC := NewConn(newConn)
	newGen.conn.Store(newSC)
	if !s.RetireConn() {
		t.Fatal("retiring an already retired generation must still report true")
	}
	if slot.generation() != newGen {
		t.Fatal("retiring an old generation must not replace the current one")
	}
	if newGen.conn.Load() != newSC || newConn.closes.Load() != 0 {
		t.Fatal("the replacement generation and its connection must stay untouched")
	}
	if got := oldPool.closes.Load(); got != 0 {
		t.Fatalf("old pool Close calls = %d, want 0 before the last stream finishes", got)
	}

	// 最后一个流结束：旧池在排空后被回收，新代连接不受影响。
	s.finish()
	if got := oldPool.closes.Load(); got != 1 {
		t.Fatalf("old pool closes after the last stream finished = %d, want 1", got)
	}
	if newConn.closes.Load() != 0 || slot.generation() != newGen || newGen.conn.Load() != newSC {
		t.Fatal("closing the drained old pool must not touch the replacement generation")
	}
}

func TestPoolStreamRetireConnWithoutSubmissionIsNoop(t *testing.T) {
	if (&poolStream{}).RetireConn() {
		t.Fatal("a bare stream has nothing to retire")
	}
	slot := &transportSlot{}
	s := &poolStream{slot: slot}
	if s.RetireConn() {
		t.Fatal("a stream that was never submitted must not retire the slot")
	}
	if slot.generation() != nil {
		t.Fatal("the slot must stay untouched")
	}
}

// 用真实 h2 连接固定软退役的端到端效果：一条流在飞（服务端尚未应答）时，同一连接上的
// 另一条流请求退役，旧连接不关闭、在飞流照常收到应答；之后新开的流必须落在新连接上。
func TestHTTP2Transport_RetireConnKeepsInflightStreamsOnOldConnection(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	var first sync.Once
	var conns atomic.Int32

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 4)
		_, _ = io.ReadFull(r.Body, buf)
		first.Do(func() {
			close(entered)
			<-release
		})
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.EnableHTTP2 = true
	srv.Config.Protocols = &http.Protocols{}
	srv.Config.Protocols.SetHTTP2(true)
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(release) })
		srv.Close()
	})

	tr := newRecoveryTransport(t, srv.URL, "")
	open := func() transport.Stream {
		t.Helper()
		stream, err := tr.Open(context.Background(), transport.OpenRequest{
			Endpoint:     config.EndpointTCP,
			Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
			HighPriority: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return stream
	}

	inFlight := open()
	defer inFlight.Close() //nolint:errcheck
	if _, err := inFlight.Write([]byte("abcd")); err != nil {
		t.Fatalf("write on the in-flight stream: %v", err)
	}
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("server never received the in-flight request")
	}

	if !inFlight.RetireConn() {
		t.Fatal("RetireConn = false, want true")
	}
	releaseOnce.Do(func() { close(release) })

	awaitResponse(t, inFlight, 2*time.Second)
	body, err := io.ReadAll(inFlight)
	if err != nil {
		t.Fatalf("in-flight stream failed after soft retire: %v", err)
	}
	if string(body) != "ok" {
		t.Fatalf("in-flight stream body = %q, want %q", body, "ok")
	}
	_ = inFlight.Close()

	fresh := open()
	defer fresh.Close() //nolint:errcheck
	if _, err := fresh.Write([]byte("abcd")); err != nil {
		t.Fatalf("write on the post-retire stream: %v", err)
	}
	awaitResponse(t, fresh, 2*time.Second)
	if _, err := io.ReadAll(fresh); err != nil {
		t.Fatalf("post-retire stream read: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for conns.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := conns.Load(); got < 2 {
		t.Fatalf("server saw %d connections, want at least 2 after soft retire", got)
	}
}
