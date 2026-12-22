package connpool

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

// lifecyclePool 的 RoundTrip 一直挡到显式放行（故意不响应 ctx 取消）：这样才能确定地
// 验证旧池不会在 RoundTrip 返回之前被关闭——调用方结束本流并不代表 HTTP 栈已清理完 stream。
type lifecyclePool struct {
	entered     chan struct{}
	enteredOnce sync.Once
	release     chan struct{}
	releaseOnce sync.Once
	closes      atomic.Int32
	retireDials atomic.Int32
}

func newLifecyclePool() *lifecyclePool {
	return &lifecyclePool{entered: make(chan struct{}), release: make(chan struct{})}
}

func (p *lifecyclePool) RoundTrip(*http.Request) (*http.Response, error) {
	p.enteredOnce.Do(func() { close(p.entered) })
	<-p.release
	return nil, http.ErrNotSupported
}

// unblock 让这一池上阻塞的 RoundTrip 返回（测试收尾保证不泄漏 goroutine）。
func (p *lifecyclePool) unblock()        { p.releaseOnce.Do(func() { close(p.release) }) }
func (p *lifecyclePool) RetireNewDials() { p.retireDials.Add(1) }
func (p *lifecyclePool) CloseIdleConnections() {
}
func (p *lifecyclePool) Close() error               { p.closes.Add(1); return nil }
func (p *lifecyclePool) ConnAlive() bool            { return true }
func (p *lifecyclePool) SameGenerationRedial() bool { return false }

type lifecycleFactory struct {
	mu    sync.Mutex
	pools []*lifecyclePool
}

func (f *lifecycleFactory) NewPool(Gen) Pool {
	p := newLifecyclePool()
	f.mu.Lock()
	f.pools = append(f.pools, p)
	f.mu.Unlock()
	return p
}

func (f *lifecycleFactory) snapshot() []*lifecyclePool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*lifecyclePool(nil), f.pools...)
}

func newLifecycleTransport(t *testing.T, f *lifecycleFactory) transport.Transport {
	t.Helper()
	tr, err := NewH2(H2Config{
		Factory:         f,
		ServerURL:       "https://example.com",
		MaxSlotCount:    1,
		StreamThreshold: 1,
		Timeouts:        config.Timeouts{Base: time.Second},
	})
	if err != nil {
		t.Fatalf("NewH2: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

func openLifecycleStream(t *testing.T, tr transport.Transport) (transport.Stream, *poolStream) {
	t.Helper()
	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
		HighPriority: true,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	ps, ok := stream.(*poolStream)
	if !ok {
		t.Fatalf("stream type = %T, want *poolStream", stream)
	}
	return stream, ps
}

// TestSoftRetireClosesOldPoolAfterLastStreamFinishes 固定软退役旧池的生命周期：流的
// inflight 计数归零之前旧池不能关闭（旧连接仍在承载它），最后一个流结束后必须回收旧池。
func TestSoftRetireClosesOldPoolAfterLastStreamFinishes(t *testing.T) {
	f := &lifecycleFactory{}
	tr := newLifecycleTransport(t, f)
	stream, ps := openLifecycleStream(t, tr)

	// 等 goroutine 把流绑定到这一代并进入 RoundTrip：此时 inflight=1。
	var old *lifecyclePool
	deadline := time.Now().Add(2 * time.Second)
	for {
		gen := ps.gen.Load()
		if gen != nil {
			if p, ok := gen.pool.(*lifecyclePool); ok {
				old = p
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("stream never bound a generation")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-old.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("stream never entered RoundTrip")
	}

	if !stream.RetireConn() {
		t.Fatal("RetireConn = false, want true")
	}
	created := len(f.snapshot())
	if created < 2 {
		t.Fatalf("created pools = %d, want the replacement generation pool too", created)
	}
	if got := old.closes.Load(); got != 0 {
		t.Fatalf("old pool closed %d times while a stream was still bound, want 0", got)
	}

	if err := stream.Close(); err != nil {
		t.Fatalf("stream.Close: %v", err)
	}
	// 调用方结束了本流，但 RoundTrip 还没返回：HTTP 栈可能仍在清理这条 stream，旧池必须
	// 等 RoundTrip 返回后才关闭，否则 h2 的 CloseIdleConnections 会因连接仍被视为在用而漏掉。
	if got := old.closes.Load(); got != 0 {
		t.Fatalf("old pool closed %d times while RoundTrip was still in progress, want 0", got)
	}

	old.unblock()
	deadline = time.Now().Add(2 * time.Second)
	for old.closes.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := old.closes.Load(); got != 1 {
		t.Fatalf("old pool closes after the last stream fully settled = %d, want 1", got)
	}
	if got := old.retireDials.Load(); got == 0 {
		t.Fatal("old pool RetireNewDials must be called when the generation is retired")
	}
	for i, p := range f.snapshot() {
		if p == old {
			continue
		}
		if got := p.closes.Load(); got != 0 {
			t.Fatalf("pool %d closed %d times, want the replacement pool to stay open", i, got)
		}
	}
}

// TestTransportCloseClosesSoftRetiredPool 固定传输关闭时的兜底：软退役留下的旧池即使
// 当时仍被流引用，也必须在 Transport.Close 时被显式关闭，不能等到 IdleConnTimeout。
func TestTransportCloseClosesSoftRetiredPool(t *testing.T) {
	f := &lifecycleFactory{}
	tr := newLifecycleTransport(t, f)
	stream, ps := openLifecycleStream(t, tr)

	var old *lifecyclePool
	deadline := time.Now().Add(2 * time.Second)
	for {
		gen := ps.gen.Load()
		if gen != nil {
			if p, ok := gen.pool.(*lifecyclePool); ok {
				old = p
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("stream never bound a generation")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-old.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("stream never entered RoundTrip")
	}
	if !stream.RetireConn() {
		t.Fatal("RetireConn = false, want true")
	}
	if got := old.closes.Load(); got != 0 {
		t.Fatalf("old pool closed %d times before Transport.Close, want 0", got)
	}

	if err := tr.Close(); err != nil {
		t.Fatalf("Transport.Close: %v", err)
	}
	if got := old.closes.Load(); got == 0 {
		t.Fatal("soft-retired old pool must be closed by Transport.Close")
	}
	for i, p := range f.snapshot() {
		if p.closes.Load() == 0 {
			t.Errorf("pool %d was not closed by Transport.Close", i)
		}
	}
	// 关闭传输时 RoundTrip 仍未返回也必须能关掉旧池；放行后再结束流不重新启动连接。
	old.unblock()
	_ = stream.Close()
}

// 最后一个流的排空回收与退役登记并发时，已关闭的代不能留在 retiredPools 里；
// 否则每次竞态都会把旧池对象一直保留到 Transport.Close。
func TestMarkGenRetiredConcurrentDrainDoesNotLeaveStaleRegistration(t *testing.T) {
	for range 500 {
		slot := &transportSlot{}
		gen := &slotTransport{slot: slot, pool: &stubPool{}}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			slot.markGenRetired(gen)
		}()
		go func() {
			defer wg.Done()
			for !gen.retired.Load() {
			}
			gen.closeRetiredIfDrained()
		}()
		wg.Wait()

		slot.retiredMu.Lock()
		_, stale := slot.retiredPools[gen]
		slot.retiredMu.Unlock()
		if stale {
			t.Fatal("drained generation remained in retiredPools")
		}
	}
}
