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

// ownerPool 是可观测、可阻塞的池，用来固定代际所有权的时序。
type ownerPool struct {
	closes      atomic.Int32
	retireDials atomic.Int32
	alive       atomic.Bool

	rtEntered chan struct{}
	rtRelease chan struct{}
	rtOnce    sync.Once

	retireEntered chan struct{}
	retireRelease chan struct{}
	retireOnce    sync.Once

	idleEntered chan struct{}
	idleRelease chan struct{}
	idleOnce    sync.Once
}

func (p *ownerPool) RoundTrip(*http.Request) (*http.Response, error) {
	if p.rtEntered != nil {
		p.rtOnce.Do(func() { close(p.rtEntered) })
		<-p.rtRelease
	}
	return nil, http.ErrNotSupported
}

func (p *ownerPool) RetireNewDials() {
	p.retireDials.Add(1)
	if p.retireEntered != nil {
		p.retireOnce.Do(func() { close(p.retireEntered) })
		<-p.retireRelease
	}
}

func (p *ownerPool) CloseIdleConnections() {
	if p.idleEntered != nil {
		p.idleOnce.Do(func() { close(p.idleEntered) })
		<-p.idleRelease
	}
}

func (p *ownerPool) Close() error {
	p.closes.Add(1)
	p.alive.Store(false)
	return nil
}

func (p *ownerPool) ConnAlive() bool            { return p.alive.Load() }
func (p *ownerPool) SameGenerationRedial() bool { return false }

type ownerFactory struct {
	mu        sync.Mutex
	pools     []*ownerPool
	configure func(index int, p *ownerPool)
}

func (f *ownerFactory) NewPool(Gen) Pool {
	p := &ownerPool{}
	p.alive.Store(true)
	f.mu.Lock()
	index := len(f.pools)
	f.pools = append(f.pools, p)
	f.mu.Unlock()
	if f.configure != nil {
		f.configure(index, p)
	}
	return p
}

func (f *ownerFactory) pool(index int) *ownerPool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pools[index]
}

func (f *ownerFactory) poolCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.pools)
}

func newOwnerTransport(t *testing.T, f *ownerFactory) transport.Transport {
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

func openOwnerStream(t *testing.T, tr transport.Transport) (transport.Stream, *poolStream) {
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
	waitFor(t, "stream acquires a generation lease", func() bool { return ps.gen.Load() != nil })
	return stream, ps
}

// 退役代在租约归零前不关闭；流结束但 RoundTrip 尚未返回时也不能关闭；返回后恰好关闭一次。
func TestRetiredGenerationWaitsForLeaseAndRoundTrip(t *testing.T) {
	f := &ownerFactory{configure: func(i int, p *ownerPool) {
		if i == 0 {
			p.rtEntered = make(chan struct{})
			p.rtRelease = make(chan struct{})
		}
	}}
	tr := newOwnerTransport(t, f)
	oldPool := f.pool(0)
	stream, ps := openOwnerStream(t, tr)
	select {
	case <-oldPool.rtEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("RoundTrip never entered old pool")
	}
	oldGen := ps.gen.Load()
	tok := oldGen.RegisterConn(&countingConn{})

	oldGen.Retire(tok)
	if ps.slot.generation() == oldGen {
		t.Fatal("natural connection retire must advance the slot generation")
	}
	if got := oldPool.retireDials.Load(); got != 1 {
		t.Fatalf("old pool RetireNewDials = %d, want 1", got)
	}
	if got := oldPool.closes.Load(); got != 0 {
		t.Fatalf("old pool closed %d times while the stream lease is active", got)
	}

	// 调用方已关闭流，但 RoundTrip 还没返回：租约必须继续保护旧池。
	if err := stream.Close(); err != nil {
		t.Fatalf("stream.Close: %v", err)
	}
	if got := oldPool.closes.Load(); got != 0 {
		t.Fatalf("old pool closed %d times while RoundTrip was still in progress", got)
	}
	close(oldPool.rtRelease)
	waitFor(t, "old pool closed after last lease settled", func() bool { return oldPool.closes.Load() == 1 })

	if err := tr.Close(); err != nil {
		t.Fatalf("Transport.Close: %v", err)
	}
	if got := oldPool.closes.Load(); got != 1 {
		t.Fatalf("old pool closed %d times after Transport.Close, want exactly once", got)
	}
	if got := f.pool(1).closes.Load(); got != 1 {
		t.Fatalf("current generation pool closed %d times by Transport.Close, want 1", got)
	}
}

// Transport.Close 对仍被租约引用的退役代也必须强制关闭，并在返回前等待所有代的关闭完成。
func TestTransportCloseForceClosesRetiredLeasedGeneration(t *testing.T) {
	f := &ownerFactory{}
	tr := newOwnerTransport(t, f)
	oldPool := f.pool(0)
	stream, ps := openOwnerStream(t, tr)
	oldGen := ps.gen.Load()
	tok := oldGen.RegisterConn(&countingConn{})

	oldGen.Retire(tok)
	if got := oldPool.closes.Load(); got != 0 {
		t.Fatalf("old pool closed %d times before its lease was released", got)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("Transport.Close: %v", err)
	}
	if got := oldPool.closes.Load(); got != 1 {
		t.Fatalf("retired leased pool closed %d times by Transport.Close, want 1", got)
	}
	if got := f.pool(1).closes.Load(); got != 1 {
		t.Fatalf("current pool closed %d times by Transport.Close, want 1", got)
	}
	_ = stream.Close()
	if got := oldPool.closes.Load(); got != 1 {
		t.Fatalf("old pool closed %d times after late lease release, want 1", got)
	}
}

// 换代已发生但旧池的 RetireNewDials 被拖住时，Close 仍必须看到并关闭旧代；并发退役不得
// 在 Close 之后留下未登记或重复关闭的代。
func TestTransportCloseCoversConcurrentRetirement(t *testing.T) {
	f := &ownerFactory{configure: func(i int, p *ownerPool) {
		if i == 0 {
			p.retireEntered = make(chan struct{})
			p.retireRelease = make(chan struct{})
		}
	}}
	tr := newOwnerTransport(t, f)
	oldPool := f.pool(0)
	stream, ps := openOwnerStream(t, tr)
	oldGen := ps.gen.Load()
	tok := oldGen.RegisterConn(&countingConn{})

	retireDone := make(chan struct{})
	go func() {
		defer close(retireDone)
		oldGen.Retire(tok)
	}()
	select {
	case <-oldPool.retireEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("retire never reached RetireNewDials")
	}
	if ps.slot.generation() == oldGen {
		t.Fatal("generation must already be replaced before RetireNewDials blocks")
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- tr.Close() }()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Transport.Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Transport.Close must not wait for an in-progress retire to call RetireNewDials")
	}
	if got := oldPool.closes.Load(); got != 1 {
		t.Fatalf("retired pool closed %d times by Transport.Close, want 1", got)
	}
	if got := f.pool(1).closes.Load(); got != 1 {
		t.Fatalf("current pool closed %d times by Transport.Close, want 1", got)
	}
	close(oldPool.retireRelease)
	select {
	case <-retireDone:
	case <-time.After(2 * time.Second):
		t.Fatal("retire did not finish after releasing RetireNewDials")
	}
	if got := oldPool.closes.Load(); got != 1 {
		t.Fatalf("old pool closed %d times after concurrent retire finished, want 1", got)
	}
	if created := f.poolCount(); created != 2 {
		t.Fatalf("pools created = %d after Close, want 2", created)
	}
	_ = stream.Close()
}

// 软退役只换代并封住旧池拨号入口，不关闭仍被本流租约保护的连接；新流落到新代，
// 旧流结束才回收旧池。重复退役旧代不得顶掉当前代，也不得重复调用 RetireNewDials。
func TestRetireConnRetiresGenerationWithoutClosingLeasedPool(t *testing.T) {
	f := &ownerFactory{}
	tr := newOwnerTransport(t, f)
	oldPool := f.pool(0)
	stream, ps := openOwnerStream(t, tr)
	oldGen := ps.gen.Load()

	if !stream.RetireConn() {
		t.Fatal("RetireConn = false, want true")
	}
	if ps.slot.generation() == oldGen {
		t.Fatal("soft retire must advance the slot to a new generation")
	}
	if got := oldPool.retireDials.Load(); got != 1 {
		t.Fatalf("old pool RetireNewDials = %d, want 1", got)
	}
	if got := oldPool.closes.Load(); got != 0 {
		t.Fatalf("old pool closed %d times while the stream lease is active, want 0", got)
	}

	second, ps2 := openOwnerStream(t, tr)
	newGen := ps2.gen.Load()
	if newGen == nil || newGen == oldGen {
		t.Fatalf("second stream generation = %p, want a generation after %p", newGen, oldGen)
	}
	if got := f.pool(1).closes.Load(); got != 0 {
		t.Fatalf("replacement pool closed %d times before its stream finished, want 0", got)
	}
	// 旧流再次退役自己已经退役的代：仍报告 true，但不触碰当前代。
	if !stream.RetireConn() {
		t.Fatal("retiring an already retired generation must still report true")
	}
	if ps.slot.generation() != newGen {
		t.Fatal("retiring an old generation replaced the current generation")
	}
	if got := oldPool.retireDials.Load(); got != 1 {
		t.Fatalf("old pool RetireNewDials = %d after repeated retire, want 1", got)
	}
	if got := oldPool.closes.Load(); got != 0 {
		t.Fatalf("old pool closed %d times before the last lease was released, want 0", got)
	}

	if err := stream.Close(); err != nil {
		t.Fatalf("first stream.Close: %v", err)
	}
	waitFor(t, "old pool closed after last lease", func() bool { return oldPool.closes.Load() == 1 })
	if got := f.pool(1).closes.Load(); got != 0 {
		t.Fatalf("replacement pool closed %d times after old pool drained, want 0", got)
	}
	if err := second.Close(); err != nil {
		t.Fatalf("second stream.Close: %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("Transport.Close: %v", err)
	}
	if got := oldPool.closes.Load(); got != 1 {
		t.Fatalf("old pool closed %d times after Transport.Close, want 1", got)
	}
}

// 流尚未提交或没有可退役代时 RetireConn 必须返回 false，不能凭空换代。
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
