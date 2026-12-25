package connpool

import (
	"context"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/require"
)

// ownerPool 是可观测、可阻塞的池，用来固定代际所有权的时序。
type ownerPool struct {
	closes      atomic.Int32
	retireDials atomic.Int32
	idleCloses  atomic.Int32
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
	p.idleCloses.Add(1)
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
func (p *ownerPool) ResolveConn(net.Conn) *Conn { return nil }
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
	require.NoError(t, err, "NewH2")
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

func openOwnerStream(t *testing.T, tr transport.Transport) (transport.Attempt, *poolStream) {
	t.Helper()
	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
		HighPriority: true,
	})
	require.NoError(t, err, "Open")
	ps, ok := stream.(*poolStream)
	require.True(t, ok, "stream type = %T, want *poolStream", stream)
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
		require.Fail(t, "RoundTrip never entered old pool")
	}
	oldGen := ps.gen.Load()
	tok := oldGen.RegisterConn(NewConn(&countingConn{}))

	oldGen.Retire(tok)
	require.NotSame(t, oldGen, ps.slot.generation(), "natural connection retire must advance the slot generation")
	{
		got := oldPool.retireDials.Load()
		require.Equal(t, int32(1), got, "old pool RetireNewDials = %d, want 1", got)
	}
	{
		got := oldPool.closes.Load()
		require.Zero(t, got, "old pool closed %d times while the stream lease is active", got)
	}

	// 调用方已关闭流，但 RoundTrip 还没返回：租约必须继续保护旧池。
	{
		err := stream.Close()
		require.NoError(t, err, "stream.Close")
	}
	{
		got := oldPool.closes.Load()
		require.Zero(t, got, "old pool closed %d times while RoundTrip was still in progress", got)
	}
	close(oldPool.rtRelease)
	waitFor(t, "old pool closed after last lease settled", func() bool { return oldPool.closes.Load() == 1 })

	{
		err := tr.Close()
		require.NoError(t, err, "Transport.Close")
	}
	{
		got := oldPool.closes.Load()
		require.Equal(t, int32(1), got, "old pool closed %d times after Transport.Close, want exactly once", got)
	}
	{
		got := f.pool(1).closes.Load()
		require.Equal(t, int32(1), got, "current generation pool closed %d times by Transport.Close, want 1", got)
	}
}

// Transport.Close 对仍被租约引用的退役代也必须强制关闭，并在返回前等待所有代的关闭完成。
func TestTransportCloseForceClosesRetiredLeasedGeneration(t *testing.T) {
	f := &ownerFactory{}
	tr := newOwnerTransport(t, f)
	oldPool := f.pool(0)
	stream, ps := openOwnerStream(t, tr)
	oldGen := ps.gen.Load()
	tok := oldGen.RegisterConn(NewConn(&countingConn{}))

	oldGen.Retire(tok)
	{
		got := oldPool.closes.Load()
		require.Zero(t, got, "old pool closed %d times before its lease was released", got)
	}
	{
		err := tr.Close()
		require.NoError(t, err, "Transport.Close")
	}
	{
		got := oldPool.closes.Load()
		require.Equal(t, int32(1), got, "retired leased pool closed %d times by Transport.Close, want 1", got)
	}
	{
		got := f.pool(1).closes.Load()
		require.Equal(t, int32(1), got, "current pool closed %d times by Transport.Close, want 1", got)
	}
	_ = stream.Close()
	{
		got := oldPool.closes.Load()
		require.Equal(t, int32(1), got, "old pool closed %d times after late lease release, want 1", got)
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
	tok := oldGen.RegisterConn(NewConn(&countingConn{}))

	retireDone := make(chan struct{})
	go func() {
		defer close(retireDone)
		oldGen.Retire(tok)
	}()
	select {
	case <-oldPool.retireEntered:
	case <-time.After(2 * time.Second):
		require.Fail(t, "retire never reached RetireNewDials")
	}
	require.NotSame(t, oldGen, ps.slot.generation(), "generation must already be replaced before RetireNewDials blocks")

	closeDone := make(chan error, 1)
	go func() { closeDone <- tr.Close() }()
	select {
	case err := <-closeDone:
		require.NoError(t, err, "Transport.Close")
	case <-time.After(2 * time.Second):
		require.Fail(t, "Transport.Close must not wait for an in-progress retire to call RetireNewDials")
	}
	{
		got := oldPool.closes.Load()
		require.Equal(t, int32(1), got, "retired pool closed %d times by Transport.Close, want 1", got)
	}
	{
		got := f.pool(1).closes.Load()
		require.Equal(t, int32(1), got, "current pool closed %d times by Transport.Close, want 1", got)
	}
	close(oldPool.retireRelease)
	select {
	case <-retireDone:
	case <-time.After(2 * time.Second):
		require.Fail(t, "retire did not finish after releasing RetireNewDials")
	}
	{
		got := oldPool.closes.Load()
		require.Equal(t, int32(1), got, "old pool closed %d times after concurrent retire finished, want 1", got)
	}
	{
		created := f.poolCount()
		require.Equal(t, 2, created, "pools created = %d after Close, want 2", created)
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

	require.True(t, stream.Abort(transport.AbortUnresponsive), "RetireConn = false, want true")
	require.NotSame(t, oldGen, ps.slot.generation(), "soft retire must advance the slot to a new generation")
	{
		got := oldPool.retireDials.Load()
		require.Equal(t, int32(1), got, "old pool RetireNewDials = %d, want 1", got)
	}
	{
		got := oldPool.closes.Load()
		require.Zero(t, got, "old pool closed %d times while the stream lease is active, want 0", got)
	}

	second, ps2 := openOwnerStream(t, tr)
	newGen := ps2.gen.Load()
	require.False(t, newGen == nil || newGen == oldGen, "second stream generation = %p, want a generation after %p", newGen, oldGen)
	{
		got := f.pool(1).closes.Load()
		require.Zero(t, got, "replacement pool closed %d times before its stream finished, want 0", got)
	}
	// 旧流再次退役自己已经退役的代：仍报告 true，但不触碰当前代。
	require.True(t, stream.Abort(transport.AbortUnresponsive), "retiring an already retired generation must still report true")
	require.Same(t, newGen, ps.slot.generation(), "retiring an old generation replaced the current generation")
	{
		got := oldPool.retireDials.Load()
		require.Equal(t, int32(1), got, "old pool RetireNewDials = %d after repeated retire, want 1", got)
	}
	{
		got := oldPool.closes.Load()
		require.Zero(t, got, "old pool closed %d times before the last lease was released, want 0", got)
	}

	{
		err := stream.Close()
		require.NoError(t, err, "first stream.Close")
	}
	waitFor(t, "old pool closed after last lease", func() bool { return oldPool.closes.Load() == 1 })
	{
		got := f.pool(1).closes.Load()
		require.Zero(t, got, "replacement pool closed %d times after old pool drained, want 0", got)
	}
	{
		err := second.Close()
		require.NoError(t, err, "second stream.Close")
	}
	{
		err := tr.Close()
		require.NoError(t, err, "Transport.Close")
	}
	{
		got := oldPool.closes.Load()
		require.Equal(t, int32(1), got, "old pool closed %d times after Transport.Close, want 1", got)
	}
}

// 流尚未提交或没有可退役代时 RetireConn 必须返回 false，不能凭空换代。
func TestPoolStreamRetireConnWithoutSubmissionIsNoop(t *testing.T) {
	require.False(t, (&poolStream{}).Abort(transport.AbortUnresponsive), "a bare stream has nothing to retire")
	slot := &transportSlot{}
	s := &poolStream{slot: slot}
	require.False(t, s.Abort(transport.AbortUnresponsive), "a stream that was never submitted must not retire the slot")
	require.Nil(t, slot.generation(), "the slot must stay untouched")
}
