package connpool

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/require"
)

// idleRetirePool 模拟 net/http 池：RoundTrip 入口检查拨号门禁；CloseIdleConnections 关闭
// 空闲 persistConn 时经 Gen.Retire 换代。idleGo 让测试把关闭停在"已通过 !inUse() 检查"之后。
type idleRetirePool struct {
	gen     Gen
	tok     *Conn
	retired atomic.Bool
	idleIn  chan struct{}
	idleGo  chan struct{}
	idleOne sync.Once

	rtCalls   atomic.Int32
	rtBlock   chan struct{}
	rtEntered chan struct{}
}

func (p *idleRetirePool) RoundTrip(req *http.Request) (*http.Response, error) {
	n := p.rtCalls.Add(1)
	if p.rtBlock != nil && n == 2 {
		close(p.rtEntered)
		<-p.rtBlock
	}
	if p.retired.Load() {
		return nil, fmt.Errorf("%w: use of closed network connection", transport.ErrPoolRetired)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/octet-stream"}},
		Body:       http.NoBody,
		Request:    req,
	}, nil
}

func (p *idleRetirePool) CloseIdleConnections() {
	p.idleOne.Do(func() {
		close(p.idleIn)
		<-p.idleGo
	})
	p.gen.Retire(p.tok)
}

func (p *idleRetirePool) RetireNewDials()            { p.retired.Store(true) }
func (p *idleRetirePool) Close() error               { p.retired.Store(true); return nil }
func (p *idleRetirePool) ConnAlive() bool            { return !p.retired.Load() }
func (p *idleRetirePool) SameGenerationRedial() bool { return false }

type idleRetireFactory struct {
	mu    sync.Mutex
	pools []*idleRetirePool
}

func (f *idleRetireFactory) NewPool(g Gen) Pool {
	p := &idleRetirePool{gen: g, idleIn: make(chan struct{}), idleGo: make(chan struct{})}
	f.mu.Lock()
	f.pools = append(f.pools, p)
	f.mu.Unlock()
	return p
}

func (f *idleRetireFactory) pool(i int) *idleRetirePool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pools[i]
}

// CloseIdle 通过 !inUse() 后并发 Acquire 把槽位占给新流：空闲关闭把这一代退役并封死
// 拨号入口，新流必须在槽位的新一代上重试成功，而不是把这次竞态报成连接故障。
func TestOpenRetriesOnNextGenerationAfterIdleCloseRace(t *testing.T) {
	f := &idleRetireFactory{}
	tr, err := NewH2(H2Config{
		Factory:         f,
		ServerURL:       "https://example.com",
		Timeouts:        config.Timeouts{Base: 2 * time.Second},
		MaxSlotCount:    1,
		StreamThreshold: 1,
	})
	require.NoError(t, err, "NewH2")
	t.Cleanup(func() { _ = tr.Close() })
	pt := tr.(*poolTransport)
	slot := h2Sched(t, pt).priority.slots[0]
	p0 := f.pool(0)
	p0.tok = p0.gen.RegisterConn(p0)

	streamA, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP, Salt: "a", HighPriority: true})
	require.NoError(t, err, "Open A")
	go func() { _, _ = streamA.Write([]byte("x")) }()
	{
		err := streamA.AwaitResponse(context.Background())
		require.NoError(t, err, "AwaitResponse A")
	}
	_ = streamA.Close()
	require.Eventually(t, func() bool { return !slot.inUse() }, 2*time.Second, time.Millisecond,
		"stream A did not release the slot")
	genBefore := slot.generation()

	p0.rtBlock = make(chan struct{})
	p0.rtEntered = make(chan struct{})
	idleDone := make(chan struct{})
	go func() { tr.CloseIdle(); close(idleDone) }()
	select {
	case <-p0.idleIn:
	case <-time.After(2 * time.Second):
		require.Fail(t, "CloseIdleConnections not entered")
	}

	streamB, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP, Salt: "b", HighPriority: true})
	require.NoError(t, err, "Open B")
	t.Cleanup(func() { _ = streamB.Close() })
	go func() { _, _ = streamB.Write([]byte("x")) }()
	select {
	case <-p0.rtEntered:
	case <-time.After(2 * time.Second):
		require.Fail(t, "stream B did not reach the old generation's pool")
	}
	require.Equal(t, int32(1), slot.active.Load(), "active = %d, want 1", slot.active.Load())

	// 放行空闲关闭：旧连接关闭 -> Retire -> 换代 + 旧池封门禁，随后放行 B 的旧代 RoundTrip。
	close(p0.idleGo)
	<-idleDone
	close(p0.rtBlock)

	waitCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	{
		err := streamB.AwaitResponse(waitCtx)
		require.NoError(t, err, "stream B should transparently move to the new generation, got %v", err)
	}
	require.NotSame(t, genBefore, slot.generation(), "expected the slot generation to advance after the idle close")
	p1 := f.pool(1)
	{
		got := p1.rtCalls.Load()
		require.Equal(t, int32(1), got, "new generation RoundTrip calls = %d, want 1", got)
	}
	require.True(t, slot.inUse(), "stream B should still hold the slot")
}

type dialRetiredPool struct {
	gen   Gen
	tok   *Conn
	calls atomic.Int32
}

func (p *dialRetiredPool) RoundTrip(*http.Request) (*http.Response, error) {
	if p.calls.Add(1) == 1 {
		// 模拟拨号阶段 gate 退役：真实路径里由 trackedConn.Close → Retire 换代并封门禁。
		p.gen.Retire(p.tok)
		return nil, fmt.Errorf("%w: use of closed network connection", transport.ErrDialRetired)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/octet-stream"}},
		Body:       http.NoBody,
	}, nil
}
func (p *dialRetiredPool) CloseIdleConnections()      {}
func (p *dialRetiredPool) RetireNewDials()            {}
func (p *dialRetiredPool) Close() error               { return nil }
func (p *dialRetiredPool) ConnAlive() bool            { return true }
func (p *dialRetiredPool) SameGenerationRedial() bool { return false }

type dialRetiredFactory struct {
	mu    sync.Mutex
	pools []*dialRetiredPool
}

func (f *dialRetiredFactory) NewPool(g Gen) Pool {
	p := &dialRetiredPool{gen: g}
	f.mu.Lock()
	f.pools = append(f.pools, p)
	f.mu.Unlock()
	return p
}

func (f *dialRetiredFactory) pool(i int) *dialRetiredPool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pools[i]
}

// 拨号阶段被退役拒绝（ErrDialRetired）时请求体可能已被 HTTP 栈关闭：引擎不得拿同一个
// 请求换新代重试，也不得把它包成 ErrConnRetired 交给 failover 判死 h2。
func TestOpenDoesNotRetryDialRetiredError(t *testing.T) {
	f := &dialRetiredFactory{}
	tr, err := NewH2(H2Config{
		Factory:         f,
		ServerURL:       "https://example.com",
		Timeouts:        config.Timeouts{Base: 2 * time.Second},
		MaxSlotCount:    1,
		StreamThreshold: 1,
	})
	require.NoError(t, err, "NewH2")
	t.Cleanup(func() { _ = tr.Close() })
	pt := tr.(*poolTransport)
	slot := h2Sched(t, pt).priority.slots[0]
	p0 := f.pool(0)
	p0.tok = p0.gen.RegisterConn(p0)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP, Salt: "a", HighPriority: true})
	require.NoError(t, err, "Open")
	t.Cleanup(func() { _ = stream.Close() })
	go func() { _, _ = stream.Write([]byte("x")) }()
	waitCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	awErr := stream.AwaitResponse(waitCtx)
	require.ErrorIs(t, awErr, transport.ErrDialRetired, "AwaitResponse err = %v, want ErrDialRetired", awErr)
	require.NotErrorIs(t, awErr, transport.ErrConnRetired, "dial-retired error must not be wrapped as ErrConnRetired: %v", awErr)
	{
		got := p0.calls.Load()
		require.Equal(t, int32(1), got, "old-generation RoundTrip calls = %d, want 1 (no retry with the same request)", got)
	}
	require.False(t, len(f.pools) != 2 || f.pool(1).calls.Load() != 0, "engine retried on the new generation with the same request: pools=%d newCalls=%d", len(f.pools), f.pool(1).calls.Load())
	require.NotSame(t, p0.gen, slot.generation(), "slot must have advanced to the new generation")
}
