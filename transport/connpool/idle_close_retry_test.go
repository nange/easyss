package connpool

import (
	"context"
	"fmt"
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

// idleRetirePool 模拟连接在取得租约后被池退役：第一次 RoundTrip 触发换代并返回
// ErrPoolRetired（入口拒绝），引擎应换到新一代重试同一条流。
type idleRetirePool struct {
	gen         Gen
	tok         *Conn
	retireFirst atomic.Bool
	rtCalls     atomic.Int32
}

func (p *idleRetirePool) RoundTrip(req *http.Request) (*http.Response, error) {
	n := p.rtCalls.Add(1)
	if p.retireFirst.CompareAndSwap(true, false) && n == 1 {
		p.gen.Retire(p.tok)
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

func (p *idleRetirePool) CloseIdleConnections()      {}
func (p *idleRetirePool) RetireNewDials()            {}
func (p *idleRetirePool) Close() error               { return nil }
func (p *idleRetirePool) ConnAlive() bool            { return true }
func (p *idleRetirePool) ResolveConn(net.Conn) *Conn { return nil }
func (p *idleRetirePool) SameGenerationRedial() bool { return false }

type idleRetireFactory struct {
	mu    sync.Mutex
	pools []*idleRetirePool
}

func (f *idleRetireFactory) NewPool(g Gen) Pool {
	p := &idleRetirePool{gen: g}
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

// 流取得旧代租约后该代被退役并在池入口拒绝（ErrPoolRetired）：请求体尚未被读取，
// 引擎必须改投槽位新一代重试成功，而不是把这次竞态报成连接故障。
func TestOpenRetriesOnNextGenerationAfterPoolRetired(t *testing.T) {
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
	p0.tok = p0.gen.RegisterConn(NewConn(p0))
	p0.retireFirst.Store(true)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP, Salt: "b", HighPriority: true})
	require.NoError(t, err, "Open")
	t.Cleanup(func() { _ = stream.Close() })
	go func() { _, _ = stream.Write([]byte("x")) }()
	waitCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	{
		err := stream.AwaitResponse(waitCtx)
		require.NoError(t, err, "stream should transparently move to the new generation, got %v", err)
	}
	require.NotSame(t, p0.gen, slot.generation(), "expected the slot generation to advance after the retire")
	p1 := f.pool(1)
	{
		got := p1.rtCalls.Load()
		require.Equal(t, int32(1), got, "new generation RoundTrip calls = %d, want 1", got)
	}
	require.Equal(t, int32(1), p0.rtCalls.Load(), "old generation RoundTrip calls = %d, want 1 (rejected at entry)", p0.rtCalls.Load())
	require.True(t, slot.inUse(), "the stream should still hold the slot")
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
func (p *dialRetiredPool) ResolveConn(net.Conn) *Conn { return nil }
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
// 请求换新代重试，也不得把它包成连接故障交给 failover 判死 h2。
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
	p0.tok = p0.gen.RegisterConn(NewConn(p0))

	stream, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP, Salt: "a", HighPriority: true})
	require.NoError(t, err, "Open")
	t.Cleanup(func() { _ = stream.Close() })
	go func() { _, _ = stream.Write([]byte("x")) }()
	waitCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	awErr := stream.AwaitResponse(waitCtx)
	require.ErrorIs(t, awErr, transport.ErrDialRetired, "AwaitResponse err = %v, want ErrDialRetired", awErr)
	require.False(t, transport.IsConnectionFailure(awErr), "dial-retired error must not be a connection failure: %v", awErr)
	{
		got := p0.calls.Load()
		require.Equal(t, int32(1), got, "old-generation RoundTrip calls = %d, want 1 (no retry with the same request)", got)
	}
	require.False(t, len(f.pools) != 2 || f.pool(1).calls.Load() != 0, "engine retried on the new generation with the same request: pools=%d newCalls=%d", len(f.pools), f.pool(1).calls.Load())
	require.NotSame(t, p0.gen, slot.generation(), "slot must have advanced to the new generation")
}
