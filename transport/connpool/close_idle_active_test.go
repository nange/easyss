package connpool

import (
	"context"
	"net"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/require"
)

// idleCountPool 记录 CloseIdleConnections 的下发次数：承载活跃流的槽位一次都不该收到它。
type idleCountPool struct {
	release chan struct{}
	idle    atomic.Int32
}

func (p *idleCountPool) RoundTrip(req *http.Request) (*http.Response, error) {
	<-p.release
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{},
		Body:       http.NoBody,
		Request:    req,
	}, nil
}

func (p *idleCountPool) CloseIdleConnections()      { p.idle.Add(1) }
func (p *idleCountPool) RetireNewDials()            {}
func (p *idleCountPool) Close() error               { return nil }
func (p *idleCountPool) ConnAlive() bool            { return true }
func (p *idleCountPool) ResolveConn(net.Conn) *Conn { return nil }
func (p *idleCountPool) SameGenerationRedial() bool { return false }

// idleCountFactory 给每个槽位单独发池：预分配的槽位也各有一代池，只有承载流的那一个
// 才允许收到 CloseIdleConnections。
type idleCountFactory struct{ release chan struct{} }

func (f idleCountFactory) NewPool(Gen) Pool { return &idleCountPool{release: f.release} }

func activeSlotPool(t *testing.T, pt *poolTransport) *idleCountPool {
	t.Helper()
	sched := h2Sched(t, pt)
	sched.mu.RLock()
	defer sched.mu.RUnlock()
	for _, pool := range []*slotPool{sched.priority, sched.bulk} {
		for _, s := range pool.slots {
			if s == nil || s.active.Load() == 0 {
				continue
			}
			p, ok := s.pool().(*idleCountPool)
			require.True(t, ok, "slot pool = %T, want *idleCountPool", s.pool())
			return p
		}
	}
	require.Fail(t, "no slot carries the active stream")
	return nil
}

// 引擎只对空闲槽位下发 CloseIdleConnections：h3 的实现在响应头到达时就判连接空闲，
// 承载流式响应体的连接会被整条关掉，同连接的所有流一起断（适配器侧另有 inflight 守卫）。
func TestCloseIdleSkipsSlotsWithActiveStreams(t *testing.T) {
	f := idleCountFactory{release: make(chan struct{})}
	tr, err := NewH2(H2Config{
		Factory:         f,
		ServerURL:       "https://example.com",
		MaxSlotCount:    2,
		StreamThreshold: 1,
	})
	require.NoError(t, err, "New")
	t.Cleanup(func() { _ = tr.Close() })
	pt := tr.(*poolTransport)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "salt",
		HighPriority: true,
	})
	require.NoError(t, err, "Open")
	pool := activeSlotPool(t, pt)

	tr.CloseIdle()
	{
		got := pool.idle.Load()
		require.Zero(t, got, "CloseIdleConnections calls with an active stream = %d, want 0", got)
	}

	close(f.release)
	{
		err := stream.Close()
		require.NoError(t, err, "stream.Close")
	}

	tr.CloseIdle()
	{
		got := pool.idle.Load()
		require.Equal(t, int32(1), got, "CloseIdleConnections calls after the stream closed = %d, want 1", got)
	}
}
