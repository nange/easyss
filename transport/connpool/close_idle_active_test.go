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
	closes  atomic.Int32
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
func (p *idleCountPool) Close() error               { p.closes.Add(1); return nil }
func (p *idleCountPool) ConnAlive() bool            { return true }
func (p *idleCountPool) ResolveConn(net.Conn) *Conn { return nil }
func (p *idleCountPool) SameGenerationRedial() bool { return false }

// idleCountFactory 给每个槽位单独发池：预分配的槽位也各有一代池，只有承载流的那一个
// 才允许收到 CloseIdleConnections。
type idleCountFactory struct{ release chan struct{} }

func (f idleCountFactory) NewPool(Gen) Pool { return &idleCountPool{release: f.release} }

func activeSlotAndPool(t *testing.T, pt *poolTransport) (*transportSlot, *idleCountPool) {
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
			return s, p
		}
	}
	require.Fail(t, "no slot carries the active stream")
	return nil, nil
}

// 承载活跃流时 CloseIdle 不得动它的代；空闲后换下旧代并由 owner 关闭，不再调用 void
// CloseIdleConnections。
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
	slot, pool := activeSlotAndPool(t, pt)
	oldGen := slot.generation()

	tr.CloseIdle()
	require.Same(t, oldGen, slot.generation(), "CloseIdle must not replace a generation with an active stream")
	require.Zero(t, pool.idle.Load(), "CloseIdleConnections calls with an active stream")

	close(f.release)
	err = stream.Close()
	require.NoError(t, err, "stream.Close")

	tr.CloseIdle()
	require.NotSame(t, oldGen, slot.generation(), "idle CloseIdle must install a successor generation")
	require.Zero(t, pool.idle.Load(), "h2 CloseIdle must not call void CloseIdleConnections")
	waitFor(t, "old idle pool closed by owner", func() bool { return pool.closes.Load() == 1 })
}
