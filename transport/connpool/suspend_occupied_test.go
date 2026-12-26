package connpool

import (
	"context"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/require"
)

// probeDialPool 在第一次 RoundTrip 时登记连接身份（模拟 net/http 的 DialTLSContext），
// ConnAlive 恒为 false（与真实 h2 适配器一致，只能靠连接身份观测存活）。
type probeDialPool struct {
	gen        Gen
	tok        *Conn
	registered atomic.Bool
	idle       atomic.Int32
	closed     atomic.Int32
}

func (p *probeDialPool) RoundTrip(req *http.Request) (*http.Response, error) {
	if !p.registered.Swap(true) {
		p.tok = p.gen.RegisterConn(p)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/octet-stream"}},
		Body:       http.NoBody,
		Request:    req,
	}, nil
}
func (p *probeDialPool) CloseIdleConnections()      { p.idle.Add(1) }
func (p *probeDialPool) RetireNewDials()            {}
func (p *probeDialPool) Close() error               { p.closed.Add(1); return nil }
func (p *probeDialPool) ConnAlive() bool            { return false }
func (p *probeDialPool) ResolveConn(net.Conn) *Conn { return nil }
func (p *probeDialPool) SameGenerationRedial() bool { return false }

type probeDialFactory struct{ pools []*probeDialPool }

func (f *probeDialFactory) NewPool(g Gen) Pool {
	p := &probeDialPool{gen: g}
	f.pools = append(f.pools, p)
	return p
}

// probeOnNonLiveSlot 把 h2 槽位缩到 live 区间之外后，再让探针在该槽位拨出连接并释放探针位，
// 返回带有连接身份的槽位与它所在的那一代池。
func probeOnNonLiveSlot(t *testing.T) (transport.Transport, *h2Scheduler, *transportSlot, *probeDialPool) {
	t.Helper()
	f := &probeDialFactory{}
	tr, err := NewH2(H2Config{
		Factory:         f,
		ServerURL:       "https://example.com",
		ProbeToken:      "token",
		Timeouts:        config.Timeouts{Base: time.Second},
		MaxSlotCount:    1,
		StreamThreshold: 1,
	})
	require.NoError(t, err, "NewH2")
	t.Cleanup(func() { _ = tr.Close() })
	sched := h2Sched(t, tr.(*poolTransport))

	// 业务流让槽位进入 live 区间，空闲后 CloseIdle 把它缩回 0。
	biz, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP, Salt: "a", HighPriority: true})
	require.NoError(t, err, "Open business")
	go func() { _, _ = biz.Write([]byte("x")) }()
	{
		err := biz.AwaitResponse(context.Background())
		require.NoError(t, err, "AwaitResponse business")
	}
	_ = biz.Close()
	slot := sched.priority.slots[0]
	require.Eventually(t, func() bool { return !slot.inUse() }, 2*time.Second, time.Millisecond,
		"business stream did not release the slot")
	tr.CloseIdle()
	{
		got := sched.priority.liveCount.Load()
		require.Zero(t, got, "liveCount after CloseIdle = %d, want 0", got)
	}

	// 探针在非 live 槽位上拨出连接；释放探针位后槽位空闲但 liveCount 仍为 0。
	probe, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointProbe, Salt: "token", HighPriority: true, Probe: true, Target: "probe"})
	require.NoError(t, err, "Open probe")
	go func() { _, _ = probe.Write([]byte("x")) }()
	{
		err := probe.AwaitResponse(context.Background())
		require.NoError(t, err, "AwaitResponse probe")
	}
	_ = probe.Close()
	require.Eventually(t, func() bool { return !slot.inUse() }, 2*time.Second, time.Millisecond,
		"probe stream did not release the slot")
	gen := slot.generation()
	require.False(t, gen == nil || gen.conn.Load() == nil, "probe did not register a connection identity on the non-live slot")
	require.Zero(t, sched.priority.liveCount.Load(), "probe grew the slot back into the live range")
	pool, ok := gen.pool.(*probeDialPool)
	require.True(t, ok, "slot pool = %T, want *probeDialPool", gen.pool)
	return tr, sched, slot, pool
}

// 挂起复核必须覆盖仅由探针在非 live 槽位上拨出的连接。
func TestSuspendReverifyCoversProbeConnectionOnNonLiveSlot(t *testing.T) {
	_, sched, slot, _ := probeOnNonLiveSlot(t)
	lc := sched.health
	lc.idleTimeout = 0 // 只验证武装复核，不触发空闲退役

	events, armed, retired := lc.onSuspend(time.Now())
	applySchedEventsForTest(events)
	require.False(t, armed != 1 || retired != 0, "onSuspend = (armed %d, retired %d), want (1, 0)", armed, retired)
	require.True(t, slot.reverify.Load(), "suspend did not mark the probe-dialed connection on a non-live slot for reverify")
}

// 挂起后的空闲退役同样必须收走非 live 槽位上越过 h2 空闲阈值的探针连接。
func TestSuspendIdleRetireCoversProbeConnectionOnNonLiveSlot(t *testing.T) {
	_, sched, slot, oldPool := probeOnNonLiveSlot(t)
	lc := sched.health
	lc.idleTimeout = time.Minute
	genBefore := slot.generation()
	slot.idleSince.Store(time.Now().Add(-2 * time.Minute).UnixNano())

	events, armed, retired := lc.onSuspend(time.Now())
	applySchedEventsForTest(events)
	require.Equal(t, 1, retired, "onSuspend retired %d slots, want 1", retired)
	_ = armed
	require.NotSame(t, genBefore, slot.generation(), "suspend idle sweep left the stale probe connection on the non-live slot")
	require.Zero(t, oldPool.idle.Load(), "retiring must not use void CloseIdleConnections")
	waitFor(t, "old probe pool closed by retired generation", func() bool { return oldPool.closed.Load() == 1 })
}
