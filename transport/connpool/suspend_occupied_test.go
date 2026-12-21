package connpool

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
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
	if err != nil {
		t.Fatalf("NewH2: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	sched := h2Sched(t, tr.(*poolTransport))

	// 业务流让槽位进入 live 区间，空闲后 CloseIdle 把它缩回 0。
	biz, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP, Salt: "a", HighPriority: true})
	if err != nil {
		t.Fatalf("Open business: %v", err)
	}
	go func() { _, _ = biz.Write([]byte("x")) }()
	if err := biz.AwaitResponse(context.Background()); err != nil {
		t.Fatalf("AwaitResponse business: %v", err)
	}
	_ = biz.Close()
	slot := sched.priority.slots[0]
	for slot.inUse() {
		time.Sleep(time.Millisecond)
	}
	tr.CloseIdle()
	if got := sched.priority.liveCount.Load(); got != 0 {
		t.Fatalf("liveCount after CloseIdle = %d, want 0", got)
	}

	// 探针在非 live 槽位上拨出连接；释放探针位后槽位空闲但 liveCount 仍为 0。
	probe, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointProbe, Salt: "token", HighPriority: true, Probe: true, Target: "probe"})
	if err != nil {
		t.Fatalf("Open probe: %v", err)
	}
	go func() { _, _ = probe.Write([]byte("x")) }()
	if err := probe.AwaitResponse(context.Background()); err != nil {
		t.Fatalf("AwaitResponse probe: %v", err)
	}
	_ = probe.Close()
	for slot.inUse() {
		time.Sleep(time.Millisecond)
	}
	gen := slot.generation()
	if gen == nil || gen.conn.Load() == nil {
		t.Fatal("probe did not register a connection identity on the non-live slot")
	}
	if sched.priority.liveCount.Load() != 0 {
		t.Fatalf("probe grew the slot back into the live range")
	}
	pool, ok := gen.pool.(*probeDialPool)
	if !ok {
		t.Fatalf("slot pool = %T, want *probeDialPool", gen.pool)
	}
	return tr, sched, slot, pool
}

// 挂起复核必须覆盖仅由探针在非 live 槽位上拨出的连接。
func TestSuspendReverifyCoversProbeConnectionOnNonLiveSlot(t *testing.T) {
	_, sched, slot, _ := probeOnNonLiveSlot(t)
	lc := sched.health
	lc.idleTimeout = 0 // 只验证武装复核，不触发空闲退役

	armed, retired := lc.onSuspend(time.Now())
	if armed != 1 || retired != 0 {
		t.Fatalf("onSuspend = (armed %d, retired %d), want (1, 0)", armed, retired)
	}
	if !slot.reverify.Load() {
		t.Fatal("suspend did not mark the probe-dialed connection on a non-live slot for reverify")
	}
}

// 挂起后的空闲退役同样必须收走非 live 槽位上越过 h2 空闲阈值的探针连接。
func TestSuspendIdleRetireCoversProbeConnectionOnNonLiveSlot(t *testing.T) {
	_, sched, slot, oldPool := probeOnNonLiveSlot(t)
	lc := sched.health
	lc.idleTimeout = time.Minute
	genBefore := slot.generation()
	slot.idleSince.Store(time.Now().Add(-2 * time.Minute).UnixNano())

	armed, retired := lc.onSuspend(time.Now())
	if retired != 1 {
		t.Fatalf("onSuspend retired %d slots, want 1", retired)
	}
	_ = armed
	if slot.generation() == genBefore {
		t.Fatal("suspend idle sweep left the stale probe connection on the non-live slot")
	}
	if got := oldPool.idle.Load(); got == 0 {
		t.Fatal("retiring the probe-dialed connection must close the idle connection on the old pool")
	}
}
