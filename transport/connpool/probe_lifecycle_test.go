package connpool

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func waitProbeLifecycleSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		require.Failf(t, "timed out waiting for probe lifecycle signal", "waiting for %s", what)
	}
}

func requireGenerationLeases(t *testing.T, slot *transportSlot, gen *slotTransport, want int) {
	t.Helper()
	slot.genMu.Lock()
	got := gen.leases
	slot.genMu.Unlock()
	require.Equal(t, want, got, "generation leases = %d, want %d", got, want)
}

// 探针的租约必须覆盖 RoundTrip 到响应体读完：期间这一代被软退役只能停止发新租约，
// 不能提前关闭池，否则探测会落在已被 owner 回收的池上。
func TestSlotProberProbeHoldsGenerationLease(t *testing.T) {
	slot, _, oldPool := newLivenessRetireSlot(t)
	oldGen := slot.generation()
	oldPool.rtEntered = make(chan struct{})
	oldPool.rtRelease = make(chan struct{})
	release := sync.OnceFunc(func() { close(oldPool.rtRelease) })
	defer release()

	verdicts := make(chan probeVerdict, 1)
	go func() {
		_, verdict := (&slotProber{serverURL: "https://example.com", token: "unused"}).probe(context.Background(), slot)
		verdicts <- verdict
	}()
	waitProbeLifecycleSignal(t, oldPool.rtEntered, "probe RoundTrip")

	require.True(t, slot.retireConnForRetry(oldGen), "soft retire while the probe is in flight failed")
	requireGenerationLeases(t, slot, oldGen, 1)
	{
		got := oldPool.closes.Load()
		require.Zero(t, got, "probe generation closed %d times while RoundTrip is in flight, want 0", got)
	}

	release()
	select {
	case verdict := <-verdicts:
		require.Equal(t, probeInconclusive, verdict, "quiescent probe verdict = %v, want probeInconclusive", verdict)
	case <-time.After(2 * time.Second):
		require.Fail(t, "probe did not return after RoundTrip was released")
	}
	waitFor(t, "retired probe pool closed after the probe lease ended", func() bool { return oldPool.closes.Load() == 1 })
}

// blockingProbeBody 在第一次读取时拦截，使探针停在响应体阶段。
type blockingProbeBody struct {
	entered chan struct{}
	release chan struct{}
	data    []byte
	once    sync.Once
	offset  int
}

func (b *blockingProbeBody) Read(p []byte) (int, error) {
	b.once.Do(func() {
		close(b.entered)
		<-b.release
	})
	if b.offset >= len(b.data) {
		return 0, io.EOF
	}
	n := copy(p, b.data[b.offset:])
	b.offset += n
	return n, nil
}

func (b *blockingProbeBody) Close() error { return nil }

// probeResponsePool 让 GET 探测在读完响应头后停在响应体读取处，用来观测租约的覆盖范围。
type probeResponsePool struct {
	body   *blockingProbeBody
	closes atomic.Int32
	alive  atomic.Bool
}

func (p *probeResponsePool) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode:    http.StatusOK,
		Status:        "200 OK",
		Header:        http.Header{"Content-Type": []string{"application/octet-stream"}},
		Body:          p.body,
		ContentLength: int64(len(p.body.data)),
		Request:       req,
	}, nil
}

func (p *probeResponsePool) RetireNewDials()            {}
func (p *probeResponsePool) CloseIdleConnections()      {}
func (p *probeResponsePool) SameGenerationRedial() bool { return false }
func (p *probeResponsePool) ConnAlive() bool            { return p.alive.Load() }
func (p *probeResponsePool) ResolveConn(net.Conn) *Conn { return nil }
func (p *probeResponsePool) Close() error {
	p.closes.Add(1)
	p.alive.Store(false)
	return nil
}

// 租约还要覆盖响应体读取：RoundTrip 已返回响应头但载荷未读完时软退役，关闭仍必须等载荷结束。
func TestSlotProberProbeHoldsLeaseThroughBodyRead(t *testing.T) {
	body := &blockingProbeBody{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		data:    make([]byte, testProbePayloadSize),
	}
	oldPool := &probeResponsePool{body: body}
	oldPool.alive.Store(true)
	nextPool := &probeResponsePool{body: &blockingProbeBody{}}
	nextPool.alive.Store(true)
	slot := &transportSlot{}
	next := 0
	slot.newGen = func() *slotTransport {
		p := oldPool
		if next > 0 {
			p = nextPool
		}
		next++
		return &slotTransport{slot: slot, pool: p}
	}
	slot.gen.Store(slot.newGen())
	attachConn(slot, &countingConn{})
	oldGen := slot.generation()
	release := sync.OnceFunc(func() { close(body.release) })
	defer release()

	verdicts := make(chan probeVerdict, 1)
	go func() {
		_, verdict := (&slotProber{serverURL: "https://example.com", token: "unused"}).probe(context.Background(), slot)
		verdicts <- verdict
	}()
	waitProbeLifecycleSignal(t, body.entered, "probe response body read")

	require.True(t, slot.retireConnForRetry(oldGen), "soft retire while the probe body is being read failed")
	requireGenerationLeases(t, slot, oldGen, 1)
	{
		got := oldPool.closes.Load()
		require.Zero(t, got, "probe generation closed %d times while the response body is being read, want 0", got)
	}

	release()
	select {
	case verdict := <-verdicts:
		require.Equal(t, probeFast, verdict, "completed probe verdict = %v, want probeFast", verdict)
	case <-time.After(2 * time.Second):
		require.Fail(t, "probe did not finish after the response body was released")
	}
	waitFor(t, "retired probe pool closed after the body read lease ended", func() bool { return oldPool.closes.Load() == 1 })
}

// 挂起复核的 HEAD 同样要在整个 RoundTrip 期间持有它正在复核的那一代租约。
func TestSlotProberAliveHoldsGenerationLease(t *testing.T) {
	slot, _, oldPool := newLivenessRetireSlot(t)
	oldGen := slot.generation()
	oldPool.rtEntered = make(chan struct{})
	oldPool.rtRelease = make(chan struct{})
	release := sync.OnceFunc(func() { close(oldPool.rtRelease) })
	defer release()

	type verdict struct{ alive, ok bool }
	results := make(chan verdict, 1)
	prober := &slotProber{serverURL: "https://example.com", token: "unused"}
	go func() {
		alive, ok := prober.alive(context.Background(), oldGen)
		results <- verdict{alive: alive, ok: ok}
	}()
	waitProbeLifecycleSignal(t, oldPool.rtEntered, "liveness RoundTrip")

	require.True(t, slot.retireConnForRetry(oldGen), "soft retire while liveness is in flight failed")
	requireGenerationLeases(t, slot, oldGen, 1)
	{
		got := oldPool.closes.Load()
		require.Zero(t, got, "liveness generation closed %d times while RoundTrip is in flight, want 0", got)
	}

	release()
	select {
	case <-results:
	case <-time.After(2 * time.Second):
		require.Fail(t, "liveness did not return after RoundTrip was released")
	}
	waitFor(t, "retired liveness pool closed after the probe lease ended", func() bool { return oldPool.closes.Load() == 1 })
}

// 已软退役的代不能再发起新的 HEAD：即便它还留着连接身份，也不允许把新请求装进旧池。
func TestSlotProberSkipsRetiredGeneration(t *testing.T) {
	slot, _, oldPool := newLivenessRetireSlot(t)
	oldGen := slot.generation()
	oldPool.rtEntered = make(chan struct{})
	oldPool.rtRelease = make(chan struct{})
	close(oldPool.rtRelease)
	require.True(t, slot.retireConnForRetry(oldGen), "soft retire failed")

	prober := &slotProber{serverURL: "https://example.com", token: "unused"}
	{
		alive, ok := prober.alive(context.Background(), oldGen)
		require.False(t, alive || ok, "alive = (%v, %v) on a retired generation, want unknown", alive, ok)
	}
	select {
	case <-oldPool.rtEntered:
		require.Fail(t, "liveness RoundTrip entered a soft-retired generation")
	default:
	}
	waitFor(t, "soft-retired pool closed", func() bool { return oldPool.closes.Load() == 1 })
}

// CloseIdleConnections 经 owner 的临时租约执行：调用被拖住期间同一代被软退役时，
// 关闭必须等这次空闲回收返回后由 owner 接手。
func TestCloseIdleConnectionsHoldsGenerationLease(t *testing.T) {
	slot, _, oldPool := newLivenessRetireSlot(t)
	oldGen := slot.generation()
	oldPool.idleEntered = make(chan struct{})
	oldPool.idleRelease = make(chan struct{})
	release := sync.OnceFunc(func() { close(oldPool.idleRelease) })
	defer release()

	done := make(chan struct{})
	go func() {
		slot.closeIdleConnections()
		close(done)
	}()
	waitProbeLifecycleSignal(t, oldPool.idleEntered, "CloseIdleConnections")

	require.True(t, slot.retireConnForRetry(oldGen), "soft retire while CloseIdleConnections is in flight failed")
	requireGenerationLeases(t, slot, oldGen, 1)
	{
		got := oldPool.closes.Load()
		require.Zero(t, got, "pool closed %d times while CloseIdleConnections is in flight, want 0", got)
	}

	release()
	waitProbeLifecycleSignal(t, done, "CloseIdleConnections return")
	waitFor(t, "retired idle pool closed after CloseIdleConnections returned", func() bool { return oldPool.closes.Load() == 1 })
}

// 硬失效换代后，owner 还会为退役代做一次 CloseIdleConnections。若外部最后一个租约在它
// 返回前释放，必须先由这次空闲回收的临时租约挡住 Pool.Close，直到 CloseIdleConnections 返回。
func TestRetiredIdleCloseHoldsLeaseUntilItReturns(t *testing.T) {
	slot, _, oldPool := newLivenessRetireSlot(t)
	oldGen := slot.generation()
	token := oldGen.conn.Load()
	oldPool.idleEntered = make(chan struct{})
	oldPool.idleRelease = make(chan struct{})
	releaseIdle := sync.OnceFunc(func() { close(oldPool.idleRelease) })
	defer releaseIdle()
	{
		lease := slot.acquireGeneration()
		require.Same(t, oldGen, lease, "acquired generation = %p, want %p", lease, oldGen)
	}

	invalidated := make(chan bool, 1)
	go func() {
		invalidated <- slot.invalidateConnIf(oldGen, token, "retire idle lease test")
	}()
	waitProbeLifecycleSignal(t, oldPool.idleEntered, "retire CloseIdleConnections")

	// 外部最后一个租约释放到 0：此时仍在 CloseIdleConnections 内，不得启动 Pool.Close。
	slot.releaseLease(oldGen)
	slot.genMu.Lock()
	leases := oldGen.leases
	state := oldGen.state
	slot.genMu.Unlock()
	require.Equal(t, 1, leases, "generation leases = %d while retire CloseIdleConnections is in flight, want 1 (close-idle lease)", leases)
	require.Equal(t, genRetiring, state, "generation state = %v while retire CloseIdleConnections is in flight, want genRetiring", state)
	{
		got := oldPool.closes.Load()
		require.Zero(t, got, "pool closed %d times while retire CloseIdleConnections is in flight, want 0", got)
	}

	releaseIdle()
	select {
	case ok := <-invalidated:
		require.True(t, ok, "invalidateConnIf returned false, want the generation to be invalidated")
	case <-time.After(2 * time.Second):
		require.Fail(t, "invalidateConnIf did not return after CloseIdleConnections was released")
	}
	waitFor(t, "retired pool closed after retire CloseIdleConnections returned", func() bool { return oldPool.closes.Load() == 1 })
}
