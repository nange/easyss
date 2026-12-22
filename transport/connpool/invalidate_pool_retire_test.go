package connpool

import (
	"net/http"
	"sync/atomic"
	"testing"
)

// retireOnlyPool 记录整池关闭与封拨号入口的调用；ConnAlive 恒为 true，模拟 h3 适配器。
type retireOnlyPool struct {
	alive   atomic.Bool
	retired atomic.Int32
	closed  atomic.Int32
}

func (p *retireOnlyPool) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, http.ErrNotSupported
}
func (p *retireOnlyPool) CloseIdleConnections()      {}
func (p *retireOnlyPool) RetireNewDials()            { p.retired.Add(1) }
func (p *retireOnlyPool) Close() error               { p.closed.Add(1); p.alive.Store(false); return nil }
func (p *retireOnlyPool) ConnAlive() bool            { return p.alive.Load() }
func (p *retireOnlyPool) SameGenerationRedial() bool { return true }

// 无身份流的兜底失效只换代并封住旧池的拨号入口，让旧连接按各自的在飞流排空，
// 不能硬关整代（同代重拨后并存多条连接，硬关会打断其它流正在使用的健康连接）。
func TestInvalidatePoolRetiresWithoutHardClosingGeneration(t *testing.T) {
	oldPool := &retireOnlyPool{}
	oldPool.alive.Store(true)
	slot := &transportSlot{}
	slot.newGen = func() *slotTransport {
		p := &retireOnlyPool{}
		p.alive.Store(true)
		return &slotTransport{slot: slot, pool: p}
	}
	oldGen := &slotTransport{slot: slot, pool: oldPool}
	slot.gen.Store(oldGen)

	s := &poolStream{slot: slot}
	s.gen.Store(oldGen) // 流尚未拿到 GotConn 身份
	// 本流仍在飞（RoundTrip 已返回、流尚未结束）：退役旧代时不能回收仍被它引用的旧池。
	s.beginAttempt(oldGen)
	s.afterRoundTrip(false)
	if !s.InvalidateConn() {
		t.Fatal("no-identity invalidation on a live pool must be handled")
	}
	if got := oldPool.closed.Load(); got != 0 {
		t.Fatalf("old pool hard-closed %d times while the stream was in flight, want 0", got)
	}
	if got := oldPool.retired.Load(); got != 1 {
		t.Fatalf("old pool RetireNewDials calls = %d, want 1", got)
	}
	if slot.generation() == oldGen {
		t.Fatal("invalidation must advance the slot to a new generation")
	}
	if !oldPool.ConnAlive() {
		t.Fatal("retiring must not hard-close the live pool's connections")
	}

	// 最后一个流结束：排空后的旧池必须被回收。
	s.finish()
	if got := oldPool.closed.Load(); got != 1 {
		t.Fatalf("old pool closes after the last stream finished = %d, want 1", got)
	}
	if oldPool.ConnAlive() {
		t.Fatal("a drained retired pool must be closed")
	}
}
