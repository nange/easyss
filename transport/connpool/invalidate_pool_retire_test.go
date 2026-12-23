package connpool

import (
	"net"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/require"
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
func (p *retireOnlyPool) ResolveConn(net.Conn) *Conn { return nil }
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

	{
		got := slot.acquireGeneration()
		require.Same(t, oldGen, got, "acquireGeneration = %p, want old generation %p", got, oldGen)
	}
	s := &poolStream{slot: slot}
	s.gen.Store(oldGen) // 流尚未拿到 GotConn 身份
	s.beginAttempt(oldGen)
	require.True(t, s.Abort(transport.AbortDead), "no-identity invalidation on a live pool must be handled")
	{
		got := oldPool.closed.Load()
		require.Zero(t, got, "old pool hard-closed %d times, want 0: in-flight streams on other conns must survive", got)
	}
	{
		got := oldPool.retired.Load()
		require.Equal(t, int32(1), got, "old pool RetireNewDials calls = %d, want 1", got)
	}
	require.NotSame(t, oldGen, slot.generation(), "invalidation must advance the slot to a new generation")
	require.True(t, oldPool.ConnAlive(), "retiring must not hard-close the live pool's connections")
}
