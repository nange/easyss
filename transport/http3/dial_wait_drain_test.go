package http3

import (
	"testing"
	"time"

	qhttp3 "github.com/apernet/quic-go/http3"
	"github.com/nange/easyss/v3/transport/internal/lifecycle"
	"github.com/stretchr/testify/require"
)

// 退役池里替代连接已安装、但等待它的请求还没触发 GotConn（m.inflight == 0、dialWait > 0）：
// 另一条旧流释放触发的 closeDrained 不能把这条替代连接当成空闲连接关掉；只有不再有请求
// 等待且自身在飞归零后才按退役池排空回收。
func TestRetiredPoolDoesNotDrainConnAwaitedByDialingRequest(t *testing.T) {
	addr := startLifecycleQUICServer(t)
	g := &lifecycleRecordingGen{}
	p := &quicPool{g: g, tr: &qhttp3.Transport{}}
	t.Cleanup(func() { _ = p.Close() })

	// 池已退役，仍有请求在等待同代重拨（尚未 GotConn）。
	p.RetireNewDials()
	p.dialWait.Store(1)

	qt, pc, conn := dialLifecycleQUIC(t, addr)
	require.True(t, p.install(qt, pc, conn, nil))
	p.mu.Lock()
	m := p.connMgr
	p.mu.Unlock()
	require.NotNil(t, m)
	require.Zero(t, m.inflight.Load())

	// 模拟另一条旧流释放时直接调用 closeDrained：等待中的替代连接必须保持存活。
	p.closeDrained()
	p.mu.Lock()
	state := m.lc.Phase()
	draining := m.draining
	p.mu.Unlock()
	require.Equal(t, lifecycle.ConnOpen, state, "closeDrained closed a conn still awaited by a dialing request")
	require.False(t, draining)
	require.NoError(t, conn.Context().Err())
	// 再次调用 RetireNewDials 同样不能关掉它。
	p.RetireNewDials()
	require.NoError(t, conn.Context().Err())
	p.mu.Lock()
	state = m.lc.Phase()
	p.mu.Unlock()
	require.Equal(t, lifecycle.ConnOpen, state)

	// 请求不再等待且自身在飞归零后，才按退役池排空回收。
	p.dialWait.Store(0)
	p.closeDrained()
	require.Eventually(t, func() bool { return conn.Context().Err() != nil },
		2*time.Second, 10*time.Millisecond, "conn awaited by the retired pool must be reclaimed once no request waits")
	require.Eventually(t, func() bool { return pc.closed.Load() > 0 },
		2*time.Second, 10*time.Millisecond, "reclaimed conn must close its socket")
}
