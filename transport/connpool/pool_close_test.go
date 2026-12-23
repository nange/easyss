package connpool

import (
	"net"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// closeTrackPool 记录 Close 调用：只有 Close 能回收 h3 池的 UDP socket 与 quic.Transport
// 的 goroutine，CloseIdleConnections 回收不了。
type closeTrackPool struct {
	closed *atomic.Int32
	alive  bool
}

func (p *closeTrackPool) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, http.ErrNotSupported
}
func (p *closeTrackPool) CloseIdleConnections() {}

func (p *closeTrackPool) Close() error {
	p.closed.Add(1)
	p.alive = false
	return nil
}

func (p *closeTrackPool) ConnAlive() bool            { return p.alive }
func (p *closeTrackPool) ResolveConn(net.Conn) *Conn { return nil }
func (p *closeTrackPool) SameGenerationRedial() bool { return false }
func (p *closeTrackPool) RetireNewDials()            {}

type closeTrackFactory struct {
	created atomic.Int32
	closed  atomic.Int32
}

func (f *closeTrackFactory) NewPool(Gen) Pool {
	f.created.Add(1)
	return &closeTrackPool{closed: &f.closed}
}

// 被 shrink 移出活跃区间的槽位仍持有这一代的池，必须当场关掉：h3 的池带着 UDP socket
// 与 quic.Transport 的收发 goroutine，挂在没人使用的槽位上是净泄漏。
func TestCloseIdleClosesPoolsOfShrunkSlots(t *testing.T) {
	f := &closeTrackFactory{}
	tr, err := NewH2(H2Config{Factory: f, ServerURL: "https://example.com", MaxSlotCount: 2, StreamThreshold: 1})
	require.NoError(t, err, "New")
	pt := tr.(*poolTransport)

	tr.CloseIdle()

	sched := h2Sched(t, pt)
	sched.mu.RLock()
	live := int(sched.priority.liveCount.Load() + sched.bulk.liveCount.Load())
	sched.mu.RUnlock()
	require.Equal(t, 0, live, "live slots = %d after shrinking every idle slot, want 0", live)
	// 换代会为每个槽位建一个新池，只有被换下的那批需要关闭；旧池的关闭是异步的。
	want := f.created.Load() - 2
	waitFor(t, "shrunk pools closed", func() bool { return f.closed.Load() >= want })
	{
		got := f.closed.Load()
		require.Equal(t, want, got, "closed pools after shrink = %d, want %d", got, want)
	}
}

// Close 必须关掉每个槽位的当前一代，包括不在活跃区间里的槽位。
func TestTransportCloseClosesEveryPool(t *testing.T) {
	f := &closeTrackFactory{}
	tr, err := NewH2(H2Config{Factory: f, ServerURL: "https://example.com", MaxSlotCount: 2, StreamThreshold: 1})
	require.NoError(t, err, "New")
	tr.CloseIdle() // 把所有槽位移出活跃区间，Close 仍必须覆盖它们

	{
		err := tr.Close()
		require.NoError(t, err, "Close")
	}
	{
		got, want := f.closed.Load(), f.created.Load()
		require.Equal(t, want, got, "closed pools = %d, created = %d", got, want)
	}
}
