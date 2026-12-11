package connpool

import (
	"net/http"
	"sync/atomic"
	"testing"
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

func (p *closeTrackPool) ConnAlive() bool { return p.alive }

type closeTrackFactory struct {
	created atomic.Int32
	closed  atomic.Int32
}

func (f *closeTrackFactory) NewPool(Gen) Pool {
	f.created.Add(1)
	return &closeTrackPool{closed: &f.closed}
}

// Close 必须关掉每个槽位的池，而且覆盖已被 shrink 移出活跃区间的槽位：那些槽位仍持有
// 这一代的池，按活跃区间遍历会漏掉它们的 socket 与 goroutine。
func TestTransportCloseClosesEveryPool(t *testing.T) {
	f := &closeTrackFactory{}
	tr, err := New(Config{Factory: f, ServerURL: "https://example.com", MaxSlotCount: 2, StreamThreshold: 1})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	pt := tr.(*poolTransport)

	pt.sched.mu.Lock()
	pt.sched.shrinkIdleLocked()
	live := int(pt.sched.priority.liveCount.Load() + pt.sched.bulk.liveCount.Load())
	pt.sched.mu.Unlock()
	if live != 0 {
		t.Fatalf("live slots = %d after shrinking every idle slot, want 0", live)
	}

	if err := tr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got, want := f.closed.Load(), f.created.Load(); got != want {
		t.Fatalf("closed pools = %d, created = %d", got, want)
	}
}
