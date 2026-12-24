package connpool

import (
	"context"
	"sync"
	"sync/atomic"
)

// StreamEvidence 报告一条流是否已经形成本地结论。适配器只在本地结论已定时允许出站
// RST_STREAM 清除协议活跃证据；连接所有者等待结论期间产生的收尾 RST 不改变证据。
type StreamEvidence interface {
	LocalEnded() bool
}

type streamEvidence struct {
	localEnded atomic.Bool
	mu         sync.Mutex
	observers  []func()
}

func (e *streamEvidence) LocalEnded() bool {
	return e == nil || e.localEnded.Load()
}

func (e *streamEvidence) markLocalEnded() {
	if e == nil || !e.localEnded.CompareAndSwap(false, true) {
		return
	}
	e.mu.Lock()
	observers := e.observers
	e.observers = nil
	e.mu.Unlock()
	for _, fn := range observers {
		fn()
	}
}

// OnLocalEnded 在本地结论首次确立时同步回调；注册时已结束则立即回调。
func (e *streamEvidence) OnLocalEnded(fn func()) {
	if e == nil || fn == nil {
		return
	}
	e.mu.Lock()
	if e.localEnded.Load() {
		e.mu.Unlock()
		fn()
		return
	}
	e.observers = append(e.observers, fn)
	e.mu.Unlock()
}

type streamEvidenceContextKey struct{}

// WithStreamEvidence 把流级证据状态放进请求上下文，供协议适配器关联流身份。
func WithStreamEvidence(ctx context.Context, ev StreamEvidence) context.Context {
	return context.WithValue(ctx, streamEvidenceContextKey{}, ev)
}

// StreamEvidenceFromContext 取回请求上下文携带的流级证据状态；未绑定适配器的流返回 nil。
func StreamEvidenceFromContext(ctx context.Context) StreamEvidence {
	if ctx == nil {
		return nil
	}
	ev, _ := ctx.Value(streamEvidenceContextKey{}).(StreamEvidence)
	return ev
}
