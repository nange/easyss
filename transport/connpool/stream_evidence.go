package connpool

import (
	"context"
	"sync/atomic"
)

// StreamEvidence 是流级证据的只读发布面。本地结论由池写入；协议活跃状态由适配器通过
// ProtocolBinding 更新，状态锁内只做无锁发布。
type StreamEvidence interface {
	LocalEnded() bool
}

// ProtocolBinding 是协议所有者对一次流绑定的活跃句柄。End 幂等且不取锁，可在协议锁内调用；
// 连接移除该流后，池按当前令牌查询时不再把它当作连接故障证据。
type ProtocolBinding interface {
	End()
}

// ProtocolEvidenceBinder 由能关联协议流生命周期的证据实现，供适配器在绑定流身份时取得句柄。
// onLocalEnd 在本地结论建立且流状态锁释放后调用；第二个返回值报告绑定时是否已经本地结束。
type ProtocolEvidenceBinder interface {
	BindProtocol(*Conn, func()) (ProtocolBinding, bool)
}

type protocolBinding struct {
	tok        *Conn
	active     atomic.Bool
	onLocalEnd func()
	next       atomic.Pointer[protocolBinding]
}

func (b *protocolBinding) End() {
	if b != nil {
		b.active.Store(false)
	}
}

type streamEvidence struct {
	localEnded atomic.Bool
	bindings   atomic.Pointer[protocolBinding]
}

func (e *streamEvidence) LocalEnded() bool {
	return e == nil || e.localEnded.Load()
}

func (e *streamEvidence) markLocalEnded() []func() {
	if e == nil || !e.localEnded.CompareAndSwap(false, true) {
		return nil
	}
	var callbacks []func()
	for b := e.bindings.Load(); b != nil; b = b.next.Load() {
		if b.onLocalEnd != nil {
			callbacks = append(callbacks, b.onLocalEnd)
		}
	}
	return callbacks
}

// BindProtocol 登记一次新的协议绑定；旧重试留下的句柄不会影响新令牌的结论，重试次数有上限。
func (e *streamEvidence) BindProtocol(tok *Conn, onLocalEnd func()) (ProtocolBinding, bool) {
	if e == nil || tok == nil {
		return nil, e == nil || e.localEnded.Load()
	}
	b := &protocolBinding{tok: tok, onLocalEnd: onLocalEnd}
	b.active.Store(true)
	for {
		head := e.bindings.Load()
		b.next.Store(head)
		if e.bindings.CompareAndSwap(head, b) {
			return b, e.localEnded.Load()
		}
	}
}

func (e *streamEvidence) protocolActive(tok *Conn) bool {
	if e == nil || tok == nil || e.localEnded.Load() {
		return false
	}
	for b := e.bindings.Load(); b != nil; b = b.next.Load() {
		if b.tok == tok && b.active.Load() {
			return true
		}
	}
	return false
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
