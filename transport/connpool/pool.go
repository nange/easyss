package connpool

import (
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/nange/easyss/v3/transport/diag"
)

// Pool 是一代连接池，由协议适配器实现（net/http 或 http3.Transport）。适配器经
// RegisterConn 登记每条连接的身份；连接失效后由池在其内部自行重拨。h2 通常只保留
// 一条活动连接，h3 同代重拨时可并存仍承载旧流的旧连接与替代连接。
type Pool interface {
	http.RoundTripper
	// RetireNewDials 在槽位换到新一代后调用：这一代不得再接收尚未完成的新拨号，
	// 已经滑入的连接也必须在空闲后回收。不能与 slot 的换代锁一起持有（实现可能等待安装）；
	// 槽位所有者保证每代最多调用一次，且可能与 Close 并发，实现必须可安全重入。
	RetireNewDials()
	// SameGenerationRedial 报告同代拨出替代连接是否属于正常生命周期（h3 的 GOAWAY/重试），
	// 用于决定是否计入 second_conn_in_generation 异常指标。
	SameGenerationRedial() bool
	// CloseIdleConnections 关掉池中的空闲连接，不打断承载活跃流的连接。
	CloseIdleConnections()
	// Close 关闭本代全部底层连接（含仍承载流的连接）并释放适配器持有的资源。
	// 槽位所有者在一代租约归零或强制封存时通过唯一关闭入口调用；实现必须幂等且可安全
	// 并发调用，并保证返回时资源已经关闭。
	Close() error
	// ConnAlive 报告这一代当前是否还有可用连接；它是没有精确流连接身份时的池粒度兜底。
	// 调度器不调用它：快照与健康判定只读槽位缓存的连接信号（见 Gen 的登记/退役）。
	ConnAlive() bool
	// ResolveConn 把 httptrace.GotConn 回报的 net.Conn 解析成本次请求实际使用的连接令牌，
	// 无法归属时返回 nil。这是连接身份的唯一回报通道。
	ResolveConn(net.Conn) *Conn
}

// CongestionReporter 由能报出拥塞控制快照的池实现（只有 h3 有这个概念）。引擎在 Stats 里
// 按能力接口识别它，net/http 的池不需要实现。
type CongestionReporter interface {
	// CongestionStats 返回这条 QUIC 连接的快照；这一代还没有连接时返回零值与 false。
	CongestionStats() (diag.CongestionStats, bool)
}

// IdleCloseDeferrer 由需要按连接证据推迟空闲回收的池实现（h2）。返回 true 表示连接仍
// 带有未决流证据或未完成出站头，调度器的 CloseIdle 必须保留这一代：在结论落定前关闭
// 连接既可能把本地回收误判成故障，也可能吞掉仍会由连接所有者确认的真实故障。
type IdleCloseDeferrer interface {
	DeferIdleClose() bool
}

// Conn 是一条连接的身份令牌：引擎只做指针相等比较，关闭动作由适配器交给它。
type Conn struct {
	closer    io.Closer
	bytes     atomic.Int64
	closeOnce sync.Once
	closeErr  error
	// ownedCloser 表示 closer 自身保证并发/重入 Close 幂等并返回同一次关闭的结果；
	// Conn 直接委托而不套 Once，否则关闭者在通知回调里重入 Close 会等待自身。
	ownedCloser bool
	// invalidated 认领按连接身份的失效，保证同一令牌只触发一次关闭/换代。
	invalidated atomic.Bool

	doneMu     sync.Mutex
	done       bool
	failureErr error
	failureSub map[*connFailureSub]struct{}
}

type connFailureSub struct {
	once sync.Once
	fn   func(error)
}

// endWatch 是一次连接终态订阅。Cancel 与 Conn.finish 共用 doneMu，原子决定是故障先送达
// （返回 cause）还是退订成功（本地结论先到，后续故障不再回调本流）。
type endWatch struct {
	c   *Conn
	sub *connFailureSub
}

// WatchEnded 订阅连接终结但不立即回调：若连接已有终态，直接返回 cause 与 ended=true；
// 否则返回订阅句柄，终态到达时异步调用 fn。
func (c *Conn) WatchEnded(fn func(*endWatch, error)) (w *endWatch, cause error, ended bool) {
	if c == nil || fn == nil {
		return nil, nil, true
	}
	sub := &connFailureSub{}
	w = &endWatch{c: c, sub: sub}
	sub.fn = func(cause error) { fn(w, cause) }
	c.doneMu.Lock()
	if c.done {
		cause := c.failureErr
		c.doneMu.Unlock()
		return nil, cause, true
	}
	if c.failureSub == nil {
		c.failureSub = make(map[*connFailureSub]struct{})
	}
	c.failureSub[sub] = struct{}{}
	c.doneMu.Unlock()
	return w, nil, false
}

// Cancel 原子退订：若连接已确认故障则返回 cause（故障先到），否则删除订阅并返回 nil
// （本地结论先到，后续 finish 不会再调用本流回调）。
func (w *endWatch) Cancel() (cause error, failed bool) {
	if w == nil || w.c == nil {
		return nil, false
	}
	c := w.c
	c.doneMu.Lock()
	delete(c.failureSub, w.sub)
	if c.done {
		cause := c.failureErr
		c.doneMu.Unlock()
		return cause, cause != nil
	}
	c.doneMu.Unlock()
	return nil, false
}

// NewConn 把一条底层连接包装成身份令牌；通用 closer 的 Close 由令牌串行化一次。
func NewConn(c io.Closer) *Conn { return &Conn{closer: c} }

// NewConnOwned 包装一个自身实现并发/重入幂等关闭的 closer：它的 Close 必须把最终结果
// 发布给并发调用者后再执行可能重入 Close 的观察者通知。令牌直接委托该关闭实现。
func NewConnOwned(c io.Closer) *Conn { return &Conn{closer: c, ownedCloser: true} }

// Close 关闭底层连接。nil 令牌与 nil 载体都是空操作。
func (c *Conn) Close() error {
	if c == nil || c.closer == nil {
		return nil
	}
	if c.ownedCloser {
		return c.closer.Close()
	}
	c.closeOnce.Do(func() { c.closeErr = c.closer.Close() })
	return c.closeErr
}

func (c *Conn) claimInvalidation() bool {
	return c != nil && c.invalidated.CompareAndSwap(false, true)
}

func (c *Conn) invalidationClaimed() bool {
	return c != nil && c.invalidated.Load()
}

// ClaimEnd 认领连接终态并返回投递函数：cause 非 nil 表示故障，nil 表示正常结束。
// 首个认领者获得实际投递函数，其余调用得到空操作；认领与外部通知分离，使关闭者能在
// 通知可能重入 Close 之前先发布关闭结果。
func (c *Conn) ClaimEnd(cause error) func() {
	if c == nil {
		return func() {}
	}
	c.doneMu.Lock()
	if c.done {
		c.doneMu.Unlock()
		return func() {}
	}
	c.done = true
	c.failureErr = cause
	subs := make([]*connFailureSub, 0, len(c.failureSub))
	for sub := range c.failureSub {
		subs = append(subs, sub)
	}
	c.failureSub = nil
	c.doneMu.Unlock()
	return func() {
		for _, sub := range subs {
			sub.once.Do(func() { sub.fn(cause) })
		}
	}
}

// ReportFailure 由连接所有者登记一条已确认的连接级故障，且只接受首个结论。
// 故障与具体流错误解耦：流可以继续以原错误收尾，watcher 仍会收到这次连接失效。
func (c *Conn) ReportFailure(cause error) {
	if c == nil || cause == nil {
		return
	}
	c.ClaimEnd(cause)()
}

// Finish 表示连接所有者已经结束观察且没有确认故障：清空订阅者，不产生故障结论。
func (c *Conn) Finish() {
	if c == nil {
		return
	}
	c.ClaimEnd(nil)()
}

// Ended 报告连接所有者已经给出终态（故障或正常结束）。
func (c *Conn) Ended() bool {
	if c == nil {
		return true
	}
	c.doneMu.Lock()
	defer c.doneMu.Unlock()
	return c.done
}

// Failure 返回连接所有者已经确认的故障；nil 表示尚未确认。
func (c *Conn) Failure() error {
	if c == nil {
		return nil
	}
	c.doneMu.Lock()
	defer c.doneMu.Unlock()
	return c.failureErr
}

// OnEnded 订阅连接所有者的终态：非 nil 表示确认故障，nil 表示正常结束。连接已有终态时
// 立即调用。停止订阅后可安全丢弃返回函数。
func (c *Conn) OnEnded(fn func(error)) (stop func()) {
	if c == nil || fn == nil {
		return func() {}
	}
	w, cause, ended := c.WatchEnded(func(_ *endWatch, cause error) { fn(cause) })
	if ended {
		fn(cause)
		return func() {}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			cause, failed := w.Cancel()
			if failed {
				w.sub.once.Do(func() { fn(cause) })
			}
		})
	}
}

// AddBytes 把 n 字节记到这条连接的身份令牌上；未绑定令牌前的字节由槽位计数兜底。
func (c *Conn) AddBytes(n int64) {
	if c != nil && n > 0 {
		c.bytes.Add(n)
	}
}

// BytesUsed 返回令牌累计承载的字节数（任一方向）。
func (c *Conn) BytesUsed() int64 {
	if c == nil {
		return 0
	}
	return c.bytes.Load()
}

// Gen 是引擎交给适配器的一代：适配器在拨出连接时登记身份，连接关闭时作废这一代。
// 两个方法都由适配器的拨号路径调用。
type Gen interface {
	// RegisterConn 发布适配器预构造并完全就绪的连接令牌，返回同一令牌供判死时精确匹配。
	// 这一代已开始关闭时不发布，返回 nil；调用方负责关闭未发布的连接。
	RegisterConn(tok *Conn) *Conn
	// Retire 在连接关闭时作废这一代；身份不匹配（这一代已被顶替）时什么也不做。
	Retire(expect *Conn)
}

// Factory 为每个槽位造一代连接池。实现必须无副作用：引擎在判死、退役与轮换时随时调用。
type Factory interface {
	NewPool(g Gen) Pool
}
