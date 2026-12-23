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

// Conn 是一条连接的身份令牌：引擎只做指针相等比较，关闭动作由适配器交给它。
type Conn struct {
	closer    io.Closer
	bytes     atomic.Int64
	closeOnce sync.Once
	closeErr  error
	// closed 由适配器在底层连接关闭或确认失效时置位，流只把它当作故障证据。
	closed atomic.Bool
	// notifyMu 保护 closedCh；closedCh 在连接首次标记失效时关闭，供已绑定的流订阅。
	notifyMu sync.Mutex
	closedCh chan struct{}
	// invalidated 认领按连接身份的失效，保证同一令牌只触发一次关闭/换代。
	invalidated atomic.Bool
}

// NewConn 把一条底层连接包装成身份令牌。
func NewConn(c io.Closer) *Conn { return &Conn{closer: c} }

// Close 关闭底层连接。nil 令牌与 nil 载体都是空操作。
func (c *Conn) Close() error {
	if c == nil || c.closer == nil {
		return nil
	}
	c.closeOnce.Do(func() {
		c.MarkClosed()
		c.closeErr = c.closer.Close()
	})
	return c.closeErr
}

// MarkClosed 由实际观察到连接失效的适配器调用；它只登记故障证据，不关闭底层连接。
func (c *Conn) MarkClosed() {
	if c == nil {
		return
	}
	c.closed.Store(true)
	c.notifyMu.Lock()
	if c.closedCh != nil {
		select {
		case <-c.closedCh:
		default:
			close(c.closedCh)
		}
	}
	c.notifyMu.Unlock()
}

// ClosedChan 返回在连接被标记失效时关闭的通道；nil 令牌返回 nil。
func (c *Conn) ClosedChan() <-chan struct{} {
	if c == nil {
		return nil
	}
	c.notifyMu.Lock()
	defer c.notifyMu.Unlock()
	if c.closedCh == nil {
		c.closedCh = make(chan struct{})
		if c.closed.Load() {
			close(c.closedCh)
		}
	}
	return c.closedCh
}

func (c *Conn) claimInvalidation() bool {
	return c != nil && c.invalidated.CompareAndSwap(false, true)
}

func (c *Conn) invalidationClaimed() bool {
	return c != nil && c.invalidated.Load()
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
	// RegisterConn 登记这一代当前的连接身份，返回的令牌供判死时精确匹配。
	RegisterConn(c io.Closer) *Conn
	// Retire 在连接关闭时作废这一代；身份不匹配（这一代已被顶替）时什么也不做。
	Retire(expect *Conn)
}

// Factory 为每个槽位造一代连接池。实现必须无副作用：引擎在判死、退役与轮换时随时调用。
type Factory interface {
	NewPool(g Gen) Pool
}
