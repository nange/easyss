package connpool

import (
	"io"
	"net"
	"net/http"

	"github.com/nange/easyss/v3/transport/diag"
)

// Pool 是一代连接池，由具体协议实现（net/http 或 http3.Transport）。
// 约束：一个 Pool 最多持有一条到服务端的连接；连接失效后由池在其内部自行重拨。
type Pool interface {
	http.RoundTripper
	// RetireNewDials 在槽位换到新一代后调用：这一代不得再接收尚未完成的新拨号，
	// 已经滑入的连接也必须在空闲后回收。不能与 slot 的换代锁一起持有（实现可能等待安装）。
	RetireNewDials()
	// CloseIdleConnections 关掉池中的空闲连接，不打断承载活跃流的连接。
	CloseIdleConnections()
	// Close 关掉池持有的底层连接：net/http 无法按连接关闭承载活跃流的连接，
	// 判死需要它立刻生效，所以单独要求这一能力。
	Close() error
	// ConnAlive 报告这一代当前是否还有可用连接；无连接身份可观测的适配器（h3）
	// 只有它可用，判活因此退化为池粒度。
	ConnAlive() bool
}

// CongestionReporter 由能报出拥塞控制快照的池实现（只有 h3 有这个概念）。引擎在 Stats 里
// 按能力接口识别它，net/http 的池不需要实现。
type CongestionReporter interface {
	// CongestionStats 返回这条 QUIC 连接的快照；这一代还没有连接时返回零值与 false。
	CongestionStats() (diag.CongestionStats, bool)
}

// Conn 是一条连接的身份令牌：引擎只做指针相等比较，关闭动作由适配器交给它。
type Conn struct {
	closer io.Closer
}

// ByteUsage 由能按连接累计承载字节数的底层载体实现。引擎优先把流的字节记到
// 流实际使用的连接令牌；未实现时回退到槽位级 connBytes（net/http 的行为）。
type ByteUsage interface {
	AddBytes(n int64)
	BytesUsed() int64
}

// NewConn 把一条底层连接包装成身份令牌。
func NewConn(c io.Closer) *Conn { return &Conn{closer: c} }

// Close 关闭底层连接。nil 令牌与 nil 载体都是空操作。
func (c *Conn) Close() error {
	if c == nil || c.closer == nil {
		return nil
	}
	return c.closer.Close()
}

// AddBytes 把 n 字节记到令牌对应的连接；载体不支持连接级字节统计时返回 false。
func (c *Conn) AddBytes(n int64) bool {
	if c == nil || n <= 0 {
		return false
	}
	u, ok := c.closer.(ByteUsage)
	if !ok {
		return false
	}
	u.AddBytes(n)
	return true
}

// BytesUsed 返回令牌对应连接累计承载的字节数；载体不支持时 ok=false。
func (c *Conn) BytesUsed() (n int64, ok bool) {
	if c == nil {
		return 0, false
	}
	u, ok := c.closer.(ByteUsage)
	if !ok {
		return 0, false
	}
	return u.BytesUsed(), true
}

// Gen 是引擎交给适配器的一代：适配器在拨出连接时登记身份，连接关闭时作废这一代。
// 两个方法都由适配器的拨号路径调用。
type Gen interface {
	// RegisterConn 登记这一代当前的连接身份，返回的令牌供判死时精确匹配。
	RegisterConn(c io.Closer) *Conn
	// Retire 在连接关闭时作废这一代；身份不匹配（这一代已被顶替）时什么也不做。
	Retire(expect *Conn)
	// Pool 返回这一代的连接池，供适配器在拨号后判断自己属于哪一代。
	Pool() Pool
}

// IdentityConn 由适配器返回给 net/http 的连接实现：httptrace.GotConn 回报的 Conn 经它
// 映射回身份令牌，引擎据此按连接判死（同代重拨会顶替身份，只有最后一条是对的）。
type IdentityConn interface {
	TransportConn() *Conn
}

// ConnResolver 由无法通过 IdentityConn 回报身份的适配器实现：GotConn 给的是适配器
// 自己的 net.Conn（如 h3 的 fakeConn），池按它解析出该请求实际使用的连接令牌。
type ConnResolver interface {
	ResolveConn(net.Conn) *Conn
}

// Factory 为每个槽位造一代连接池。实现必须无副作用：引擎在判死、退役与轮换时随时调用。
type Factory interface {
	NewPool(g Gen) Pool
}
