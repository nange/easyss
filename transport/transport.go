package transport

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/nange/easyss/v3/transport/diag"
)

// HandshakeRejectedError 表示服务器以非 200 状态应答 bootstrap 握手，流在交换任何会话记录
// 之前就被拒绝。客户端据此快速失败，而不是把拒绝正文误解析为密文。
type HandshakeRejectedError struct {
	StatusCode int
	Status     string
}

func (e *HandshakeRejectedError) Error() string {
	if e.Status != "" {
		return fmt.Sprintf("handshake rejected: server returned HTTP %d %s", e.StatusCode, e.Status)
	}
	return fmt.Sprintf("handshake rejected: server returned HTTP %d", e.StatusCode)
}

// IsHandshakeRejected 报告 err 是否为握手被拒。
func IsHandshakeRejected(err error) bool {
	var e *HandshakeRejectedError
	return errors.As(err, &e)
}

// ServerAnsweredWithPageError 表示服务端用 HTTP 200 返回了网页而不是隧道流：首记录在
// HTTP 层"成功"，内容却不是加密记录。服务端在口令不匹配时会回落成伪装首页，因此这
// 一条比"密文解析失败"更早、更准确。
type ServerAnsweredWithPageError struct {
	ContentType string
}

func (e *ServerAnsweredWithPageError) Error() string {
	return fmt.Sprintf("handshake rejected: server answered with %q instead of a tunnel stream", e.ContentType)
}

// IsServerAnsweredWithPage 报告 err 是否为"200 但返回网页"。
func IsServerAnsweredWithPage(err error) bool {
	var e *ServerAnsweredWithPageError
	return errors.As(err, &e)
}

// ProbeContentTypeError 表示质量探针的 200 响应不是 application/octet-stream 载荷：
// 端点被前置代理/网关替换，响应体不能计为路径 goodput。
type ProbeContentTypeError struct {
	ContentType string
}

func (e *ProbeContentTypeError) Error() string {
	return fmt.Sprintf("probe response has content type %q, want application/octet-stream", e.ContentType)
}

// IsProbeContentTypeMismatch 报告 err 是否为探针载荷的 Content-Type 不匹配。
func IsProbeContentTypeMismatch(err error) bool {
	var e *ProbeContentTypeError
	return errors.As(err, &e)
}

// ServerAddrDescriber 由能报出所配置服务端地址的传输层实现，客户端据此把握手失败
// 归因到具体服务器（多服务器配置时日志才有用）。
type ServerAddrDescriber interface {
	ServerAddr() string
}

// ConnectionFailureError 表示当前流操作发生在连接所有者已确认失效的连接上，Cause 保留
// 流操作原错误。流收尾、调用方取消和代际变化本身都不构成这个错误。
type ConnectionFailureError struct {
	Cause error
}

func (e *ConnectionFailureError) Error() string {
	if e == nil || e.Cause == nil {
		return "transport: connection failed"
	}
	return "transport: connection failed: " + e.Cause.Error()
}

func (e *ConnectionFailureError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// IsConnectionFailure 报告错误是否携带连接所有者已经确认的故障结论。
func IsConnectionFailure(err error) bool {
	var target *ConnectionFailureError
	return errors.As(err, &target)
}

// ConnectionFailureNotifier 是 failover 消费连接故障的首选事件接口。确认故障时同步调用
// fn；流或连接正常结束、或订阅被停止时不调用。fn 必须快速返回，不能等待网络或关闭操作。
type ConnectionFailureNotifier interface {
	OnConnectionFailure(fn func(error)) (stop func())
}

// ErrPoolRetired 表示连接池这一代已退役，请求在池入口即被拒绝：请求体尚未被读取，引擎
// 可安全地改投新一代重试。ClassifyDelivery 将其归为 DeliveryNotSent，不是路径故障。
var ErrPoolRetired = errors.New("transport: pool retired")

// ErrDialRetired 表示拨号/收尾登记阶段遇到连接池换代被拒：HTTP 栈此时可能已关闭请求体，
// 不能用原请求重试，但同样不是路径故障，应由上层换一条新流。ClassifyDelivery 将其归为
// DeliveryNotSent。
var ErrDialRetired = errors.New("transport: pool retired during dial")

// ErrInternalDialTimeout 标记传输层自己的拨号预算先于调用方上下文到期。
// 上层据此仍把这次写失败归为路径故障，即使调用方 ctx 在错误送达前也已经结束。
var ErrInternalDialTimeout = errors.New("transport: internal dial timeout")

// Stream 的 Write 遵循 io.Writer：实现必须返回 0<=n<=len(p)，且 n<len(p) 时必须返回非 nil 错误。
// 调用方必须把 n<0、n>len(p) 或 err==nil 的短写当作写入失败，且不得把非法 n 当作可信进度。
type Stream interface {
	io.Reader
	io.Writer
	CloseWrite() error
	Close() error
}

// AbortDisposition 是一次尝试得出结论后要做的连接治理动作。
type AbortDisposition uint8

const (
	// AbortUnresponsive 软退役本流所用的一代：新流换连接，旧连接继续承载其他在飞流。
	AbortUnresponsive AbortDisposition = iota
	// AbortDead 硬失效本流实际使用的连接。
	AbortDead
)

// Attempt 是一次尚未结束的传输尝试：数据面流加 bootstrap、判活与连接治理。
// 所有方法对传输实现都是必选语义，调用权归会话层及其包装层。
type Attempt interface {
	Stream

	// MarkBootstrapSent 标记 bootstrap 记录已冲刷：既是 RTT 起点，也是“已经写可能已送达”的界限。
	MarkBootstrapSent()
	// AwaitResponse 在不消费响应体的情况下等待响应就绪。响应已就绪（含以非 200 拒绝握手，
	// 已转成 HandshakeRejectedError）返回 nil；"200 但返回网页"（ServerAnsweredWithPageError）
	// 与其余传输层错误一样返回该错误，调用方据此快速失败。
	AwaitResponse(ctx context.Context) error
	// ConnAlive 在本流所在连接上做存活探测：响应头迟到既可能是连接已死，也可能是服务端仍在
	// 解析目标域名。ok=false 表示无法判定，调用方按原样返回超时错误。
	ConnAlive(ctx context.Context) (alive, known bool)
	// Draining 报告槽位是否即将被驱逐，中继据此提前排空空闲流。
	Draining() bool
	// Abort 按 disposition 治理连接并返回 handled：true 表示这次尝试已被处理，不要走全局回收兜底；
	// 另一条流可能已治理过同一代或连接，此时同样返回 true，不代表本调用首次认领治理权。
	// false 表示没有实际治理到连接，会话层按契约等待本流收敛后 CloseIdle。
	Abort(disposition AbortDisposition) bool
}

type OpenRequest struct {
	Endpoint     string
	Salt         string
	HighPriority bool
	// Probe 标记质量探针流：不进入槽位健康、重流、槽位字节与业务统计，不触发扩容，
	// 只占用槽位防止回收并用于路径测量；200 响应须为 application/octet-stream，否则按端点不可用报错。
	Probe bool
	// Target 是目标地址 "host:port"，从不参与调度，只用于把槽位增长事件归因到触发它的请求。
	Target string
}

// MaxGrowEvents 是 recent_grow_events 的全局上限。每条传输各保留至多这么多，
// failover 合并后再按时间截断，避免 h2/h3 相加突破上限。
const MaxGrowEvents = 16

type TransportStats struct {
	// Conns 是当前代确实有连接信号的槽位数，不含已扩容但尚未拨号的空槽。
	Conns                 int `json:"conns"`
	ActiveStreams         int `json:"active_streams"`
	PriorityActiveStreams int `json:"priority_active_streams"`
	BulkActiveStreams     int `json:"bulk_active_streams"`
	PriorityConns         int `json:"priority_conns"`
	BulkConns             int `json:"bulk_conns"`
	// PriorityConnsStatus 是 priority 池存活槽位状态摘要，元素形如 "<index>:<active>:<status>"；
	// 列出全部 Live 槽位（可能多于 PriorityConns），不得用来推导 Conns。
	PriorityConnsStatus string `json:"priority_conns_status,omitempty"`
	// BulkConnsStatus 与 PriorityConnsStatus 同口径。
	BulkConnsStatus string `json:"bulk_conns_status,omitempty"`
	// HTTP/3 传输：仅在 protocol=h3 或 auto 使用 h3 时为非零。H3State 取 standby（h3 池尚未建立）/
	// active（h2 已判死、流量正在走 h3）/trial（路径质量满足条件，正在用探针试用 h3）/
	// upgraded（质量确认后保留 h3）/unsupported（服务端没有 h3）/cooling（连续 h3 失败后暂停）/
	// off（没有 h3 能力）。
	H3Conns         int          `json:"h3_conns,omitempty"`
	H3ActiveStreams int          `json:"h3_active_streams,omitempty"`
	H3State         diag.H3State `json:"h3_state,omitempty"`
	// H3ConnsStatus 是 h3 存活槽位的状态摘要，元素形如 "<index>:<active>:<status>"；没有 h3 池时省略。
	H3ConnsStatus string `json:"h3_conns_status,omitempty"`
	// H3Congestion 是当前存活 QUIC 连接上拥塞控制器的时点快照，h3 没建连接时为 nil。
	H3Congestion *diag.CongestionStats `json:"h3_congestion,omitempty"`
	// H3Upgrade 是 auto 模式 h3 升级判定的时点依据；显式 h2/h3 模式没有该快照。
	H3Upgrade *diag.H3UpgradeStats `json:"h3_upgrade,omitempty"`
	// GrowEvents 是最近的槽位增长事件，最新在前且至多 MaxGrowEvents 条，使连接数的突然
	// 跳升可以归因到触发它的流量。
	GrowEvents []diag.GrowEvent `json:"recent_grow_events,omitempty"`
}

type Transport interface {
	Open(ctx context.Context, req OpenRequest) (Attempt, error)
	CloseIdle()
	Stats() TransportStats
	Close() error
}
