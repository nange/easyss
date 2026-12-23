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

// ErrConnRetired 表示流所属的连接代已作废。代理层据此把"连接被换掉"与真正的目标错误区分开，
// 不必匹配 stdlib 的错误文本。
var ErrConnRetired = errors.New("transport: connection retired")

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

type Stream interface {
	io.Reader
	io.Writer
	CloseWrite() error
	Close() error
	StreamCapabilities
}

// PathEvent 是上层在生命周期动作成功后显式交给流包装层（failover）的路径结论；零值
// PathEventUnknown 没有结论，消费方必须忽略。RetireConn/InvalidateConn 本身不再隐式上报。
type PathEvent uint8

const (
	// PathEventUnknown 没有路径结论，消费方忽略。
	PathEventUnknown PathEvent = iota
	// PathHealthy 路径确认可用（如同连接判活成功）：清掉旧失败。
	PathHealthy
	// PathUnresponsive 连接无法确认存活，只软退役本代换连接重试：计入路径不可用。
	PathUnresponsive
	// PathDead 同连接判活确认连接不可用并已硬失效本代连接：计入路径死亡。
	PathDead
)

// StreamCapabilities 是包装层必须一起转发的流级能力集合。把它纳入 Stream 让新增能力在
// 编译期暴露给所有实现与包装层，调用方无需按方法集合做类型断言。
type StreamCapabilities interface {
	// SlotDraining 报告槽位是否即将被驱逐；代理层据此提前排空空闲流，使残留的 keep-alive
	// 与半关闭连接无法把轮换推迟到完整的中继空闲超时。
	SlotDraining() bool
	// MarkBootstrapSent 标记 bootstrap 记录已冲刷，用于采样纯 client<->server 路径 RTT；
	// 传输层在响应头到达时记录往返（服务器在拨号源站之前就提交响应，源站延迟不进入样本）。
	MarkBootstrapSent()
	// AwaitResponse 在不消费响应体的情况下等待响应就绪。响应已就绪（含以非 200 拒绝握手，
	// 已转成 HandshakeRejectedError）返回 nil；"200 但返回网页"（ServerAnsweredWithPageError）
	// 与其余传输层错误一样返回该错误，调用方据此快速失败。
	AwaitResponse(ctx context.Context) error
	// ConnAlive 在本流所在连接上做存活探测：响应头迟到既可能是连接已死，也可能是服务端仍在
	// 解析目标域名。ok=false 表示无法判定，调用方按原样返回超时错误。
	ConnAlive(ctx context.Context) (alive, ok bool)
	// RetireConn 把本流提交时所用的连接代退役：若它仍是当前代就换到新一代并封住旧池的
	// 新拨号入口，本流换新流重试会落到新一代；不关闭仍在承载其他流的旧连接。用于
	// DeliverySentUnknown 的恢复路径；只治理连接、不隐式上报，返回 false 时仍需 CloseIdle 兜底。
	RetireConn() bool
	// InvalidateConn 强制关闭本流底层连接：仅用于 DeliveryConfirmedDead 且该代仍是当前
	// 活动代的路径；已软退役的代返回 false，调用方按 unknown/兜底处理。只治理连接、不隐式
	// 上报；返回 false 表示没有实际失效任何连接，调用方仍需走 CloseIdle 兜底。
	InvalidateConn() bool
	// ReportPathEvent 由上层在生命周期动作（退役/失效连接）成功后显式上报路径结论，交给
	// 流包装层（failover）消费；RetireConn/InvalidateConn 本身不隐式上报，未知事件必须忽略。
	ReportPathEvent(PathEvent)
}

// StreamBase 为不支持流级扩展能力的实现提供默认语义。嵌入它即可满足 StreamCapabilities；
// 新增能力时已有嵌入者自动获得安全的默认行为，而不是静默漏转发。包装层应嵌入内层 Stream，
// 让未拦截的能力继续自动转发。
type StreamBase struct{}

// SlotDraining 默认报告不排空。
func (StreamBase) SlotDraining() bool { return false }

// MarkBootstrapSent 默认不记录 bootstrap 时刻。
func (StreamBase) MarkBootstrapSent() {}

// AwaitResponse 默认视为无需等待；不支持响应等待的流按原行为继续。
func (StreamBase) AwaitResponse(context.Context) error { return nil }

// ConnAlive 默认无法判定。
func (StreamBase) ConnAlive(context.Context) (alive, ok bool) { return false, false }

// RetireConn 默认没有可退役的连接代。
func (StreamBase) RetireConn() bool { return false }

// InvalidateConn 默认没有实际失效任何连接。
func (StreamBase) InvalidateConn() bool { return false }

// ReportPathEvent 默认忽略路径事件。
func (StreamBase) ReportPathEvent(PathEvent) {}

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
	Open(ctx context.Context, req OpenRequest) (Stream, error)
	CloseIdle()
	Stats() TransportStats
	Close() error
}
