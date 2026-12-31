package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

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

// IsHandshakeTimeout 报告服务端在读取首记录时超时（HTTP 408）。这属于连接/路径问题，
// 不是配置拒绝；调用方不能把它当作成功或归因到密码。
func IsHandshakeTimeout(err error) bool {
	var e *HandshakeRejectedError
	return errors.As(err, &e) && e.StatusCode == http.StatusRequestTimeout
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

// ConnectionFailureNotifier 是可选的事件接口；内建 genpool 传输不实现它，路径健康由
// 探针和明确的请求/拨号结果驱动。fn 必须快速返回，不能等待网络或关闭操作。
type ConnectionFailureNotifier interface {
	OnConnectionFailure(fn func(error)) (stop func())
}

// SlowEvidenceKind 区分 h2 上报的两类慢证据：被动采样疑似与同代探针确认降级。
type SlowEvidenceKind uint8

const (
	// SlowEvidenceSuspect 是 h2 被动采样连续低吞吐得到的疑似路径变慢，尚未经主动探针确认。
	SlowEvidenceSuspect SlowEvidenceKind = iota
	// SlowEvidenceDegraded 是 h2 同代 /v3/probe 连续确认的连接级降级结论。
	SlowEvidenceDegraded
)

func (k SlowEvidenceKind) String() string {
	switch k {
	case SlowEvidenceSuspect:
		return "suspect"
	case SlowEvidenceDegraded:
		return "degraded"
	default:
		return "unknown"
	}
}

// SlowEvidenceNotifier 是可选的事件接口：h2 在被动采样出现慢疑似或同代探针确认降级后
// 通知上层，使 auto 模式不等周期质量探针即可复测 h2/h3。慢疑似由上层自己的探针确认；
// 它不是路径故障结论、不切换调度。fn 必须快速返回，返回的 stop 幂等。
type SlowEvidenceNotifier interface {
	OnSlowEvidence(fn func(SlowEvidenceKind)) (stop func())
}

// PathConfirmer 是持有路径门的传输可选实现。恢复任务通过它立即发起或加入一次路径确认
// 探针，而不是让普通 Open 被路径门以 ErrPathUnavailable 拒绝后当成探测失败。调用方负责
// 退避节奏；返回值只表示路径当前是否可达。
type PathConfirmer interface {
	ConfirmPath(ctx context.Context) bool
}

// ErrPoolRetired 表示连接池这一代已退役，请求在池入口即被拒绝：请求体尚未被读取，引擎
// 可安全地改投新一代重试。ClassifyDelivery 将其归为 DeliveryNotSent，不是路径故障。
var ErrPoolRetired = errors.New("transport: pool retired")

// ErrDialRetired 表示拨号/收尾登记阶段遇到连接池换代被拒：HTTP 栈此时可能已关闭请求体，
// 不能用原请求重试，但同样不是路径故障，应由上层换一条新流。ClassifyDelivery 将其归为
// DeliveryNotSent。
var ErrDialRetired = errors.New("transport: pool retired during dial")

// ErrPathUnavailable 表示一条传输路径已被独立探针确认不可用。适配器自己的连接级错误
// 只能触发探针，不能直接产生这个结论。
var ErrPathUnavailable = errors.New("transport: path unavailable after probe")

// ErrInternalDialTimeout 标记传输层自己的拨号预算先于调用方上下文到期。
// 它只用于避免把这次失败误归为调用方收尾；是否构成路径故障仍由传输层探针确认。
var ErrInternalDialTimeout = errors.New("transport: internal dial timeout")

type Stream interface {
	io.Reader
	io.Writer
	CloseWrite() error
	Close() error
}

// AbortDisposition 是一次尝试得出结论后要做的连接治理动作。
type AbortDisposition uint8

const (
	// AbortUnresponsive 封存本流所用的一代：新流换下一代，已有租约流继续排空。
	AbortUnresponsive AbortDisposition = iota
	// AbortDead 是对端明确失效的提示；内建传输只封存逻辑代，不按物理连接杀流。
	AbortDead
)

// Attempt 是一次尚未结束的传输尝试：数据面流加 bootstrap、判活与连接治理。
// 所有方法对传输实现都是必选语义，调用权归会话层及其包装层。
type Attempt interface {
	Stream

	// MarkBootstrapSent 标记 bootstrap 记录已冲刷：既是 RTT 起点，也是“已经写可能已送达”的界限。
	MarkBootstrapSent()
	// AwaitResponse 在不消费响应体的情况下等待响应就绪。响应已就绪（含以非 200 拒绝握手，
	// 已转成 HandshakeRejectedError）返回 nil；408 首记录超时表示连接/路径未能完成握手，
	// 必须返回该错误。"200 但返回网页"（ServerAnsweredWithPageError）与其余传输层错误同样
	// 返回错误，调用方据此快速失败。
	AwaitResponse(ctx context.Context) error
	// ConnAlive 在本流所在连接上做存活探测；ok=false 表示实现无法把结果可靠归因到同一
	// 物理连接，调用方按原样返回超时错误。
	ConnAlive(ctx context.Context) (alive, known bool)
	// Draining 报告本流所在代是否已封存并进入排空，中继据此提前排空空闲流。
	Draining() bool
	// AbortUnresponsive 只封存本流所在代；AbortDead 封存本代并报告一次连接级故障，
	// 由传输层决定是否触发路径确认探针。只有路径已被探针确认不可用时才返回 handled=true；
	// 探针尚未完成或未配置时返回 false，由会话层按未处理收尾。
	Abort(disposition AbortDisposition) bool
}

type OpenRequest struct {
	Endpoint     string
	Salt         string
	HighPriority bool
	// Probe 标记质量探针流：不进入 heavy/degraded、代字节与业务统计，不在已有活跃代之间
	// 触发扩容，只占用一个代防止回收并用于路径测量；200 响应须为 application/octet-stream，
	// 否则按端点不可用报错。
	Probe bool
	// Target 是目标地址 "host:port"，从不参与调度，只用于新 generation 创建事件与已封存代未结束流的诊断归因。
	Target string
}

// MaxGrowEvents 是 recent_grow_events 的全局上限。每条传输各保留至多这么多，
// failover 合并后再按时间截断，避免 h2/h3 相加突破上限。
const MaxGrowEvents = 16

type TransportStats struct {
	// Conns 是所有存活代（active/draining/closing）当前确实有连接信号的物理连接总数；
	// 包含正在排空的旧代，不等于活跃代数量。
	Conns                 int `json:"conns"`
	ActiveStreams         int `json:"active_streams"`
	PriorityActiveStreams int `json:"priority_active_streams"`
	BulkActiveStreams     int `json:"bulk_active_streams"`
	PriorityConns         int `json:"priority_conns"`
	BulkConns             int `json:"bulk_conns"`
	// PriorityConnsStatus 是 priority 池全部存活代的状态摘要，元素形如 "<index>:<active>:<status>"；
	// 包含正在排空的旧代，状态可组合为 "heavy+degraded+expiring"，不得用来推导 Conns。
	PriorityConnsStatus string `json:"priority_conns_status,omitempty"`
	// BulkConnsStatus 与 PriorityConnsStatus 同口径。
	BulkConnsStatus string `json:"bulk_conns_status,omitempty"`
	// H2ExpiringTargets 是已封存 h2 代上仍未结束的业务流目标，元素形如 "<pool>:<index>:<target>"，
	// pool 为 priority/bulk，同一目标有多条流时重复；没有这类流时省略。
	H2ExpiringTargets string `json:"h2_expiring_targets,omitempty"`
	// HTTP/3 传输：仅在 protocol=h3 或 auto 使用 h3 时为非零。H3State 取 standby（h3 池尚未建立）/
	// active（h2 已判死、流量正在走 h3）/trial（路径质量满足条件，正在用探针试用 h3）/
	// upgraded（质量确认后保留 h3）/unsupported（服务端没有 h3）/cooling（连续 h3 失败后暂停）/
	// off（没有 h3 能力）。
	H3Conns         int          `json:"h3_conns,omitempty"`
	H3ActiveStreams int          `json:"h3_active_streams,omitempty"`
	H3State         diag.H3State `json:"h3_state,omitempty"`
	// H3ConnsStatus 是 h3 全部存活代的状态摘要，元素形如 "<index>:<active>:<status>"；没有 h3 池时省略。
	H3ConnsStatus string `json:"h3_conns_status,omitempty"`
	// H3ExpiringTargets 是已封存 h3 代上仍未结束的业务流目标，元素形如 "<index>:<target>"，
	// 同一目标有多条流时重复；没有这类流时省略。
	H3ExpiringTargets string `json:"h3_expiring_targets,omitempty"`
	// H3Congestion 是当前存活 QUIC 连接上拥塞控制器的时点快照，优先取 active 未封存代；h3 没建连接时为 nil。
	H3Congestion *diag.CongestionStats `json:"h3_congestion,omitempty"`
	// H3Upgrade 是 auto 模式 h3 升级判定的时点依据；显式 h2/h3 模式没有该快照。
	H3Upgrade *diag.H3UpgradeStats `json:"h3_upgrade,omitempty"`
	// GrowEvents 是最近的新 generation 创建事件，最新在前且至多 MaxGrowEvents 条；包含业务流
	// 首次建代与轮换替换，不包含质量探针，使连接数的突然跳升可以归因到触发它的流量。
	GrowEvents []diag.GrowEvent `json:"recent_grow_events,omitempty"`
}

type Transport interface {
	Open(ctx context.Context, req OpenRequest) (Attempt, error)
	CloseIdle()
	Stats() TransportStats
	Close() error
}
