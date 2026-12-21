package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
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

type Stream interface {
	io.Reader
	io.Writer
	CloseWrite() error
	Close() error
}

// SlotDrainingStream 由槽位即将被驱逐的流实现，代理层断言它以提前排空空闲流，使残留的
// keep-alive 与半关闭连接无法把轮换推迟到完整的中继空闲超时。
type SlotDrainingStream interface {
	SlotDraining() bool
}

// BootstrapSentMarker 由能采样纯 client<->server 路径 RTT 的流实现：代理标记 bootstrap 记录
// 刷出的时刻，传输层在响应头到达时记录往返（服务器在拨号源站之前就提交响应，源站延迟不进入样本）。
type BootstrapSentMarker interface {
	MarkBootstrapSent()
}

// ResponseAwaiter 由能在不消费响应体的情况下等待响应就绪的流实现。响应已就绪（含以非 200
// 拒绝握手，已转成 HandshakeRejectedError）返回 nil；"200 但返回网页"
// （ServerAnsweredWithPageError）与其余传输层错误一样返回该错误，调用方据此快速失败。
type ResponseAwaiter interface {
	AwaitResponse(ctx context.Context) error
}

// ConnLiveness 由能在本流所在连接上做存活探测的流实现：响应头迟到既可能是连接已死，也可能是
// 服务端仍在解析目标域名。ok=false 表示无法判定，调用方按原样返回超时错误。
type ConnLiveness interface {
	ConnAlive(ctx context.Context) (alive, ok bool)
}

// ConnInvalidator 由能强制关闭本流底层连接的流实现。http.Transport 只暴露
// CloseIdleConnections，关不掉承载活跃流的连接，判死重试因此需要按连接身份精确关闭。
// 返回 false 表示这次调用没有实际失效任何连接，调用方仍需走 CloseIdle 兜底。
type ConnInvalidator interface {
	InvalidateConn() bool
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

// H3State 是 h3 连接/升级状态在诊断快照中的枚举值。
type H3State string

const (
	H3StateStandby     H3State = "standby"
	H3StateActive      H3State = "active"
	H3StateTrial       H3State = "trial"
	H3StateUpgraded    H3State = "upgraded"
	H3StateUnsupported H3State = "unsupported"
	H3StateCooling     H3State = "cooling"
	H3StateOff         H3State = "off"
)

type TransportStats struct {
	Conns                 int `json:"conns"`
	ActiveStreams         int `json:"active_streams"`
	PriorityActiveStreams int `json:"priority_active_streams"`
	BulkActiveStreams     int `json:"bulk_active_streams"`
	PriorityConns         int `json:"priority_conns"`
	BulkConns             int `json:"bulk_conns"`
	// PriorityConnsStatus 是 priority 池逐连接状态摘要，元素形如 "<index>:<active>:<status>"。
	PriorityConnsStatus string `json:"priority_conns_status,omitempty"`
	BulkConnsStatus     string `json:"bulk_conns_status,omitempty"`
	// HTTP/3 传输：仅在 protocol=h3 或 auto 使用 h3 时为非零。H3State 取 standby（h3 池尚未建立）/
	// active（h2 已判死、流量正在走 h3）/trial（路径质量满足条件，正在用探针试用 h3）/
	// upgraded（质量确认后保留 h3）/unsupported（服务端没有 h3）/cooling（连续 h3 失败后暂停）/
	// off（没有 h3 能力）。
	H3Conns         int     `json:"h3_conns,omitempty"`
	H3ActiveStreams int     `json:"h3_active_streams,omitempty"`
	H3State         H3State `json:"h3_state,omitempty"`
	// H3ConnsStatus 是 h3 存活槽位的状态摘要，元素形如 "<index>:<active>:<status>"；没有 h3 池时省略。
	H3ConnsStatus string `json:"h3_conns_status,omitempty"`
	// H3Congestion 是当前存活 QUIC 连接上拥塞控制器的时点快照，h3 没建连接时为 nil。
	H3Congestion *CongestionStats `json:"h3_congestion,omitempty"`
	// H3Upgrade 是 auto 模式 h3 升级判定的时点依据；显式 h2/h3 模式没有该快照。
	H3Upgrade *H3UpgradeStats `json:"h3_upgrade,omitempty"`
	// GrowEvents 是最近的槽位增长事件，最新在前，使连接数的突然跳升可以归因到触发它的流量。
	GrowEvents []GrowEvent `json:"recent_grow_events,omitempty"`
}

// H3UpgradeStats 是 h2/h3 路径质量与升级状态的时点快照，字段名只服务诊断，不是稳定契约。
// 速率单位是 bytes/sec，RTT 是毫秒。
type H3UpgradeStats struct {
	Phase            string     `json:"phase,omitempty"`
	Reason           string     `json:"reason,omitempty"`
	H2GoodputBPS     float64    `json:"h2_goodput_bps,omitempty"`
	H3GoodputBPS     float64    `json:"h3_goodput_bps,omitempty"`
	H2RTTMs          float64    `json:"h2_rtt_ms,omitempty"`
	H3RTTMs          float64    `json:"h3_rtt_ms,omitempty"`
	H2ProbeStatus    string     `json:"h2_probe_status,omitempty"`
	H3ProbeStatus    string     `json:"h3_probe_status,omitempty"`
	ProbePaired      bool       `json:"probe_paired,omitempty"`
	ProbeFloorBPS    int64      `json:"probe_floor_bps,omitempty"`
	ProbeIdleSkips   uint64     `json:"probe_idle_skips,omitempty"`
	ProbeUnsupported bool       `json:"probe_unsupported,omitempty"`
	TrialStartedAt   *time.Time `json:"trial_started_at,omitempty"` // 最近一次 trial 的开始时间；退出后保留到下次 trial
	TrialConfirm     int        `json:"trial_confirm,omitempty"`    // 最近一次 trial 满足质量判据的确认轮数
	TrialReject      int        `json:"trial_reject,omitempty"`     // 最近一次 trial 未达到质量判据的轮数
	LastProbeAt      *time.Time `json:"last_probe_at,omitempty"`    // 最近一轮探针（含故障归因探针）的发起时间
	ProbeRound       uint64     `json:"probe_round,omitempty"`      // 最近一轮探针（含故障归因探针）发出的轮次
	LastExitReason   string     `json:"last_exit_reason,omitempty"`
	BlockedReason    string     `json:"blocked_reason,omitempty"` // 当前未进入 trial 的阻塞原因；进入 trial 后清空
	NextProbeAt      *time.Time `json:"next_probe_at,omitempty"`  // 下一次质量探针的排期；无未来排期时省略，到点仍受空闲门控约束（启动首轮、trial 确认、冷却重试与故障恢复复核除外）
	CooldownMS       int64      `json:"cooldown_ms,omitempty"`
}

// CongestionStats 是一条 QUIC 连接上拥塞控制器的时点快照：模式与当前活跃算法、发送目标
// 与对端声明、算法内部状态（实测带宽/pacing/窗口/在飞）、链路信号（丢包/RTT）与切换记录。
// 速率单位一律是 bytes/sec，RTT 是毫秒。
type CongestionStats struct {
	Mode   string `json:"mode"`
	Active string `json:"active"`
	// TargetBPS 是当前发送目标；bbr 没有目标（缺省），brutal/auto 恒为正。
	TargetBPS uint64 `json:"target_bps,omitempty"`
	PeerBPS   uint64 `json:"peer_bps,omitempty"`
	// CapBPS 是 auto 探索阶段压低发送目标的上限；0 表示没有（目标只由本端/对端决定）。
	CapBPS        uint64  `json:"cap_bps,omitempty"`
	LocalBinds    bool    `json:"local_binds"`
	EstimateBPS   uint64  `json:"estimate_bps,omitempty"`
	PacingBPS     uint64  `json:"pacing_bps,omitempty"`
	CwndBytes     int64   `json:"cwnd_bytes,omitempty"`
	InflightBytes int64   `json:"inflight_bytes,omitempty"`
	SlowStart     bool    `json:"slow_start,omitempty"`
	LossPct       float64 `json:"loss_pct"`
	LossSamples   uint64  `json:"loss_samples,omitempty"`
	// DeliveredBPS 是 5 秒窗口内确认字节的速率（goodput），与 LossPct 同源；显式 bbr 模式没有字节窗口。
	DeliveredBPS uint64  `json:"delivered_bps,omitempty"`
	SRTTMs       float64 `json:"srtt_ms,omitempty"`
	MinRTTMs     float64 `json:"min_rtt_ms,omitempty"`
	// RTTBaseMs 是 auto 判 RTT 膨胀用的最近窗口（30 秒）每秒 srtt 的下四分位；显式 bbr/brutal 缺省。
	RTTBaseMs  float64 `json:"rtt_base_ms,omitempty"`
	Switches   uint64  `json:"switches,omitempty"`
	LastReason string  `json:"last_reason,omitempty"`
}

// GrowEvent 是一次槽位增长：哪个池、增长后的存活槽位数、原因与触发它的请求。h2 由请求
// 触发（Endpoint/Target 有值），h3 由拥挤或轮换触发（只有 Reason）。
type GrowEvent struct {
	Time     time.Time `json:"time"`
	Pool     string    `json:"pool"` // "priority"/"bulk"（h2）或 "h3"
	Live     int       `json:"live"` // 增长后的存活槽位数
	Reason   string    `json:"reason,omitempty"`
	Endpoint string    `json:"endpoint"`
	Target   string    `json:"target"`
}

type Transport interface {
	Open(ctx context.Context, req OpenRequest) (Stream, error)
	CloseIdle()
	Stats() TransportStats
	Close() error
}
