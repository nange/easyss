// Package diag 保存仅用于运维诊断的传输层快照。字段布局与序列化属于诊断展示面，
// 不进入传输层控制接口；核心包只引用这里的类型，不在这里定义协议行为。
package diag

import "time"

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
	ProbeMode        string     `json:"probe_mode,omitempty"`     // 下一轮质量探针的形态，与 next_probe_at 同源：h2_only / h2_then_h3_if_degraded / h2_h3_paired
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
