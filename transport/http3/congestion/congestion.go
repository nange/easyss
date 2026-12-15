package congestion

import (
	"fmt"
	"sync/atomic"

	quic "github.com/apernet/quic-go"
	quiccongestion "github.com/apernet/quic-go/congestion"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport/http3/congestion/bbr"
)

// Mode 是 h3 拥塞控制模式。cubic 已移除：h3 不再回落到 quic-go 的默认算法。
type Mode string

const (
	ModeAuto   Mode = config.H3CongestionAuto
	ModeBBR    Mode = config.H3CongestionBBR
	ModeBrutal Mode = config.H3CongestionBrutal
)

// Config 是每条 h3 QUIC 连接的拥塞控制配置。MaxTxBPS/MaxRxBPS 是该连接的发送/接收目标
// （bytes/sec），不是整个传输的总量：h3 常态一条连接、峰值两条（与 h2 的
// conn_count_max 无关），多条连接的目标会叠加。
type Config struct {
	Mode     Mode
	MaxTxBPS uint64
	MaxRxBPS uint64
}

// Factory 是不可变的控制器工厂：每条 QUIC 连接调用一次 NewConn。
type Factory struct {
	cfg Config
}

// New 校验配置。客户端/服务端的默认带宽由调用方按角色解析（客户端 30/50，服务端 50/50）；
// auto/brutal 必须有正的发送目标，bbr 忽略该值。
func New(cfg Config) (*Factory, error) {
	mode, err := config.NormalizeH3Congestion(string(cfg.Mode))
	if err != nil {
		return nil, err
	}
	maxTx := min(cfg.MaxTxBPS, MaxPeerBPS)
	switch mode {
	case config.H3CongestionBrutal, config.H3CongestionAuto:
		if maxTx == 0 {
			return nil, fmt.Errorf("h3 congestion %s requires a positive max tx bandwidth", mode)
		}
	case config.H3CongestionBBR:
		maxTx = 0
	default:
		return nil, fmt.Errorf("unsupported h3 congestion %q", mode)
	}
	maxRx := cfg.MaxRxBPS
	if maxRx > 0 {
		maxRx = clampPeerBPS(maxRx)
	}
	return &Factory{cfg: Config{Mode: Mode(mode), MaxTxBPS: maxTx, MaxRxBPS: maxRx}}, nil
}

func (f *Factory) Mode() Mode { return f.cfg.Mode }

// EffectiveMaxTxBPS 返回控制器实际使用的发送目标：调用方解析并夹取后的值；bbr 模式为 0。
func (f *Factory) EffectiveMaxTxBPS() uint64 { return f.cfg.MaxTxBPS }

func (f *Factory) MaxRxBPS() uint64 { return f.cfg.MaxRxBPS }

// NewConn 为一条新 QUIC 连接创建控制器与可变的带宽句柄。调用方负责 Install。
func (f *Factory) NewConn() *Conn {
	c := &Conn{cfg: f.cfg, obs: &observation{}}
	switch f.cfg.Mode {
	case ModeBBR:
		c.controller = newBBRSampler(bbr.NewBbrSender(bbr.DefaultClock{}, quiccongestion.InitialPacketSize, bbr.ProfileStandard), c.obs)
	case ModeBrutal:
		c.handle = newHandle(f.cfg.MaxTxBPS)
		c.controller = newBrutalSender(c.handle, brutalExplicitMinAckRate, c.obs)
	case ModeAuto:
		c.handle = newHandle(f.cfg.MaxTxBPS)
		c.controller = newAutoSender(c.handle, c.obs)
	}
	c.sampleNow()
	return c
}

// Conn 是一条 QUIC 连接上的拥塞控制实例。它实现 Negotiator：服务端把它放进请求 context，
// handler 在认证后把对端声明的接收带宽写进来。
type Conn struct {
	cfg        Config
	handle     *Handle
	controller quiccongestion.CongestionControl
	obs        *observation
}

// Install 把控制器装到连接上。必须在 conn.SetCongestionControl 之前用连接实际的初始包长
// 播种：fork 的 InitialPacketSize 注释明确要求这样做，否则 PMTU 探测会把“QUIC 认为增大、
// 控制器认为减小”的尺寸报给控制器。
func (c *Conn) Install(conn *quic.Conn) {
	if c == nil || c.controller == nil {
		return
	}
	c.controller.SetMaxDatagramSize(conn.InitialPacketSize())
	conn.SetCongestionControl(c.controller)
}

// sampleNow 立刻落一次快照：/stats 可能在第一个 ACK 之前被读到。只能在控制器还没收到事件时
// 调用（构造期），装到连接之后再读它的字段会与连接的事件 goroutine 竞争。
func (c *Conn) sampleNow() {
	if s, ok := c.controller.(sampler); ok {
		c.obs.store(s.sample())
	}
}

// Snapshot 返回这条连接的拥塞控制快照，供 /stats 与日志读取。发送目标与对端声明直接取自
// handle（原子读），其余字段来自控制器自己的采样。
func (c *Conn) Snapshot() Snapshot {
	if c == nil {
		return Snapshot{}
	}
	s := c.obs.load()
	s.Mode = string(c.cfg.Mode)
	if h := c.handle; h != nil {
		s.TargetBPS, s.PeerBPS, s.CapBPS, s.LocalBinds = h.TargetBPS(), h.PeerBPS(), h.CapBPS(), h.LocalBinds()
	} else {
		// bbr 没有发送目标：与 Handle.LocalBinds 对 maxTxBPS == 0 的语义一致，恒为真。
		s.LocalBinds = true
	}
	return s
}

func (c *Conn) SetPeerBPS(bps uint64) {
	if c == nil || c.handle == nil {
		return
	}
	c.handle.SetPeerBPS(bps)
}

func (c *Conn) AdvertiseBPS() uint64 {
	if c == nil {
		return 0
	}
	return c.cfg.MaxRxBPS
}

// Controller 返回实际安装的控制器；bbr 模式返回的是带指标采样的包装。
func (c *Conn) Controller() quiccongestion.CongestionControl {
	if c == nil {
		return nil
	}
	return c.controller
}

// TargetBPS 返回当前发送目标，供测试与日志观察协商结果。
func (c *Conn) TargetBPS() uint64 {
	if c == nil || c.handle == nil {
		return 0
	}
	return c.handle.TargetBPS()
}

// Handle 持有本连接的发送目标与对端声明的接收目标。目标速率按 min 计算，且随连接存活期
// 动态更新；控制器只读它，不重建。
type Handle struct {
	maxTxBPS uint64
	peerBPS  atomic.Uint64
	// capBPS 是 auto 的探索/防超发上限：非 0 时先按它发送，投递贴近上限或无丢包时再
	// 逐级抬到配置目标。只在 auto 从"实测远低于目标"或目标超过实测 125%（且不超过
	// 2.5×estimate）切入 brutal 时设置，其它模式恒为 0。
	capBPS atomic.Uint64
}

func newHandle(maxTxBPS uint64) *Handle {
	return &Handle{maxTxBPS: maxTxBPS}
}

func (h *Handle) SetPeerBPS(bps uint64) {
	if h == nil || bps == 0 {
		return
	}
	h.peerBPS.Store(clampPeerBPS(bps))
}

// PeerBPS 返回对端声明的接收目标；未声明时为 0。
func (h *Handle) PeerBPS() uint64 {
	if h == nil {
		return 0
	}
	return h.peerBPS.Load()
}

// TargetBPS 返回当前发送目标：无对端声明时用本端上限；对端更小时取对端值；auto 的探索
// 上限更低时取上限。本端上限为 0 表示该模式不需要目标（bbr），返回 0。
func (h *Handle) TargetBPS() uint64 {
	if h == nil || h.maxTxBPS == 0 {
		return 0
	}
	target := h.maxTxBPS
	if peer := h.peerBPS.Load(); peer > 0 && peer < target {
		target = peer
	}
	if cap := h.capBPS.Load(); cap > 0 && cap < target {
		target = cap
	}
	return target
}

// RawTargetBPS 返回未应用探索上限的目标，供 auto 判断是否已抬到配置目标。
func (h *Handle) RawTargetBPS() uint64 {
	if h == nil || h.maxTxBPS == 0 {
		return 0
	}
	peer := h.peerBPS.Load()
	if peer == 0 || peer > h.maxTxBPS {
		return h.maxTxBPS
	}
	return peer
}

// SetCapBPS 设置 auto 探索阶段的发送上限；0 表示不限制。上限夹到 [MinPeerBPS, maxTxBPS]，
// 达到本端上限等同于不限制。
func (h *Handle) SetCapBPS(bps uint64) {
	if h == nil {
		return
	}
	if bps == 0 || h.maxTxBPS == 0 || bps >= h.maxTxBPS {
		h.capBPS.Store(0)
		return
	}
	h.capBPS.Store(clampPeerBPS(bps))
}

// CapBPS 返回探索上限；0 表示未设置。
func (h *Handle) CapBPS() uint64 {
	if h == nil {
		return 0
	}
	return h.capBPS.Load()
}

// LocalBinds 表示发送目标由本端上限决定，而不是由对端更小的接收声明决定。auto 只在
// 此值为真时把低于实测的目标判为本地配置异常。
func (h *Handle) LocalBinds() bool {
	if h == nil || h.maxTxBPS == 0 {
		return true
	}
	peer := h.peerBPS.Load()
	return peer == 0 || peer >= h.maxTxBPS
}
