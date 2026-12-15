package congestion

import (
	"sync"
	"time"

	quiccongestion "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"

	"github.com/nange/easyss/v3/transport/http3/congestion/bbr"
)

// Snapshot 是一条 QUIC 连接拥塞控制器的时点快照。
//
// 采样只在控制器自己的事件回调里做，读者是另一条 goroutine（托盘的 /stats），因此快照
// 必须经 observation 换手：直接读控制器字段会与 ACK 处理并发写竞争。
type Snapshot struct {
	// Mode 是配置的模式（auto/bbr/brutal），Active 是实际决定窗口与 pacing 的算法。
	// 只有 auto 下两者会不同。
	Mode      string
	Active    string
	TargetBPS uint64
	PeerBPS   uint64
	// CapBPS 是 auto 探索阶段给发送目标加的上限；0 表示没有。
	CapBPS uint64
	// LocalBinds 表示发送目标由本端上限决定，而不是由对端更小的接收声明决定。
	LocalBinds  bool
	EstimateBPS uint64
	PacingBPS   uint64
	Cwnd        int64
	Inflight    int64
	SlowStart   bool
	// LossPct/Samples 是 5 秒窗口内的丢包率与样本数。bbr 控制器自身不维护丢包窗口，
	// 该模式下由安装侧按同形窗口统计。
	LossPct float64
	Samples uint64
	// DeliveredBPS 是同一窗口内的确认字节速率（goodput）；显式 bbr 模式没有字节窗口，恒为 0。
	DeliveredBPS uint64
	SRTT         time.Duration
	MinRTT       time.Duration
	// RTTBase 是 auto 判 RTT 膨胀的基准（最近窗口每秒 srtt 的下四分位）；显式 bbr/brutal 为 0。
	RTTBase time.Duration
	// Switches/LastReason 是本连接上 auto 的切换次数与最近一次切换原因。
	Switches   uint64
	LastReason string
}

// sampler 由控制器实现：把当前状态压成快照。只允许在控制器自己的事件 goroutine 上调用。
type sampler interface {
	sample() Snapshot
}

// bbrMetrics 是 bbr 控制器暴露的只读指标。它的类型未导出，只能按方法集断言。
type bbrMetrics interface {
	BandwidthEstimateBPS() uint64
	PacingRate() bbr.Bandwidth
}

// sampleInterval 是采样最小间隔：消费端是 2s 一次的 /stats，热路径没必要每个拥塞事件都
// 算一遍 RTT/窗口/带宽。切换直接 store，绕过它。
const sampleInterval = 250 * time.Millisecond

// observation 保存最近一次采样与切换计数，是快照唯一的跨 goroutine 交接点。
type observation struct {
	mu        sync.Mutex
	last      Snapshot
	switches  uint64
	reason    string
	sampledAt monotime.Time
	sampled   bool
}

// storeSampled 按最小间隔采样；调用方必须在控制器的事件 goroutine 上。
func (o *observation) storeSampled(now monotime.Time, sample func() Snapshot) {
	if o == nil {
		return
	}
	o.mu.Lock()
	stale := o.sampled && now.Sub(o.sampledAt) < sampleInterval
	o.mu.Unlock()
	if stale {
		return
	}
	s := sample()
	o.mu.Lock()
	o.last = s
	o.sampledAt = now
	o.sampled = true
	o.mu.Unlock()
}

func (o *observation) store(s Snapshot) {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.last = s
	o.mu.Unlock()
}

func (o *observation) recordSwitch(reason string) {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.switches++
	o.reason = reason
	o.mu.Unlock()
}

func (o *observation) load() Snapshot {
	if o == nil {
		return Snapshot{}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	s := o.last
	s.Switches, s.LastReason = o.switches, o.reason
	return s
}

// inflightAfter 复算一次拥塞事件之后仍在飞的字节数，与控制器自己的记账公式一致。
func inflightAfter(prior quiccongestion.ByteCount, acked []quiccongestion.AckedPacketInfo, lost []quiccongestion.LostPacketInfo) quiccongestion.ByteCount {
	var removed quiccongestion.ByteCount
	for _, p := range acked {
		removed += p.BytesAcked
	}
	for _, p := range lost {
		removed += p.BytesLost
	}
	if removed >= prior {
		return 0
	}
	return prior - removed
}

// pacingBPS 把 bbr 的 pacing 速率（Bandwidth 为 bit/s）换算成 bytes/s。
func pacingBPS(m bbrMetrics) uint64 {
	return uint64(m.PacingRate()) / uint64(bbr.BytesPerSecond)
}

const (
	lossWindowSlots = 5
	lossWindowSpan  = lossWindowSlots // 窗口秒数，与 brutal 的丢包窗口同形
)

type lossSlot struct {
	second int64
	acked  uint64
	lost   uint64
}

// bbrLossWindow 是 bbr 模式下的 5×1s 丢包窗口。brutal 的同类窗口与 ackRate 补偿绑定，
// 不能共用；这里只服务上报。
type bbrLossWindow struct {
	slots [lossWindowSlots]lossSlot
}

func (w *bbrLossWindow) observe(now monotime.Time, acked, lost int) (float64, uint64) {
	sec := int64(time.Duration(now) / time.Second)
	slot := &w.slots[sec%lossWindowSlots]
	if slot.second != sec {
		*slot = lossSlot{second: sec}
	}
	slot.acked += uint64(acked)
	slot.lost += uint64(lost)
	return w.rate(sec)
}

func (w *bbrLossWindow) rate(nowSec int64) (float64, uint64) {
	minSec := nowSec - lossWindowSpan
	var acked, lost uint64
	for _, slot := range w.slots {
		if slot.second < minSec {
			continue
		}
		acked += slot.acked
		lost += slot.lost
	}
	total := acked + lost
	if total == 0 {
		return 0, 0
	}
	return float64(lost) / float64(total), total
}

// bbrSampler 把 bbr 控制器包一层：bbr 的类型未导出，指标只能在安装侧记录。
type bbrSampler struct {
	quiccongestion.CongestionControlEx
	obs         *observation
	rtt         quiccongestion.RTTStatsProvider
	inflight    quiccongestion.ByteCount
	loss        bbrLossWindow
	lossPct     float64
	lossSamples uint64
}

func newBBRSampler(inner quiccongestion.CongestionControlEx, obs *observation) *bbrSampler {
	return &bbrSampler{CongestionControlEx: inner, obs: obs}
}

func (b *bbrSampler) SetRTTStatsProvider(provider quiccongestion.RTTStatsProvider) {
	b.rtt = provider
	b.CongestionControlEx.SetRTTStatsProvider(provider)
}

func (b *bbrSampler) OnPacketSent(sentTime monotime.Time, bytesInFlight quiccongestion.ByteCount, packetNumber quiccongestion.PacketNumber, bytes quiccongestion.ByteCount, isRetransmittable bool) {
	// fork 的 SentPacket 先把本包计入 bytesInFlight 再回调，入参已经含本包。
	b.inflight = bytesInFlight
	b.CongestionControlEx.OnPacketSent(sentTime, bytesInFlight, packetNumber, bytes, isRetransmittable)
}

func (b *bbrSampler) OnCongestionEventEx(priorInFlight quiccongestion.ByteCount, eventTime monotime.Time, ackedPackets []quiccongestion.AckedPacketInfo, lostPackets []quiccongestion.LostPacketInfo) {
	b.CongestionControlEx.OnCongestionEventEx(priorInFlight, eventTime, ackedPackets, lostPackets)
	b.inflight = inflightAfter(priorInFlight, ackedPackets, lostPackets)
	// 窗口计数每个事件都要记：按采样间隔丢弃会让丢包率少算。
	b.lossPct, b.lossSamples = b.loss.observe(eventTime, len(ackedPackets), len(lostPackets))
	b.obs.storeSampled(eventTime, b.sample)
}

func (b *bbrSampler) sample() Snapshot {
	s := Snapshot{
		Active:    string(ModeBBR),
		Cwnd:      int64(b.GetCongestionWindow()),
		Inflight:  int64(b.inflight),
		SlowStart: b.InSlowStart(),
		LossPct:   b.lossPct,
		Samples:   b.lossSamples,
	}
	if b.rtt != nil {
		s.SRTT, s.MinRTT = b.rtt.SmoothedRTT(), b.rtt.MinRTT()
	}
	if m, ok := b.CongestionControlEx.(bbrMetrics); ok {
		s.EstimateBPS = m.BandwidthEstimateBPS()
		// bbr 的 PacingRate 需要 minRTT；统计未就绪时读它会空指针。
		if b.rtt != nil {
			s.PacingBPS = pacingBPS(m)
		}
	}
	return s
}
