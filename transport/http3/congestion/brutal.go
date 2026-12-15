package congestion

import (
	"time"

	quiccongestion "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"

	"github.com/nange/easyss/v3/transport/http3/congestion/pacer"
)

const (
	brutalSlotCount      = 5
	brutalMinSamples     = 50
	brutalCWNDMultiplier = 2.0
	// cwnd 计算里的 RTT 下限：低 RTT/回环链路直接用 srtt 会把窗口压到很小，
	// 10ms 让窗口至少接近 16*MTU 的量级。
	brutalMinRTT         = 10 * time.Millisecond
	brutalMinCWNDPackets = 16
	brutalMaxCWND        = 64 << 20 // 64 MiB

	// 显式 brutal 用 hysteria 的保守补偿：最大 25%（minAckRate=0.8）；auto 的 Brutal 阶段
	// 退到 0.7（容忍 30% 丢包）：0.6 会把发送推到 1.67×，实测把丢包从 25% 推到 55% 而投递
	// 被瓶颈钉住、只是白白重传；代价是固有丢包超过 30% 的链路少补偿。
	brutalExplicitMinAckRate = 0.8
	brutalAutoMinAckRate     = 0.7
)

type brutalSlot struct {
	timestamp int64
	ackCount  uint64
	lossCount uint64
	// ackBytes 让同一个 5 秒窗口兼作投递吞吐：包数会被 MTU 与 ACK 聚合扭曲，判断"接管
	// 有没有真把吞吐提上去"只能按字节。
	ackBytes uint64
	// sentBytes 与 ackBytes 共用窗口：实际发送速率与 target/ackRate 的比值区分本端超发
	// 与应用受限；后者 delivered 低只反映需求。
	sentBytes uint64
}

// brutalSender 是固定速率拥塞控制：目标速率 / ackRate 作为发送速率，cwnd 按 BDP 的 2 倍
// 计算。基础事件方法保持空实现，统计全部在 OnCongestionEventEx（与 hysteria 一致）。
type brutalSender struct {
	handle          *Handle
	rttStats        quiccongestion.RTTStatsProvider
	maxDatagramSize quiccongestion.ByteCount
	pacer           *pacer.Pacer
	minAckRate      float64
	slots           [brutalSlotCount]brutalSlot
	ackRate         float64
	obs             *observation
	inflight        quiccongestion.ByteCount
}

var _ quiccongestion.CongestionControlEx = (*brutalSender)(nil)

func newBrutalSender(handle *Handle, minAckRate float64, obs *observation) *brutalSender {
	b := &brutalSender{
		handle:          handle,
		maxDatagramSize: quiccongestion.InitialPacketSize,
		minAckRate:      min(max(minAckRate, 0.1), 1.0),
		ackRate:         1,
		obs:             obs,
	}
	b.pacer = pacer.New(b.sendRate)
	return b
}

func (b *brutalSender) sendRate() quiccongestion.ByteCount {
	target := b.handle.TargetBPS()
	if target == 0 {
		return b.maxDatagramSize
	}
	return quiccongestion.ByteCount(float64(target) / b.ackRate)
}

func (b *brutalSender) SetRTTStatsProvider(provider quiccongestion.RTTStatsProvider) {
	b.rttStats = provider
}

func (b *brutalSender) TimeUntilSend(quiccongestion.ByteCount) monotime.Time {
	return b.pacer.TimeUntilSend()
}

func (b *brutalSender) HasPacingBudget(now monotime.Time) bool {
	return b.pacer.Budget(now) >= b.maxDatagramSize
}

func (b *brutalSender) OnPacketSent(sentTime monotime.Time, bytesInFlight quiccongestion.ByteCount, _ quiccongestion.PacketNumber, bytes quiccongestion.ByteCount, _ bool) {
	// fork 的 SentPacket 先把本包计入 bytesInFlight 再回调，入参已经含本包。
	b.inflight = bytesInFlight
	b.pacer.SentPacket(sentTime, bytes)
	currentTimestamp := int64(time.Duration(sentTime) / time.Second)
	slot := currentTimestamp % brutalSlotCount
	if b.slots[slot].timestamp == currentTimestamp {
		b.slots[slot].sentBytes += uint64(bytes)
	} else {
		b.slots[slot] = brutalSlot{timestamp: currentTimestamp, sentBytes: uint64(bytes)}
	}
}

func (b *brutalSender) CanSend(bytesInFlight quiccongestion.ByteCount) bool {
	return bytesInFlight <= b.GetCongestionWindow()
}

func (b *brutalSender) MaybeExitSlowStart() {}

func (b *brutalSender) OnPacketAcked(quiccongestion.PacketNumber, quiccongestion.ByteCount, quiccongestion.ByteCount, monotime.Time) {
}

func (b *brutalSender) OnCongestionEvent(quiccongestion.PacketNumber, quiccongestion.ByteCount, quiccongestion.ByteCount) {
}

func (b *brutalSender) OnRetransmissionTimeout(bool) {}

func (b *brutalSender) SetMaxDatagramSize(size quiccongestion.ByteCount) {
	if size <= 0 {
		return
	}
	b.maxDatagramSize = size
	b.pacer.SetMaxDatagramSize(size)
}

func (b *brutalSender) InSlowStart() bool { return false }
func (b *brutalSender) InRecovery() bool  { return false }

func (b *brutalSender) GetCongestionWindow() quiccongestion.ByteCount {
	target := b.handle.TargetBPS()
	if target == 0 {
		return b.maxDatagramSize
	}
	rtt := brutalMinRTT
	if b.rttStats != nil {
		if srtt := b.rttStats.SmoothedRTT(); srtt > rtt {
			rtt = srtt
		}
	}
	raw := float64(target) * rtt.Seconds() * brutalCWNDMultiplier / b.ackRate
	minCWND := quiccongestion.ByteCount(brutalMinCWNDPackets) * b.maxDatagramSize
	if raw <= float64(minCWND) {
		return minCWND
	}
	if raw >= float64(brutalMaxCWND) {
		return quiccongestion.ByteCount(brutalMaxCWND)
	}
	return quiccongestion.ByteCount(raw)
}

func (b *brutalSender) OnCongestionEventEx(priorInFlight quiccongestion.ByteCount, eventTime monotime.Time, ackedPackets []quiccongestion.AckedPacketInfo, lostPackets []quiccongestion.LostPacketInfo) {
	currentTimestamp := int64(time.Duration(eventTime) / time.Second)
	var ackedBytes uint64
	for _, p := range ackedPackets {
		ackedBytes += uint64(p.BytesAcked)
	}
	slot := currentTimestamp % brutalSlotCount
	if b.slots[slot].timestamp == currentTimestamp {
		b.slots[slot].ackCount += uint64(len(ackedPackets))
		b.slots[slot].lossCount += uint64(len(lostPackets))
		b.slots[slot].ackBytes += ackedBytes
	} else {
		b.slots[slot] = brutalSlot{
			timestamp: currentTimestamp,
			ackCount:  uint64(len(ackedPackets)),
			lossCount: uint64(len(lostPackets)),
			ackBytes:  ackedBytes,
		}
	}
	b.updateAckRate(currentTimestamp)
	b.inflight = inflightAfter(priorInFlight, ackedPackets, lostPackets)
	b.obs.storeSampled(eventTime, b.sample)
}

// sample 把当前状态压成快照；丢包率与 ackRate 补偿使用同一个 5 秒槽位。
func (b *brutalSender) sample() Snapshot {
	s := Snapshot{
		Active:   string(ModeBrutal),
		Cwnd:     int64(b.GetCongestionWindow()),
		Inflight: int64(b.inflight),
	}
	if b.rttStats != nil {
		s.SRTT, s.MinRTT = b.rttStats.SmoothedRTT(), b.rttStats.MinRTT()
	}
	w := b.windowStats(monotime.Now())
	s.LossPct, s.Samples, s.DeliveredBPS = w.lossRate(), w.samples(), w.deliveredBPS()
	return s
}

func (b *brutalSender) updateAckRate(currentTimestamp int64) {
	w := b.windowAt(currentTimestamp)
	if w.samples() < brutalMinSamples {
		b.ackRate = 1
		return
	}
	rate := float64(w.acks) / float64(w.samples())
	if rate < b.minAckRate {
		rate = b.minAckRate
	}
	b.ackRate = rate
}

// windowSample 是一次 5 秒窗口读数：丢包率与样本包数供切换判定，ackBytes/sentBytes 按
// span（有样本的秒数，不是首尾跨度）给出投递与发送速率。按首尾算会把样本间与末尾的空秒
// 摊进分母，低速率流量的读数会被按流量形状低估 2~5 倍。
type windowSample struct {
	acks, losses uint64
	ackBytes     uint64
	sentBytes    uint64
	span         int64
}

func (w windowSample) samples() uint64 { return w.acks + w.losses }

func (w windowSample) lossRate() float64 {
	if total := w.samples(); total > 0 {
		return float64(w.losses) / float64(total)
	}
	return 0
}

func (w windowSample) deliveredBPS() uint64 {
	if w.span <= 0 {
		return 0
	}
	return w.ackBytes / uint64(w.span)
}

func (w windowSample) sentBPS() uint64 {
	if w.span <= 0 {
		return 0
	}
	return w.sentBytes / uint64(w.span)
}

// windowStats 返回当前 5 秒窗口的丢包与字节统计，供 auto 的切换判定与 /stats 观察使用。
func (b *brutalSender) windowStats(now monotime.Time) windowSample {
	return b.windowAt(int64(time.Duration(now) / time.Second))
}

func (b *brutalSender) windowAt(currentTimestamp int64) windowSample {
	minTimestamp := currentTimestamp - brutalSlotCount
	var w windowSample
	for _, info := range b.slots {
		// 空槽既不出样本，也不该进吞吐的分母。
		if info.timestamp < minTimestamp || info.ackCount+info.lossCount == 0 {
			continue
		}
		w.acks += info.ackCount
		w.losses += info.lossCount
		w.ackBytes += info.ackBytes
		w.sentBytes += info.sentBytes
		w.span++
	}
	return w
}
