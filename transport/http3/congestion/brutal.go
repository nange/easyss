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
	// 用 windhop 的 40% 上限（minAckRate=0.6），且 auto 会在 RTT 膨胀/高丢包时回退 BBR。
	brutalExplicitMinAckRate = 0.8
	brutalAutoMinAckRate     = 0.6
)

type brutalSlot struct {
	timestamp int64
	ackCount  uint64
	lossCount uint64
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
	slot := currentTimestamp % brutalSlotCount
	if b.slots[slot].timestamp == currentTimestamp {
		b.slots[slot].ackCount += uint64(len(ackedPackets))
		b.slots[slot].lossCount += uint64(len(lostPackets))
	} else {
		b.slots[slot] = brutalSlot{
			timestamp: currentTimestamp,
			ackCount:  uint64(len(ackedPackets)),
			lossCount: uint64(len(lostPackets)),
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
	s.LossPct, s.Samples = b.lossStats(monotime.Now())
	return s
}

func (b *brutalSender) updateAckRate(currentTimestamp int64) {
	ackCount, lossCount := b.windowCounts(currentTimestamp)
	if ackCount+lossCount < brutalMinSamples {
		b.ackRate = 1
		return
	}
	rate := float64(ackCount) / float64(ackCount+lossCount)
	if rate < b.minAckRate {
		rate = b.minAckRate
	}
	b.ackRate = rate
}

// lossStats 返回 5 秒窗口内的原始丢包率与样本数，供 auto 的切换判定使用。
func (b *brutalSender) lossStats(now monotime.Time) (float64, uint64) {
	currentTimestamp := int64(time.Duration(now) / time.Second)
	ackCount, lossCount := b.windowCounts(currentTimestamp)
	total := ackCount + lossCount
	if total == 0 {
		return 0, 0
	}
	return float64(lossCount) / float64(total), total
}

func (b *brutalSender) windowCounts(currentTimestamp int64) (uint64, uint64) {
	minTimestamp := currentTimestamp - brutalSlotCount
	var ackCount, lossCount uint64
	for _, info := range b.slots {
		if info.timestamp < minTimestamp {
			continue
		}
		ackCount += info.ackCount
		lossCount += info.lossCount
	}
	return ackCount, lossCount
}
