package pacer

import (
	"time"

	quiccongestion "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

const (
	maxBurstPackets               = 10
	maxBurstPacingDelayMultiplier = 4
)

// Pacer 是 Brutal 与 BBR 共用的令牌桶发送节奏器。
type Pacer struct {
	budgetAtLastSent quiccongestion.ByteCount
	maxDatagramSize  quiccongestion.ByteCount
	lastSentTime     monotime.Time
	getBandwidth     func() quiccongestion.ByteCount
}

func New(getBandwidth func() quiccongestion.ByteCount) *Pacer {
	return &Pacer{
		budgetAtLastSent: maxBurstPackets * quiccongestion.InitialPacketSize,
		maxDatagramSize:  quiccongestion.InitialPacketSize,
		getBandwidth:     getBandwidth,
	}
}

func (p *Pacer) SentPacket(sendTime monotime.Time, size quiccongestion.ByteCount) {
	budget := p.Budget(sendTime)
	if size > budget {
		p.budgetAtLastSent = 0
	} else {
		p.budgetAtLastSent = budget - size
	}
	p.lastSentTime = sendTime
}

func (p *Pacer) Budget(now monotime.Time) quiccongestion.ByteCount {
	if p.lastSentTime.IsZero() {
		return p.maxBurstSize()
	}
	bw := p.getBandwidth()
	maxBurst := p.maxBurstSize()
	if p.budgetAtLastSent >= maxBurst {
		return maxBurst
	}
	idle := now.Sub(p.lastSentTime)
	if idle <= 0 || bw <= 0 {
		return max(p.budgetAtLastSent, 0)
	}
	// 先按整秒累计，避免 bw × 纳秒的 int64 乘法回绕；空闲超过填满突发所需时长
	// 后直接饱和，长空闲不会把预算算成 0。
	if int64(idle/time.Second) > int64(maxBurst)/int64(bw) {
		return maxBurst
	}
	budget := p.budgetAtLastSent + bw*quiccongestion.ByteCount(idle/time.Second) + bw*quiccongestion.ByteCount(idle%time.Second)/1_000_000_000
	return min(maxBurst, max(budget, 0))
}

func (p *Pacer) maxBurstSize() quiccongestion.ByteCount {
	return max(
		quiccongestion.ByteCount((maxBurstPacingDelayMultiplier*quiccongestion.MinPacingDelay).Nanoseconds())*p.getBandwidth()/1_000_000_000,
		maxBurstPackets*p.maxDatagramSize,
	)
}

// TimeUntilSend 返回下一次可发送的时间；零值表示立即可发。
func (p *Pacer) TimeUntilSend() monotime.Time {
	if p.budgetAtLastSent >= p.maxDatagramSize {
		return 0
	}
	diff := 1_000_000_000 * uint64(p.maxDatagramSize-p.budgetAtLastSent)
	bw := uint64(p.getBandwidth())
	if bw == 0 {
		return 0
	}
	d := diff / bw
	if diff%bw > 0 {
		d++
	}
	return p.lastSentTime.Add(max(quiccongestion.MinPacingDelay, time.Duration(d)*time.Nanosecond))
}

func (p *Pacer) SetMaxDatagramSize(size quiccongestion.ByteCount) {
	p.maxDatagramSize = size
}
