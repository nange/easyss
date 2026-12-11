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
	budget := p.budgetAtLastSent + p.getBandwidth()*quiccongestion.ByteCount(now.Sub(p.lastSentTime).Nanoseconds())/1_000_000_000
	if budget < 0 {
		budget = 1<<62 - 1
	}
	return min(p.maxBurstSize(), budget)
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
