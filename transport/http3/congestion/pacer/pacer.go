package pacer

import (
	"math"
	"math/bits"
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
	// 余数项同样不能直接 bw*ns：bw 到 ~9.2GB/s 时就会回绕。128 位乘除避免它，
	// 整秒项已由上面的 maxBurst/bw 守卫保证不超过 maxBurst。
	rem := quiccongestion.ByteCount(idle % time.Second)
	var remBudget quiccongestion.ByteCount
	if rem > 0 {
		remBudget = quiccongestion.ByteCount(mulDivBillion(uint64(bw), uint64(rem)))
	}
	budget := p.budgetAtLastSent + bw*quiccongestion.ByteCount(idle/time.Second) + remBudget
	return min(maxBurst, max(budget, 0))
}

// mulDivBillion 计算 v*n/1e9 的 floor，用 128 位中间值避免 v*n 的 int64 回绕。
// 调用点的 n 只取最大突发时延纳秒（4e6）或不足一秒的余数（<1e9），hi < 1e9 恒成立。
func mulDivBillion(v, n uint64) uint64 {
	hi, lo := bits.Mul64(v, n)
	if hi >= 1_000_000_000 {
		return math.MaxInt64
	}
	q, _ := bits.Div64(hi, lo, 1_000_000_000)
	return q
}

func (p *Pacer) maxBurstSize() quiccongestion.ByteCount {
	bw := p.getBandwidth()
	burst := quiccongestion.ByteCount(0)
	if bw > 0 {
		burstNS := uint64((maxBurstPacingDelayMultiplier * quiccongestion.MinPacingDelay).Nanoseconds())
		burst = quiccongestion.ByteCount(mulDivBillion(uint64(bw), burstNS))
	}
	return max(
		burst,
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
