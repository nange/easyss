package congestion

import (
	"time"

	quiccongestion "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"

	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/transport/http3/congestion/bbr"
)

type autoMode uint8

const (
	autoModeBBR autoMode = iota
	autoModeBrutal
)

func (m autoMode) String() string {
	if m == autoModeBrutal {
		return "brutal"
	}
	return "bbr"
}

const (
	autoUpgradeMinSamples = 100
	autoUpgradeLoss       = 0.04
	autoUpgradeMaxLoss    = 0.45
	autoUpgradeHold       = 2 * time.Second

	autoCongestionLoss = 0.45
	autoCongestionHold = 3 * time.Second

	autoRecoverLoss = 0.015
	autoRecoverHold = 10 * time.Second

	autoIdleSamples = brutalMinSamples
	autoIdleLoss    = 0.04
	autoIdleHold    = 15 * time.Second

	autoCooldown = 12 * time.Second

	autoRTTHighFactor       = 1.35
	autoRTTHighMargin       = 25 * time.Millisecond
	autoRTTCongestionFactor = 1.80
	autoRTTCongestionMargin = 60 * time.Millisecond
)

// autoSender 同时维护 BBR 与 Brutal：两者接收全部事件，只有活跃者决定窗口与 pacing。
// 切换只看“丢包 + RTT 是否膨胀”，避免用 BBR 的保守带宽估计把随机丢包误判成拥塞。
type autoSender struct {
	bbr      quiccongestion.CongestionControlEx
	brutal   *brutalSender
	handle   *Handle
	rttStats quiccongestion.RTTStatsProvider
	mode     autoMode

	upgradeSince    monotime.Time
	congestionSince monotime.Time
	recoverSince    monotime.Time
	idleSince       monotime.Time
	lastSwitch      monotime.Time
}

var _ quiccongestion.CongestionControlEx = (*autoSender)(nil)

func newAutoSender(handle *Handle) *autoSender {
	return &autoSender{
		bbr:    bbr.NewBbrSender(bbr.DefaultClock{}, quiccongestion.InitialPacketSize, bbr.ProfileStandard),
		brutal: newBrutalSender(handle, brutalAutoMinAckRate),
		handle: handle,
	}
}

func (a *autoSender) currentMode() autoMode { return a.mode }

func (a *autoSender) active() quiccongestion.CongestionControl {
	if a.mode == autoModeBrutal {
		return a.brutal
	}
	return a.bbr
}

func (a *autoSender) SetRTTStatsProvider(provider quiccongestion.RTTStatsProvider) {
	a.rttStats = provider
	a.bbr.SetRTTStatsProvider(provider)
	a.brutal.SetRTTStatsProvider(provider)
}

func (a *autoSender) TimeUntilSend(bytesInFlight quiccongestion.ByteCount) monotime.Time {
	return a.active().TimeUntilSend(bytesInFlight)
}

func (a *autoSender) HasPacingBudget(now monotime.Time) bool {
	return a.active().HasPacingBudget(now)
}

func (a *autoSender) OnPacketSent(sentTime monotime.Time, bytesInFlight quiccongestion.ByteCount, packetNumber quiccongestion.PacketNumber, bytes quiccongestion.ByteCount, isRetransmittable bool) {
	a.bbr.OnPacketSent(sentTime, bytesInFlight, packetNumber, bytes, isRetransmittable)
	a.brutal.OnPacketSent(sentTime, bytesInFlight, packetNumber, bytes, isRetransmittable)
}

func (a *autoSender) CanSend(bytesInFlight quiccongestion.ByteCount) bool {
	return a.active().CanSend(bytesInFlight)
}

func (a *autoSender) MaybeExitSlowStart() {
	a.bbr.MaybeExitSlowStart()
	a.brutal.MaybeExitSlowStart()
}

func (a *autoSender) OnPacketAcked(number quiccongestion.PacketNumber, ackedBytes, priorInFlight quiccongestion.ByteCount, eventTime monotime.Time) {
	a.bbr.OnPacketAcked(number, ackedBytes, priorInFlight, eventTime)
	a.brutal.OnPacketAcked(number, ackedBytes, priorInFlight, eventTime)
}

func (a *autoSender) OnCongestionEvent(number quiccongestion.PacketNumber, lostBytes, priorInFlight quiccongestion.ByteCount) {
	a.bbr.OnCongestionEvent(number, lostBytes, priorInFlight)
	a.brutal.OnCongestionEvent(number, lostBytes, priorInFlight)
}

func (a *autoSender) OnRetransmissionTimeout(packetsRetransmitted bool) {
	a.bbr.OnRetransmissionTimeout(packetsRetransmitted)
	a.brutal.OnRetransmissionTimeout(packetsRetransmitted)
}

func (a *autoSender) SetMaxDatagramSize(size quiccongestion.ByteCount) {
	a.bbr.SetMaxDatagramSize(size)
	a.brutal.SetMaxDatagramSize(size)
}

func (a *autoSender) InSlowStart() bool { return a.active().InSlowStart() }
func (a *autoSender) InRecovery() bool  { return a.active().InRecovery() }

func (a *autoSender) GetCongestionWindow() quiccongestion.ByteCount {
	return a.active().GetCongestionWindow()
}

func (a *autoSender) OnCongestionEventEx(priorInFlight quiccongestion.ByteCount, eventTime monotime.Time, ackedPackets []quiccongestion.AckedPacketInfo, lostPackets []quiccongestion.LostPacketInfo) {
	a.bbr.OnCongestionEventEx(priorInFlight, eventTime, ackedPackets, lostPackets)
	a.brutal.OnCongestionEventEx(priorInFlight, eventTime, ackedPackets, lostPackets)
	a.evaluate(eventTime)
}

func (a *autoSender) evaluate(now monotime.Time) {
	if a.handle == nil {
		return
	}
	if a.mode == autoModeBBR && a.handle.TargetBPS() == 0 {
		return
	}
	if !a.lastSwitch.IsZero() && now.Sub(a.lastSwitch) < autoCooldown {
		return
	}
	lossRate, samples := a.brutal.lossStats(now)
	switch a.mode {
	case autoModeBBR:
		randomLoss := samples >= autoUpgradeMinSamples &&
			lossRate > autoUpgradeLoss &&
			lossRate <= autoUpgradeMaxLoss &&
			!a.rttBloated(autoRTTHighFactor, autoRTTHighMargin)
		if !randomLoss {
			a.upgradeSince = 0
			return
		}
		if a.upgradeSince.IsZero() {
			a.upgradeSince = now
		}
		if now.Sub(a.upgradeSince) >= autoUpgradeHold {
			a.switchMode(now, autoModeBrutal, "random_loss", lossRate, samples)
		}
	case autoModeBrutal:
		congested := (samples >= brutalMinSamples && lossRate > autoCongestionLoss) ||
			a.rttBloated(autoRTTCongestionFactor, autoRTTCongestionMargin)
		if congested {
			// 拥塞期间低丢包/空闲计时器不成立，清掉旧值，避免拥塞解除后立刻误判"链路恢复"。
			a.recoverSince = 0
			a.idleSince = 0
			if a.congestionSince.IsZero() {
				a.congestionSince = now
			}
			if now.Sub(a.congestionSince) >= autoCongestionHold {
				a.switchMode(now, autoModeBBR, "congestion", lossRate, samples)
			}
			return
		}
		a.congestionSince = 0

		if samples >= brutalMinSamples && lossRate < autoRecoverLoss {
			if a.recoverSince.IsZero() {
				a.recoverSince = now
			}
			if now.Sub(a.recoverSince) >= autoRecoverHold {
				a.switchMode(now, autoModeBBR, "link_clear", lossRate, samples)
			}
			return
		}
		a.recoverSince = 0

		if samples < autoIdleSamples && lossRate <= autoIdleLoss {
			if a.idleSince.IsZero() {
				a.idleSince = now
			}
			if now.Sub(a.idleSince) >= autoIdleHold {
				a.switchMode(now, autoModeBBR, "idle", lossRate, samples)
			}
			return
		}
		a.idleSince = 0
	}
}

func (a *autoSender) rttBloated(factor float64, margin time.Duration) bool {
	if a.rttStats == nil {
		return false
	}
	minRTT := a.rttStats.MinRTT()
	if minRTT <= 0 {
		return false
	}
	threshold := time.Duration(float64(minRTT)*factor) + margin
	return a.rttStats.SmoothedRTT() > threshold
}

func (a *autoSender) switchMode(now monotime.Time, to autoMode, reason string, lossRate float64, samples uint64) {
	if a.mode == to {
		return
	}
	from := a.mode
	a.mode = to
	a.lastSwitch = now
	a.upgradeSince = 0
	a.congestionSince = 0
	a.recoverSince = 0
	a.idleSince = 0

	var srtt, minRTT time.Duration
	if a.rttStats != nil {
		srtt = a.rttStats.SmoothedRTT()
		minRTT = a.rttStats.MinRTT()
	}
	log.Info("[TRANSPORT] h3 congestion switched",
		"from", from.String(),
		"to", to.String(),
		"reason", reason,
		"loss_pct", lossRate*100,
		"samples", samples,
		"srtt_ms", srtt.Milliseconds(),
		"min_rtt_ms", minRTT.Milliseconds(),
	)
}
