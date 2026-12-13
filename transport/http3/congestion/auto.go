package congestion

import (
	"time"

	quiccongestion "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/stats"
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

// auto 的切换原因：既是 /stats 的 last_reason，也是退避判定的依据，不要用裸字符串比较。
const (
	autoReasonRandomLoss          = "random_loss"
	autoReasonTargetAboveMeasured = "target_above_measured"
	autoReasonStarvedLoss         = "starved_loss"
	autoReasonCongestion          = "congestion"
	autoReasonTargetBelowMeasured = "target_below_measured"
	autoReasonLinkClear           = "link_clear"
	autoReasonIdle                = "idle"
)

const (
	autoUpgradeMinSamples = 100
	autoUpgradeLoss       = 0.07 // 5% 丢包是常态；7% 起就考虑固定速率
	autoUpgradeMaxLoss    = 0.45
	autoUpgradeHold       = 1500 * time.Millisecond
	// 进入 Brutal 前要求目标落在 BBR 实测能力的 80%~125% 内：低于下界会把连接
	// 钉在低速率上，高于上界（如默认 30 Mbps 配到 10 Mbps 链路）会在丢包时超发；
	// 估计为 0 时不拦截。
	autoUpgradeTargetRatio    = 0.8
	autoUpgradeMaxTargetRatio = 1.25

	autoCongestionLoss = 0.45
	autoCongestionHold = 3 * time.Second

	// 5% 丢包视为"链路恢复"：升级阈值 7% 与退出阈值 5% 之间留出迟滞，避免抖动。
	autoRecoverLoss = 0.05
	autoRecoverHold = 10 * time.Second

	// 已在 Brutal 时，本端目标配得远低于实测能力并持续 10s 就回 BBR；对端声明的
	// x-es-rx 更小时属于协商结果，不触发该回退。
	autoTargetLowRatio = 0.5
	autoTargetLowHold  = 10 * time.Second

	autoIdleSamples = brutalMinSamples
	// idle 分支只看少于 brutalMinSamples 个样本的窗口，丢包率粒度粗；4% 比 recover
	// 的 5% 更严，避免稀疏流量把量化噪声当成链路已恢复。
	autoIdleLoss = 0.04
	autoIdleHold = 15 * time.Second

	// BBR 被空闲/小流量压塌后实测远低于目标，而干净链路上没有丢包可等；此时用固定
	// 速率接管：目标 ≥ 实测 2.5 倍才接管，有效目标先压到实测 1.5 倍、每 2s 无丢包
	// 翻倍到配置目标。入口不看 RTT：估算失真时它不再是可靠信号。
	autoStarvedRatio    = 2.5
	autoStarvedLoss     = 0.02
	autoStarvedHold     = 2 * time.Second
	autoStarvedCapRatio = 1.5
	autoStarvedGrowHold = 2 * time.Second
	// 接管失败（拥塞退出或接管期持续丢包）后长时间不再重试：慢链路上"目标高于链路"
	// 与"估算被压塌"形态相同，不退避就会每十几秒超发一次。
	autoStarvedRetryBackoff = 2 * time.Minute
	autoStarvedFailLoss     = 0.10
	autoStarvedFailHold     = 3 * time.Second

	autoCooldown = 12 * time.Second

	autoRTTHighFactor       = 1.35
	autoRTTHighMargin       = 25 * time.Millisecond
	autoRTTCongestionFactor = 1.80
	autoRTTCongestionMargin = 60 * time.Millisecond
)

// autoSender 同时维护 BBR 与 Brutal：两者接收全部事件，只有活跃者决定窗口与 pacing。
// 切换看“丢包 + RTT 是否膨胀”，并用 BBR 实测带宽约束 Brutal 目标，避免目标远低于链路
// 能力时把连接钉在低速率上。
type autoSender struct {
	bbr         quiccongestion.CongestionControlEx
	bbrEstimate func() uint64
	brutal      *brutalSender
	handle      *Handle
	rttStats    quiccongestion.RTTStatsProvider
	mode        autoMode
	obs         *observation
	inflight    quiccongestion.ByteCount

	upgradeSince     monotime.Time
	congestionSince  monotime.Time
	recoverSince     monotime.Time
	lowTargetSince   monotime.Time
	idleSince        monotime.Time
	starvedSince     monotime.Time
	starvedCapSince  monotime.Time
	starvedLossSince monotime.Time
	starvedRetryAt   monotime.Time
	// starvedEntry 表示当前 Brutal 是通过"目标远高于实测"接管进来的：这类接管要粘到
	// BBR 的估计恢复为止，否则 link_clear 会在 20s 后把连接送回低速率 BBR，形成锯齿。
	starvedEntry bool
	lastSwitch   monotime.Time
}

var _ quiccongestion.CongestionControlEx = (*autoSender)(nil)

func newAutoSender(handle *Handle, obs *observation) *autoSender {
	b := bbr.NewBbrSender(bbr.DefaultClock{}, quiccongestion.InitialPacketSize, bbr.ProfileStandard)
	return &autoSender{
		bbr:         b,
		bbrEstimate: b.BandwidthEstimateBPS,
		brutal:      newBrutalSender(handle, brutalAutoMinAckRate, nil),
		handle:      handle,
		obs:         obs,
	}
}

func (a *autoSender) currentMode() autoMode { return a.mode }

// estimateBPS 返回 BBR 当前估计的可用带宽（bytes/s）；测试可替换 bbrEstimate。
func (a *autoSender) estimateBPS() uint64 {
	if a.bbrEstimate == nil {
		return 0
	}
	return a.bbrEstimate()
}

// targetAtLeast 表示当前 Brutal 目标不小于 BBR 估计的 fraction。估计为 0 时不拦截。
func (a *autoSender) targetAtLeast(fraction float64) bool {
	estimate := a.estimateBPS()
	if estimate == 0 {
		return true
	}
	return float64(a.handle.TargetBPS()) >= float64(estimate)*fraction
}

// targetBelow 表示当前 Brutal 目标低于 BBR 估计的 fraction；仅在目标由本端上限决定时
// 才视为异常，对端声明更小时属于协商结果。估计为 0 时恒为 false。
func (a *autoSender) targetBelow(fraction float64) bool {
	if !a.handle.LocalBinds() {
		return false
	}
	estimate := a.estimateBPS()
	if estimate == 0 {
		return false
	}
	return float64(a.handle.TargetBPS()) < float64(estimate)*fraction
}

// targetAtMost 表示当前目标不高于 BBR 估计的 fraction；估计为 0 时不拦截。
func (a *autoSender) targetAtMost(fraction float64) bool {
	estimate := a.estimateBPS()
	if estimate == 0 {
		return true
	}
	return float64(a.handle.TargetBPS()) <= float64(estimate)*fraction
}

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
	// fork 的 SentPacket 先把本包计入 bytesInFlight 再回调，入参已经含本包。
	a.inflight = bytesInFlight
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
	a.inflight = inflightAfter(priorInFlight, ackedPackets, lostPackets)
	a.evaluate(eventTime)
	a.obs.storeSampled(eventTime, a.sample)
}

func (a *autoSender) evaluate(now monotime.Time) {
	lossRate, samples := a.brutal.lossStats(now)
	// 探索上限的抬升不受切换冷却约束：它只改变 brutal 的目标，不改变算法。
	if a.mode == autoModeBrutal {
		a.growStarvedCap(now, lossRate, samples)
		// 失败判定不受切换冷却约束：饥饿接管是 0 丢包进来的，接管后立刻出现丢包就是
		// 强信号；拖过 12s 冷却等于按 1.5× 链路速率超发十几秒。
		if a.evaluateStarvedFailure(now, lossRate, samples) {
			return
		}
	}
	if !a.lastSwitch.IsZero() && now.Sub(a.lastSwitch) < autoCooldown {
		return
	}
	switch a.mode {
	case autoModeBBR:
		// 无丢包但目标远高于实测：BBR 的带宽估计已被空闲/小流量压塌，而链路上没有
		// 丢包信号可等（干净链路上的 auto 因此等价于坏掉的 BBR）。用固定速率接管。
		if samples >= autoUpgradeMinSamples &&
			lossRate <= autoStarvedLoss &&
			a.targetAtLeast(autoStarvedRatio) &&
			a.starvedRetryAllowed(now) {
			if a.starvedSince.IsZero() {
				a.starvedSince = now
			}
			if now.Sub(a.starvedSince) >= autoStarvedHold {
				a.startStarvedEscalation(now, lossRate, samples)
			}
			return
		}
		a.starvedSince = 0

		randomLoss := samples >= autoUpgradeMinSamples &&
			lossRate > autoUpgradeLoss &&
			lossRate <= autoUpgradeMaxLoss &&
			!a.rttBloated(autoRTTHighFactor, autoRTTHighMargin) &&
			a.targetAtLeast(autoUpgradeTargetRatio) &&
			a.targetAtMost(autoUpgradeMaxTargetRatio)
		if !randomLoss {
			a.upgradeSince = 0
			return
		}
		if a.upgradeSince.IsZero() {
			a.upgradeSince = now
		}
		if now.Sub(a.upgradeSince) >= autoUpgradeHold {
			a.switchMode(now, autoModeBrutal, autoReasonRandomLoss, lossRate, samples)
		}
	case autoModeBrutal:
		congested := (samples >= brutalMinSamples && lossRate > autoCongestionLoss) ||
			a.rttBloated(autoRTTCongestionFactor, autoRTTCongestionMargin)
		if congested {
			// 拥塞期间低丢包/空闲计时器不成立，清掉旧值，避免拥塞解除后立刻误判"链路恢复"。
			a.recoverSince = 0
			a.lowTargetSince = 0
			a.idleSince = 0
			if a.congestionSince.IsZero() {
				a.congestionSince = now
			}
			if now.Sub(a.congestionSince) >= autoCongestionHold {
				a.switchMode(now, autoModeBBR, autoReasonCongestion, lossRate, samples)
			}
			return
		}
		a.congestionSince = 0

		if a.targetBelow(autoTargetLowRatio) {
			if a.lowTargetSince.IsZero() {
				a.lowTargetSince = now
			}
			if now.Sub(a.lowTargetSince) >= autoTargetLowHold {
				a.switchMode(now, autoModeBBR, autoReasonTargetBelowMeasured, lossRate, samples)
			}
			return
		}
		a.lowTargetSince = 0

		if samples >= brutalMinSamples && lossRate <= autoRecoverLoss {
			if a.starvedEntry && !a.estimateRecovered() {
				// BBR 的估计还没回来：回切只会低速率跑十几秒再被接管回去。
				a.recoverSince = 0
				return
			}
			if a.recoverSince.IsZero() {
				a.recoverSince = now
			}
			if now.Sub(a.recoverSince) >= autoRecoverHold {
				a.switchMode(now, autoModeBBR, autoReasonLinkClear, lossRate, samples)
			}
			return
		}
		a.recoverSince = 0

		if samples < autoIdleSamples && lossRate <= autoIdleLoss {
			if a.idleSince.IsZero() {
				a.idleSince = now
			}
			if now.Sub(a.idleSince) >= autoIdleHold {
				a.switchMode(now, autoModeBBR, autoReasonIdle, lossRate, samples)
			}
			return
		}
		a.idleSince = 0
	}
}

// startStarvedEscalation 让固定速率接管一个"无丢包但实测远低于目标"的连接：有效目标从
// 实测带宽的 autoStarvedCapRatio 倍起步，之后由 growStarvedCap 逐级抬到配置目标。
func (a *autoSender) startStarvedEscalation(now monotime.Time, lossRate float64, samples uint64) {
	a.handle.SetCapBPS(a.starvedStartCap())
	a.switchMode(now, autoModeBrutal, autoReasonTargetAboveMeasured, lossRate, samples)
	a.starvedCapSince = now
	a.starvedEntry = true
}

// evaluateStarvedFailure 在饥饿接管期间检查是否该提前交回 BBR：接管期持续丢包说明
// 链路吃不下这个固定速率。返回 true 表示已经切回。
func (a *autoSender) evaluateStarvedFailure(now monotime.Time, lossRate float64, samples uint64) bool {
	if !a.starvedEntry || samples < brutalMinSamples || lossRate <= autoStarvedFailLoss {
		a.starvedLossSince = 0
		return false
	}
	if a.starvedLossSince.IsZero() {
		a.starvedLossSince = now
		return false
	}
	if now.Sub(a.starvedLossSince) < autoStarvedFailHold {
		return false
	}
	a.switchMode(now, autoModeBBR, autoReasonStarvedLoss, lossRate, samples)
	return true
}

// estimateRecovered 表示 BBR 的实测带宽已回到不会再触发饥饿接管（目标/2.5）的水平。
func (a *autoSender) estimateRecovered() bool {
	raw := a.handle.RawTargetBPS()
	if raw == 0 {
		return true
	}
	return float64(a.estimateBPS()) >= float64(raw)/autoStarvedRatio
}

// starvedStartCap 返回探索起点：实测带宽的 1.5 倍；估计为 0 时从对端下限起步，保证 cap
// 不为 0（0 在 Handle 里表示不限制）。
func (a *autoSender) starvedStartCap() uint64 {
	base := max(a.estimateBPS(), uint64(MinPeerBPS))
	return uint64(float64(base) * autoStarvedCapRatio)
}

// starvedRetryAllowed 在接管失败后的退避期内拒绝重试。
func (a *autoSender) starvedRetryAllowed(now monotime.Time) bool {
	return a.starvedRetryAt.IsZero() || now.Sub(a.starvedRetryAt) >= 0
}

// growStarvedCap 在固定速率下无丢包时把探索上限翻倍，直到配置目标。只看丢包不看 RTT：
// 真瓶颈会先表现为丢包，而代理链路上的 RTT 基线本身就不稳（ACK 聚合、源站队列）。
// 有丢包只重置计时，不降低上限：降速由拥塞退出负责。
func (a *autoSender) growStarvedCap(now monotime.Time, lossRate float64, samples uint64) {
	cur := a.handle.CapBPS()
	if cur == 0 {
		return
	}
	if samples < brutalMinSamples || lossRate > autoStarvedLoss {
		a.starvedCapSince = now
		return
	}
	if a.starvedCapSince.IsZero() {
		a.starvedCapSince = now
		return
	}
	if now.Sub(a.starvedCapSince) < autoStarvedGrowHold {
		return
	}
	raw := a.handle.RawTargetBPS()
	next := raw
	if cur < raw/2 {
		next = cur * 2
	}
	a.handle.SetCapBPS(next)
	a.starvedCapSince = now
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
	// 饥饿接管失败（拥塞或接管期持续丢包）要记住，避免在慢链路上周期性重复超发。
	if a.starvedEntry && from == autoModeBrutal && (reason == autoReasonCongestion || reason == autoReasonStarvedLoss) {
		a.starvedRetryAt = now.Add(autoStarvedRetryBackoff)
	}
	a.mode = to
	a.lastSwitch = now
	a.obs.recordSwitch(reason)
	// 立刻刷新一次：否则在下一个 ACK 之前，/stats 会继续显示旧的活跃算法。
	a.obs.store(a.sample())
	if to == autoModeBrutal {
		stats.RecordH3CCSwitchToBrutal()
	} else {
		stats.RecordH3CCSwitchToBBR()
	}
	a.upgradeSince = 0
	a.congestionSince = 0
	a.recoverSince = 0
	a.lowTargetSince = 0
	a.idleSince = 0
	a.starvedSince = 0
	a.starvedCapSince = 0
	a.starvedLossSince = 0
	a.starvedEntry = false
	if to == autoModeBBR {
		// 回到 BBR 必须撤掉探索上限，否则 BBR 的估算会被自己设的上限压住。
		a.handle.SetCapBPS(0)
	}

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
		"target_mbps", config.BPSToMbps(a.handle.TargetBPS()),
		"cap_mbps", config.BPSToMbps(a.handle.CapBPS()),
		"estimate_mbps", config.BPSToMbps(a.estimateBPS()),
		"cwnd_kb", a.active().GetCongestionWindow()>>10,
	)
}

// sample 把当前状态压成快照。窗口内的丢包率与切换判定同源（brutal 的 5 秒槽位）。
func (a *autoSender) sample() Snapshot {
	active := a.active()
	s := Snapshot{
		Active:    a.mode.String(),
		Cwnd:      int64(active.GetCongestionWindow()),
		Inflight:  int64(a.inflight),
		SlowStart: active.InSlowStart(),
	}
	if a.rttStats != nil {
		s.SRTT, s.MinRTT = a.rttStats.SmoothedRTT(), a.rttStats.MinRTT()
	}
	s.LossPct, s.Samples = a.brutal.lossStats(monotime.Now())
	if m, ok := a.bbr.(bbrMetrics); ok {
		s.EstimateBPS = a.estimateBPS()
		// bbr 的 PacingRate 需要 minRTT；控制器还没有 RTT 统计时会空指针。
		if a.rttStats != nil {
			s.PacingBPS = pacingBPS(m)
		}
	}
	return s
}
