package congestion

import (
	"slices"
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
)

const (
	autoUpgradeMinSamples = 100
	autoUpgradeLoss       = 0.07 // 5% 丢包是常态；7% 起就考虑固定速率
	autoUpgradeMaxLoss    = 0.45
	autoUpgradeHold       = 1500 * time.Millisecond
	// link_clear 回退发生在接管后 autoRecoverFlapWindow 内（含 12s 冷却 + 30s 确认期，
	// 即 42~60s 内的回切）仍按边缘抖动处理：入场确认时长按次数翻倍到 3/6/12s，
	// 边缘丢包越来越攒不够确认窗口，锯齿收敛。
	autoRecoverFlapWindow = 60 * time.Second
	autoUpgradeHoldMax    = 12 * time.Second
	autoFlapStreakMax     = 3
	// 下界按 BBR 实际投递算、不按 estimate：estimate 是窗口内峰值，实测 est=87、delivered=42
	// 时拿它比会把本该入场的连接一直挡在 BBR 里。Brutal 的投递上限就是目标，目标不高于
	// BBR 已跑出的速率时换算法只有代价。
	autoUpgradeDeliveredRatio = 1.05
	// 上界按实测能力的 125%：目标更高时不直接拒绝，而是先按这个上限入场，链路干净后
	// 由爬坡抬回配置目标。直接拒绝会让 BBR 估计被丢包压低的连接永远卡在 BBR。
	autoUpgradeMaxTargetRatio = 1.25
	// 估计极低（目标 >2.5×estimate）时先留在 BBR：入场 cap 只有 1.25×estimate，
	// 会把刚建立的连接钉在几 Mbps，等估计反映实际能力后再判断。
	autoUpgradeCapMaxEstimateRatio = 2.5
	// 目标被压到实测上限后，丢包仍高（>5%）但投递贴近 cap 时也要继续抬：建连初期 BBR
	// 估计偏低，不能把 cap 永久钉死。每步 +50%，投递不到 cap 的 75% 或丢包到 20% 就停。
	autoUpgradeCapDeliveredRatio = 0.75
	autoUpgradeCapStep           = 1.5
	autoUpgradeCapMaxLoss        = 0.20

	// 必须低于目标顶到上限时的自造丢包 1 - brutalAutoMinAckRate/autoUpgradeMaxTargetRatio
	// （下限 0.7 时 44%），否则目标在上限附近、丢包压在 44% 的连接永远退不出去。
	autoCongestionLoss = 0.40
	autoCongestionHold = 3 * time.Second
	// 丢包高不等于该换算法：brutal 的 ackRate 补偿会把丢包推到 30%+（下限 0.7）。只有投递
	// 没比接管前高 5% 时才回 BBR。
	autoCongestionGainRatio = 1.05
	// 高丢包只有在本端按 pacing 发满时才是超发信号：应用受限时 delivered 只反映需求，
	// 拿它和入场时比会把"需求下降"误判成"brutal 没增益"。
	autoCongestionPacingRatio = 0.8

	// 5% 丢包视为"链路恢复"：升级阈值 7% 与退出阈值 5% 之间留出迟滞，避免抖动。
	autoRecoverLoss = 0.05
	// 国际链路的短时低丢包很常见：必须连续一个完整观察期都低于阈值才回切 BBR，
	// 中途任一窗口超过阈值都会清零重新计时。
	autoRecoverHold = 30 * time.Second

	// 目标被本端上限压到 BBR 估计的一半以下时，也必须持续整个观察期低丢包才回 BBR；
	// 对端声明的 x-es-rx 更小时属于协商结果，不触发该回退。
	autoTargetLowRatio = 0.5
	autoTargetLowHold  = autoRecoverHold

	// BBR 被空闲/小流量压塌后投递远低于目标，而干净链路上没有丢包可等；此时用固定速率
	// 接管：目标 ≥ 投递 2.5 倍才接管，有效目标先压到投递的 1.5 倍，之后按 RTT 翻倍到
	// 配置目标。入口不看 RTT；估算会被 ACK 聚合抬高，也不再作为判据。
	autoStarvedRatio    = 2.5
	autoStarvedLoss     = 0.02
	autoStarvedHold     = 2 * time.Second
	autoStarvedCapRatio = 1.5
	// 投递低于对端下限（100kbps）时起点只由下限决定（1.5 × 100kbps），与投递无关；这段
	// 改用配置目标的 1/8，让"投递不可信"整条带状区间都能拿到可用的首探速率。
	autoStarvedFloorDivisor = 8
	// 固定 2s 翻倍会让接管后十几秒都停在低速率上；翻倍间隔跟随 RTT（下限 250ms）。
	// 丢包容忍比接管阈值宽：背景丢包 1~2% 是常态，brutal 的 ackRate 还能补 30%。
	autoStarvedGrowLoss    = 0.05
	autoStarvedGrowHoldMin = 250 * time.Millisecond
	// 接管失败（拥塞退出或接管期持续丢包）后按成因退避：上限没翻倍就失败，说明探针本身
	// 超发（链路远低于起点），保留 #333 的长退避；爬到配置目标后才失败说明链路能到中间值。
	autoStarvedRetryBackoffProbe = 5 * time.Minute
	autoStarvedRetryBackoffRamp  = time.Minute
	autoStarvedFailLoss          = 0.08
	autoStarvedFailHold          = 2 * time.Second

	autoCooldown = 12 * time.Second
	// autoEventIdleMin 是相邻拥塞事件间隔的静默下界，取最短 hold（starved cap 的 RTT 下限）。
	// 达到它（或 2×srtt，高 RTT 链路的事件间隔天然接近 RTT）就不能再把空档算作连续观察。
	autoEventIdleMin = autoStarvedGrowHoldMin

	// BBR 的窗口被 recovery 钉在远低于自身估计 BDP 的水平时重新播种：这条链路每轮都有
	// 丢包，recoveryWindow 与在飞字节互相锁死，不抬起来会一直停在 4 个包。
	autoBBRStallRatio = 0.5
	autoBBRStallHold  = 2 * time.Second

	autoRTTHighFactor       = 1.35
	autoRTTHighMargin       = 25 * time.Millisecond
	autoRTTCongestionFactor = 1.80
	autoRTTCongestionMargin = 60 * time.Millisecond

	// RTT 基准取最近 autoRTTBaseWindow 秒内每秒 srtt 的下四分位，而不是连接级 minRTT：
	// minRTT 是连接历史最低，跨境链路分钟级整体抬升后 RTT 门会一直关着（实测 207→330~420ms）；
	// 分位取法忽略个别排空偏低的秒；持续抬升后低值秒占比降到 1/4 以下即翻转（满窗约 23 秒）。
	autoRTTBaseWindow = 30
)

// bbrResetter 是 auto 对 bbr 的完整依赖：接线由编译器校验，方法改名或套一层包装都会编译失败。
type bbrResetter interface {
	quiccongestion.CongestionControlEx
	ReseedWindow()
	IsAppLimited() bool
	InProbeRtt() bool
}

// autoRTTSlot 是 1 秒槽位里观察到的最小 srtt，时间戳用来丢弃滑出窗口的旧值。
type autoRTTSlot struct {
	timestamp int64
	srtt      time.Duration
}

// autoSender 同时维护 BBR 与 Brutal：两者接收全部事件，只有活跃者决定窗口与 pacing。
// 切换看“丢包 + RTT 是否膨胀”，并用 BBR 实测带宽约束 Brutal 目标，避免目标远低于链路
// 能力时把连接钉在低速率上。
type autoSender struct {
	bbr         bbrResetter
	bbrEstimate func() uint64
	brutal      *brutalSender
	handle      *Handle
	rttStats    quiccongestion.RTTStatsProvider
	mode        autoMode
	obs         *observation
	inflight    quiccongestion.ByteCount

	upgradeSince    monotime.Time
	congestionSince monotime.Time
	recoverSince    monotime.Time
	lowTargetSince  monotime.Time
	lastEvent       monotime.Time
	bbrStallSince   monotime.Time
	// sentSinceEvent 表示上一次拥塞事件之后发过包：窗口受限的流每次事件前都会补发，
	// 空闲流不会。用时间近似做不到这一点（钉住的窗口每轮首发之后恰好隔一个 RTT）。
	sentSinceEvent   bool
	starvedSince     monotime.Time
	starvedCapSince  monotime.Time
	starvedLossSince monotime.Time
	starvedRetryAt   monotime.Time
	// capRaiseSince 是入场 cap 在丢包链路上按投递逐步抬升的计时。
	capRaiseSince monotime.Time
	// starvedStart 记本次接管的起始上限，失败时用来区分"探针就超发"与"爬到目标后才失败"。
	starvedStart uint64
	// starvedEntry 表示当前 Brutal 是通过"目标远高于实测"接管进来的：这类接管要粘到
	// BBR 的估计恢复为止，否则 link_clear 会在 20s 后把连接送回低速率 BBR，形成锯齿。
	starvedEntry bool
	// starvedRamped 表示本次接管的上限已经抬升过；退避分档只看它，不看会被
	// SetCapBPS(0) 清掉或 peer 下调改写的 CapBPS。
	starvedRamped bool
	// flapStreak 是"进 Brutal 后不到 autoRecoverFlapWindow 就被 link_clear 打回"的连续次数，
	// 只用来抬高下一次入场的确认时长，不参与任何继续/退出的判定。
	flapStreak uint8
	lastSwitch monotime.Time
	// entryDelivered 是进 Brutal 时 5 秒窗口的投递速率（接管前 BBR 的），拥塞退出拿它当基准。
	entryDelivered uint64
	// rttSlots 是最近 autoRTTBaseWindow 秒的 srtt 每秒最小值；rttBase 是这些值的下四分位。
	rttSlots [autoRTTBaseWindow]autoRTTSlot
	rttBase  time.Duration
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

// appLimited 表示 BBR 当前受应用限速：在飞没顶到窗口时投递低不说明链路被压塌。它在
// bbrResetter 里声明，漏实现会编译失败，不会悄悄退化成"不受限"。
func (a *autoSender) appLimited() bool {
	return a.bbr.IsAppLimited()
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

// targetBeatsDelivered 表示当前目标比 BBR 已经跑出的投递速率高 ratio 倍；投递还没样本时为真。
func (a *autoSender) targetBeatsDelivered(delivered uint64, ratio float64) bool {
	return float64(a.handle.TargetBPS()) >= float64(delivered)*ratio
}

// targetWithinUpgradeEstimate 在 BBR 估计极低时拒绝入场：此时按 1.25×estimate 压 cap
// 会把刚建立的连接钉在极低速率，等估计反映实际能力后再判断。
func (a *autoSender) targetWithinUpgradeEstimate() bool {
	estimate := a.estimateBPS()
	return estimate == 0 || float64(a.handle.TargetBPS()) <= float64(estimate)*autoUpgradeCapMaxEstimateRatio
}

// capUpgradeTarget 把超过 BBR 实测能力上限的目标压回上限再入场：BBR 在丢包链路上的
// 估计会偏低，直接按目标入场会超发；不设上限又会永远挡住本可改善的连接。
func (a *autoSender) capUpgradeTarget() {
	estimate := a.estimateBPS()
	if estimate == 0 {
		return
	}
	limit := uint64(float64(estimate) * autoUpgradeMaxTargetRatio)
	if limit == 0 || limit >= a.handle.RawTargetBPS() {
		return
	}
	a.handle.SetCapBPS(limit)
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
	if isRetransmittable {
		a.sentSinceEvent = true
	}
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
	a.dropHoldsAfterIdle(now)
	a.noteRTT(now)
	w := a.brutal.windowStats(now)
	lossRate, samples := w.lossRate(), w.samples()
	// 探索上限的抬升不受切换冷却约束：它只改变 brutal 的目标，不改变算法。
	if a.mode == autoModeBrutal {
		a.growStarvedCap(now, lossRate, samples)
		a.growUpgradeCap(now, lossRate, w)
		// 失败判定不受切换冷却约束：饥饿接管是 0 丢包进来的，接管后立刻出现丢包就是
		// 强信号；拖过 12s 冷却等于按 1.5× 链路速率超发十几秒。
		if a.evaluateStarvedFailure(now, lossRate, samples) {
			return
		}
	}
	if a.mode == autoModeBBR {
		// 重播种不换算法，因此不受切换冷却约束。
		a.reseedStalledBBR(now)
	}
	if !a.lastSwitch.IsZero() && now.Sub(a.lastSwitch) < autoCooldown {
		return
	}
	switch a.mode {
	case autoModeBBR:
		// 无丢包但目标远高于投递：BBR 被空闲/小流量压塌，而链路上没有丢包信号可等。
		// 判据按 delivered 而不是 estimate：ACK 聚合会把估算抬高（实测 est=97~104、
		// 投递 40 上下），乘 2.5 就永远够不着；应用受限时不算。
		if samples >= autoUpgradeMinSamples &&
			lossRate <= autoStarvedLoss &&
			a.targetBeatsDelivered(w.deliveredBPS(), autoStarvedRatio) &&
			!a.appLimited() &&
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
			a.targetWithinUpgradeEstimate() &&
			a.targetBeatsDelivered(w.deliveredBPS(), autoUpgradeDeliveredRatio)
		if !randomLoss {
			a.upgradeSince = 0
			return
		}
		if a.upgradeSince.IsZero() {
			a.upgradeSince = now
		}
		if now.Sub(a.upgradeSince) >= a.upgradeHold() {
			a.capUpgradeTarget()
			a.switchMode(now, autoModeBrutal, autoReasonRandomLoss, lossRate, samples)
		}
	case autoModeBrutal:
		// 高丢包只在"本端确实在按 pacing 超发、换了算法也没换来投递"时才算拥塞；
		// RTT 膨胀仍然单独判。
		congested := (samples >= brutalMinSamples && lossRate > autoCongestionLoss &&
			a.pacingSaturated(w) &&
			!a.deliveredGainOverEntry(w.deliveredBPS())) ||
			a.rttBloated(autoRTTCongestionFactor, autoRTTCongestionMargin)
		if congested {
			// 拥塞期间恢复计时不成立，清掉旧值，避免拥塞解除后立刻误判"链路恢复"。
			a.recoverSince = 0
			a.lowTargetSince = 0
			if a.congestionSince.IsZero() {
				a.congestionSince = now
			}
			if now.Sub(a.congestionSince) >= autoCongestionHold {
				a.switchMode(now, autoModeBBR, autoReasonCongestion, lossRate, samples)
			}
			return
		}
		a.congestionSince = 0

		// 用 estimate 判"目标配得太低"只在链路干净时成立：lossy 链路上 estimate 是窗口峰值
		// （实测 est=104 Mbps 而实际投递只有 40 上下），拿它退出等于把刚刚恢复的投递丢掉。
		if samples >= brutalMinSamples && lossRate <= autoRecoverLoss && a.targetBelow(autoTargetLowRatio) {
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

		// 样本不足说明这段流量太稀疏：既不能说链路恢复，也不该按"空闲"回 BBR。真正空闲的
		// 发送方向不会再产生拥塞事件（quic-go 只在有 ack/丢包时回调），能走到这里的是低速率
		// 活跃流量，对它们换算法等于用几十个包否掉固定速率。
	}
}

// eventIdleGap 是判定“仍在持续观测”的相邻事件上限：2×srtt 给高 RTT 链路的 ACK 时钟
// 留余量，下限取 autoEventIdleMin；达到它的间隔说明这段 hold 被静默打断。
func (a *autoSender) eventIdleGap() time.Duration {
	gap := autoEventIdleMin
	if a.rttStats != nil {
		if rtt := 2 * a.rttStats.SmoothedRTT(); rtt > gap {
			gap = rtt
		}
	}
	return gap
}

// dropHoldsAfterIdle 让所有“连续满足 hold”的计时器在静默后失效：quic-go 只在 ACK/丢包
// 时回调，事件间隔达到 eventIdleGap 说明发送方向空闲（或整窗丢失），静默不能算进确认期。
func (a *autoSender) dropHoldsAfterIdle(now monotime.Time) {
	if !a.lastEvent.IsZero() && now.Sub(a.lastEvent) >= a.eventIdleGap() {
		a.upgradeSince = 0
		a.congestionSince = 0
		a.recoverSince = 0
		a.lowTargetSince = 0
		a.starvedSince = 0
		a.starvedCapSince = 0
		a.starvedLossSince = 0
		a.capRaiseSince = 0
		a.bbrStallSince = 0
	}
	a.lastEvent = now
}

// startStarvedEscalation 让固定速率接管一个"无丢包但投递远低于目标"的连接：有效目标从
// 投递的 autoStarvedCapRatio 倍起步，之后由 growStarvedCap 逐级抬到配置目标。
func (a *autoSender) startStarvedEscalation(now monotime.Time, lossRate float64, samples uint64) {
	startCap := a.starvedStartCap(now)
	a.handle.SetCapBPS(startCap)
	a.switchMode(now, autoModeBrutal, autoReasonTargetAboveMeasured, lossRate, samples)
	a.starvedStart = startCap
	a.starvedCapSince = now
	a.starvedEntry = true
	a.starvedRamped = false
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

// starvedStartCap 返回探索起点：投递的 1.5 倍；投递低于对端下限（100kbps）时下限会
// 决定起点，改用配置目标的 1/8 再乘 1.5（auto 下 RawTargetBPS 恒为正，Factory 拒绝 0）。
func (a *autoSender) starvedStartCap(now monotime.Time) uint64 {
	raw := a.handle.RawTargetBPS()
	base := a.brutal.windowStats(now).deliveredBPS()
	if base < MinPeerBPS {
		base = raw / autoStarvedFloorDivisor
	}
	return min(uint64(float64(max(base, MinPeerBPS))*autoStarvedCapRatio), raw)
}

// starvedRetryAllowed 在接管失败后的退避期内拒绝重试。
func (a *autoSender) starvedRetryAllowed(now monotime.Time) bool {
	return a.starvedRetryAt.IsZero() || now.Sub(a.starvedRetryAt) >= 0
}

// starvedRetryBackoff 区分失败成因：上限还停在起点就失败，说明探针本身超发（链路远低于
// 起点），退避要长；上限已翻倍过，说明链路能到一个中间值，可以早一点重试。
func (a *autoSender) starvedRetryBackoff() time.Duration {
	if !a.starvedRamped {
		return autoStarvedRetryBackoffProbe
	}
	return autoStarvedRetryBackoffRamp
}

// growStarvedCap 在固定速率下丢包不超预算时把探索上限翻倍，直到配置目标。只看丢包不看
// RTT：真瓶颈会先表现为丢包，而代理链路的 RTT 基线本身就不稳（ACK 聚合、源站队列）。
// 超出预算只重置计时，不降低上限：降速由拥塞退出负责。
func (a *autoSender) growStarvedCap(now monotime.Time, lossRate float64, samples uint64) {
	cur := a.handle.CapBPS()
	if cur == 0 {
		return
	}
	if samples < brutalMinSamples || lossRate > autoStarvedGrowLoss {
		a.starvedCapSince = now
		return
	}
	if a.starvedCapSince.IsZero() {
		a.starvedCapSince = now
		return
	}
	if now.Sub(a.starvedCapSince) < a.starvedGrowHold() {
		return
	}
	raw := a.handle.RawTargetBPS()
	next := raw
	if cur < raw/2 {
		next = cur * 2
	}
	a.handle.SetCapBPS(next)
	if next > cur {
		a.starvedRamped = true
	}
	a.starvedCapSince = now
}

// growUpgradeCap 在入场 cap 生效且链路仍有丢包时按投递是否贴近 cap 逐步抬升：建连初期
// BBR 估计偏低会把 cap 钉死；投递不到 cap 的 75% 或丢包到 20% 说明 cap 已高于链路能力，
// 停止抬升。
func (a *autoSender) growUpgradeCap(now monotime.Time, lossRate float64, w windowSample) {
	cur := a.handle.CapBPS()
	if cur == 0 || a.starvedEntry || lossRate <= autoStarvedGrowLoss || lossRate >= autoUpgradeCapMaxLoss ||
		w.samples() < brutalMinSamples ||
		float64(w.deliveredBPS()) < float64(cur)*autoUpgradeCapDeliveredRatio {
		a.capRaiseSince = 0
		return
	}
	if a.capRaiseSince.IsZero() {
		a.capRaiseSince = now
		return
	}
	if now.Sub(a.capRaiseSince) < a.starvedGrowHold() {
		return
	}
	raw := a.handle.RawTargetBPS()
	next := min(raw, uint64(float64(cur)*autoUpgradeCapStep))
	if next >= raw {
		a.handle.SetCapBPS(0)
	} else {
		a.handle.SetCapBPS(next)
	}
	a.capRaiseSince = now
}

// starvedGrowHold 是探索上限的翻倍间隔：跟随 RTT，下限 250ms。慢链路上翻倍不该比一个
// 往返更快，快链路上固定 2s 则要十几秒才爬到配置目标。
func (a *autoSender) starvedGrowHold() time.Duration {
	hold := autoStarvedGrowHoldMin
	if a.rttStats != nil {
		if srtt := a.rttStats.SmoothedRTT(); srtt > hold {
			hold = srtt
		}
	}
	return hold
}

// upgradeHold 是 random_loss 入场的确认时长：边缘抖动把它从 1.5s 翻到 12s，稳态下不变。
func (a *autoSender) upgradeHold() time.Duration {
	hold := autoUpgradeHold << min(a.flapStreak, autoFlapStreakMax)
	return min(hold, autoUpgradeHoldMax)
}

// pacingSaturated 表示窗口内实际发送接近 target/ackRate：只有这样的连接，高丢包才可能
// 来自本端超发；应用受限时用 delivered 对比入场值会把需求下降判成没有增益。
func (a *autoSender) pacingSaturated(w windowSample) bool {
	rate := a.brutal.sendRate()
	return rate > 0 && float64(w.sentBPS()) >= float64(rate)*autoCongestionPacingRatio
}

// deliveredGainOverEntry 表示投递已比接管前高 autoCongestionGainRatio 倍：这时的高丢包是
// ackRate 补偿换来的，不该按拥塞退回 BBR；没有接管前读数时只能按丢包判。
func (a *autoSender) deliveredGainOverEntry(delivered uint64) bool {
	if a.entryDelivered == 0 {
		return false
	}
	return float64(delivered) > float64(a.entryDelivered)*autoCongestionGainRatio
}

// noteRTT 把当前 srtt 记入 1 秒槽位（同秒取最小值），跨秒时重算基准；
// 窗口为空（冷启动或空闲超过窗口）时由当前事件播种基准。
func (a *autoSender) noteRTT(now monotime.Time) {
	if a.rttStats == nil {
		return
	}
	srtt := a.rttStats.SmoothedRTT()
	if srtt <= 0 {
		return
	}
	sec := int64(time.Duration(now) / time.Second)
	slot := &a.rttSlots[sec%autoRTTBaseWindow]
	if slot.timestamp == sec {
		slot.srtt = min(slot.srtt, srtt)
		return
	}
	*slot = autoRTTSlot{timestamp: sec, srtt: srtt}
	a.rttBase = a.windowRTTBase(sec)
}

// windowRTTBase 取窗口内每秒最小 srtt 的下四分位：个别因队列短暂排空而偏低的秒不能把
// 基准拖低，持续抬升则随窗口滚动成为新基准。
func (a *autoSender) windowRTTBase(sec int64) time.Duration {
	values := make([]time.Duration, 0, autoRTTBaseWindow)
	for _, slot := range a.rttSlots {
		if slot.srtt > 0 && slot.timestamp <= sec && sec-slot.timestamp < autoRTTBaseWindow {
			values = append(values, slot.srtt)
		}
	}
	if len(values) == 0 {
		return 0
	}
	slices.Sort(values)
	return values[len(values)/4]
}

// rttBaseline 是最近窗口的下四分位，还没有槽位时为 0；连接级 minRTT 不参与基准。
func (a *autoSender) rttBaseline() time.Duration {
	return a.rttBase
}

func (a *autoSender) rttBloated(factor float64, margin time.Duration) bool {
	if a.rttStats == nil {
		return false
	}
	base := a.rttBaseline()
	if base <= 0 {
		return false
	}
	threshold := time.Duration(float64(base)*factor) + margin
	return a.rttStats.SmoothedRTT() > threshold
}

// reseedStalledBBR 在 BBR 的窗口被 recovery 钉住时重新播种，避免接管后长期停在最小窗口。
func (a *autoSender) reseedStalledBBR(now monotime.Time) {
	stalled := a.bbrWindowStalled()
	a.sentSinceEvent = false
	if !stalled {
		a.bbrStallSince = 0
		return
	}
	if a.bbrStallSince.IsZero() {
		a.bbrStallSince = now
		return
	}
	if now.Sub(a.bbrStallSince) < autoBBRStallHold {
		return
	}
	a.bbr.ReseedWindow()
	a.bbrStallSince = 0
}

// bbrWindowStalled 表示 BBR 处于 recovery、窗口被恢复窗口钉在远低于估计 BDP 的水平，且上一次
// 事件之后发过包。STARTUP 的窗口本来就低、ProbeRTT 的最小窗口是主动排空，都不算停滞。
func (a *autoSender) bbrWindowStalled() bool {
	// ProbeRTT 的最小窗口是主动排空，不是 recovery 钉住；误判会在 2s 后强行退出 ProbeRTT。
	if a.rttStats == nil || !a.bbr.InRecovery() || a.bbr.InProbeRtt() || !a.sentSinceEvent {
		return false
	}
	estimate, minRTT := a.estimateBPS(), a.rttStats.MinRTT()
	if estimate == 0 || minRTT <= 0 {
		return false
	}
	bdp := float64(estimate) * minRTT.Seconds()
	return float64(a.bbr.GetCongestionWindow()) < bdp*autoBBRStallRatio
}

func (a *autoSender) switchMode(now monotime.Time, to autoMode, reason string, lossRate float64, samples uint64) {
	if a.mode == to {
		return
	}
	from := a.mode
	// 饥饿接管失败（拥塞或接管期持续丢包）要记住，避免在慢链路上周期性重复超发。
	if a.starvedEntry && from == autoModeBrutal && (reason == autoReasonCongestion || reason == autoReasonStarvedLoss) {
		a.starvedRetryAt = now.Add(a.starvedRetryBackoff())
	}
	// 接管活过 autoRecoverFlapWindow 说明入场有效，任何退出路径都复位抖动计数；
	// 窗口内的 link_clear 视为边缘抖动，抬高下一次入场确认成本。
	if from == autoModeBrutal && to == autoModeBBR {
		if now.Sub(a.lastSwitch) >= autoRecoverFlapWindow {
			a.flapStreak = 0
		} else if reason == autoReasonLinkClear && !a.starvedEntry {
			a.flapStreak = min(a.flapStreak+1, autoFlapStreakMax)
		}
	}
	a.mode = to
	a.lastSwitch = now
	delivered := a.brutal.windowStats(now).deliveredBPS()
	if to == autoModeBrutal {
		a.entryDelivered = delivered
	}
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
	a.bbrStallSince = 0
	a.starvedSince = 0
	a.starvedCapSince = 0
	a.starvedLossSince = 0
	a.capRaiseSince = 0
	a.starvedEntry = false
	a.starvedRamped = false
	if to == autoModeBBR {
		// 回到 BBR 必须撤掉探索上限，否则 BBR 的估算会被自己设的上限压住。
		a.handle.SetCapBPS(0)
		// Brutal 期间 BBR 一直在吃丢包，窗口可能已被压到最小；不重播种时接管后只能靠
		// recoveryWindow 慢慢爬回来，表现为回切瞬间速度掉到几十 KB/s。
		if from == autoModeBrutal {
			a.bbr.ReseedWindow()
		}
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
		"rtt_base_ms", a.rttBaseline().Milliseconds(),
		"delivered_mbps", config.BPSToMbps(delivered),
		"entry_delivered_mbps", config.BPSToMbps(a.entryDelivered),
		"entry_estimate_mbps", config.BPSToMbps(a.estimateBPS()),
		"flap_streak", a.flapStreak,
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
	now := monotime.Now()
	if a.rttStats != nil {
		s.SRTT, s.MinRTT = a.rttStats.SmoothedRTT(), a.rttStats.MinRTT()
	}
	s.RTTBase = a.rttBaseline()
	w := a.brutal.windowStats(now)
	s.LossPct, s.Samples, s.DeliveredBPS = w.lossRate(), w.samples(), w.deliveredBPS()
	if m, ok := a.bbr.(bbrMetrics); ok {
		s.EstimateBPS = a.estimateBPS()
		// bbr 的 PacingRate 需要 minRTT；控制器还没有 RTT 统计时会空指针。
		if a.rttStats != nil {
			s.PacingBPS = pacingBPS(m)
		}
	}
	return s
}
