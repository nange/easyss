package failover

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/transport"
)

// upgradePhase 是 auto 模式 h3 升级的相位：off 是默认的 h2 主路径；trial 用成对探针
// 验证 h3；upgraded 是质量确认后保留 h3，由后台探针持续复核。
type upgradePhase int32

const (
	upgradeOff upgradePhase = iota
	upgradeTrial
	upgradeUpgraded
)

func (p upgradePhase) String() string {
	switch p {
	case upgradeTrial:
		return "trial"
	case upgradeUpgraded:
		return "upgraded"
	default:
		return "off"
	}
}

// upgradeReason 区分两种升级入口：repair 是 h2 确认劣化后的修复；opportunity 是 h2 健康
// 但 h3 在吞吐与 RTT 上都明确更优时的机会型升级（1/4 canary 仅用于控制影响面）。
type upgradeReason int32

const (
	reasonNone upgradeReason = iota
	reasonRepair
	reasonOpportunity
)

func (r upgradeReason) String() string {
	switch r {
	case reasonRepair:
		return "repair"
	case reasonOpportunity:
		return "opportunity"
	default:
		return "none"
	}
}

type trialState struct {
	reason    upgradeReason
	startedAt time.Time
	until     time.Time
	confirm   int
	reject    int
	// lastProbeRound 记录已消费的探针轮次，避免触发本次试用的轮次被重复计为确认。
	lastProbeRound uint64
}

type upgradedState struct {
	lastProbeRound  uint64
	notBetterStreak int
}

// probeRoundLaunch 记录探针发起时的相位、升级代号和启动首轮标记；只有发起与完成属于
// 同一 off 调度代时，H3 单侧失败才允许折算成 off 短退避。
type probeRoundLaunch struct {
	phase   upgradePhase
	epoch   uint64
	startup bool
}

// runUpgrade 是质量评估与升级判定循环，随 Transport 构造启动；Close 关闭 done 即退出。
func (t *Transport) runUpgrade() {
	ticker := time.NewTicker(t.upgradeCheck)
	defer ticker.Stop()
	for {
		select {
		case <-t.done:
			return
		case now := <-ticker.C:
			t.upgradeTick(now)
		}
	}
}

// upgradeTick 推进一次探针调度与状态判定；now 由调用方传入，测试可驱动合成时间。
func (t *Transport) upgradeTick(now time.Time) {
	if t.closing() {
		return
	}
	t.stateMu.Lock()
	defer t.stateMu.Unlock()
	if t.closing() {
		return
	}
	t.maybeLaunchProbeLocked(now)
	t.evaluatePhaseLocked(now)
}

const probeIdleBusyPrefix = "client busy: "

// probeIdleBlock 返回空闲门控拒绝质量探针的具体原因；空串表示 h2/h3 都相对空闲，可以发起探针。
// 速度只含真实代理流；调用点都在探针流的生命周期之外，不会把探针自身算成活跃流。
func (t *Transport) probeIdleBlock() string {
	up, down := t.probeSpeed()
	if up > config.H3UpgradeIdleMaxUploadBPS {
		return fmt.Sprintf("%supload above %d KiB/s", probeIdleBusyPrefix, config.H3UpgradeIdleMaxUploadBPS>>10)
	}
	if down > config.H3UpgradeIdleMaxDownloadBPS {
		return fmt.Sprintf("%sdownload above %d KiB/s", probeIdleBusyPrefix, config.H3UpgradeIdleMaxDownloadBPS>>10)
	}
	if t.cfg.Primary.Stats().ActiveStreams > config.H3UpgradeIdleMaxStreams {
		return fmt.Sprintf("%sh2 active streams above %d", probeIdleBusyPrefix, config.H3UpgradeIdleMaxStreams)
	}
	if secondary := t.loadSecondary(); secondary != nil &&
		secondary.Stats().ActiveStreams > config.H3UpgradeIdleMaxStreams {
		return fmt.Sprintf("%sh3 active streams above %d", probeIdleBusyPrefix, config.H3UpgradeIdleMaxStreams)
	}
	return ""
}

func (t *Transport) probeIdle() bool {
	return t.probeIdleBlock() == ""
}

func isProbeIdleBlockedReason(reason string) bool {
	return strings.HasPrefix(reason, probeIdleBusyPrefix)
}

// h3ProbeCoolingDown 报告质量探针的连续失败冷却是否还没过；救援冷却由 h3CoolingDown 独立维护。
func (t *Transport) h3ProbeCoolingDown(now time.Time) bool {
	until := t.h3ProbeCooldownUntil.Load()
	return until != 0 && now.UnixNano() < until
}

// probeEndpointUnsupported 报告探针端点不可用的重试冷却是否还没过。
func (t *Transport) probeEndpointUnsupported(now time.Time) bool {
	until := t.probeUnsupportedUntil.Load()
	return until != 0 && now.UnixNano() < until
}

// probeLaunchGate 是探针发起门禁的判定结果：ready 表示公共门禁都通过且排期已到；
// bypassIdle 表示本轮探针豁免空闲门控；非 urgent 且未豁免时 idleBlock 必须为空才放行。
type probeLaunchGate struct {
	ready        bool
	startupForce bool
	retryForce   bool
	healForce    bool
	bypassIdle   bool
	idleBlock    string
}

// probeLaunchGateLocked 同时服务探针发起与升级阻塞诊断，避免两处门禁判断漂移；
// urgent 只看公共门禁与节流退避，不看周期排期和空闲门控。调用方必须持有 stateMu。
func (t *Transport) probeLaunchGateLocked(now time.Time, urgent bool) probeLaunchGate {
	if t.probeInFlight || t.probeEndpointUnsupported(now) || t.h3ProbeCoolingDown(now) ||
		t.h2Down.Load() || t.h3Skipped() || t.cfg.ProbeEndpoint == "" || t.cfg.ProbeToken == "" {
		return probeLaunchGate{}
	}
	phase := upgradePhase(t.upgrade.Load())
	// Alt-Svc 只是从 h2 进入 h3 的能力标记；trial/upgraded 已经证明并使用 h3，不能因宣告过期停掉复核。
	if phase == upgradeOff && (t.cfg.AltSvc == nil || !t.cfg.AltSvc.AdvertisedH3(now)) {
		return probeLaunchGate{}
	}
	if urgent {
		if now.Before(t.probeUrgentBackoffUntil) {
			return probeLaunchGate{}
		}
		return probeLaunchGate{ready: true, bypassIdle: true}
	}
	if t.probeBackoffUntil.After(now) {
		return probeLaunchGate{}
	}
	if t.probeUrgentPending {
		return probeLaunchGate{}
	}
	if t.healProbePending {
		return probeLaunchGate{ready: true, healForce: true, bypassIdle: true}
	}
	next := t.nextProbeAt
	if t.probeBackoffUntil.After(next) {
		next = t.probeBackoffUntil
	}
	if !next.IsZero() && now.Before(next) {
		return probeLaunchGate{}
	}
	if phase == upgradeOff && (t.startupProbePending || t.retryProbePending) {
		return probeLaunchGate{
			ready:        true,
			startupForce: t.startupProbePending,
			retryForce:   t.retryProbePending,
			bypassIdle:   true,
		}
	}
	if phase == upgradeTrial {
		return probeLaunchGate{ready: true, bypassIdle: true}
	}
	return probeLaunchGate{ready: true, idleBlock: t.probeIdleBlock()}
}

// maybeLaunchProbeLocked 在需要时异步发起 h2/h3 成对探针：首次出现 Alt-Svc 会立即触发，
// 常态按 probeInterval，upgraded 按 reviewInterval，trial 内 15 秒以便在超时前拿到确认；故障归因探针跳过空闲门控。
// 启动首轮、trial 确认、试用冷却后的重试与故障恢复复核也跳过空闲门控，避免繁忙流量挡住能力验证、确认和重试。
func (t *Transport) maybeLaunchProbeLocked(now time.Time) {
	urgent := t.probeUrgentPending
	gate := t.probeLaunchGateLocked(now, urgent)
	if !gate.ready {
		return
	}
	if gate.idleBlock != "" {
		t.probeIdleSkips++
		return
	}
	phase := upgradePhase(t.upgrade.Load())
	interval, _ := t.probeIntervalForPhase(phase)
	if urgent {
		t.probeUrgentPending = false
		t.upgradeFailStreak = 0
	}
	if gate.startupForce {
		t.startupProbePending = false
	}
	if gate.retryForce {
		t.retryProbePending = false
	}
	if gate.healForce {
		t.healProbePending = false
	}
	t.probeInFlight = true
	t.probeRound++
	round := t.probeRound
	t.lastProbeAt = now
	t.nextProbeAt = now.Add(interval)
	launch := probeRoundLaunch{phase: phase, epoch: t.upgradeEpoch.Load(), startup: gate.startupForce}
	go t.runProbeRound(round, urgent, gate.bypassIdle, launch)
}

// probeIntervalForPhase 返回相位对应的探针间隔与限流退避上限；upgraded 的复核间隔更长，
// 退避上限不能沿用常态的 60 分钟，否则连续限流反而把复核提前。
func (t *Transport) probeIntervalForPhase(phase upgradePhase) (interval, maxBackoff time.Duration) {
	switch phase {
	case upgradeTrial:
		return t.trialProbeInterval, config.H3UpgradeProbeMaxBackoff
	case upgradeUpgraded:
		return t.reviewInterval, max(2*t.reviewInterval, config.H3UpgradeProbeMaxBackoff)
	default:
		return t.probeInterval, config.H3UpgradeProbeMaxBackoff
	}
}

// runProbeRound 成对探测 h2/h3 并在完成后更新质量状态。交替先后顺序减少时间偏差；探针结果
// 到达后立即推进一次状态判定，不必等下一个 5s 周期。urgent 只做故障归因，绕过空闲门控且不写质量样本；
// bypassIdle 只豁免空闲检查，启动首轮仍写入质量样本；整轮测量模式按开始时的相位确定，飞行中进入 trial 即豁免。
func (t *Transport) runProbeRound(round uint64, urgent, bypassIdle bool, launch probeRoundLaunch) {
	t.stateMu.Lock()
	mode := probeRoundPeriodic
	if upgradePhase(t.upgrade.Load()) == upgradeTrial {
		mode = probeRoundTrial
	}
	t.stateMu.Unlock()

	// 周期探针一次包含预热+测量两次请求，总预算按 4 次单请求超时计；Close 会取消 ctx。
	ctx, cancel := context.WithTimeout(t.ctx, 4*config.H3UpgradeProbeTimeout+time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, probeRoundModeKey{}, mode)
	skipIdleChecks := func() bool {
		return bypassIdle || upgradePhase(t.upgrade.Load()) == upgradeTrial
	}

	gatedProbe := func(tr transport.Transport) (probeOutcome, bool) {
		if t.closing() || (!skipIdleChecks() && !t.probeIdle()) {
			return probeOutcome{}, false
		}
		out := t.probeFn(ctx, tr)
		if t.closing() || (!skipIdleChecks() && !t.probeIdle()) {
			return probeOutcome{}, false
		}
		return out, true
	}
	probeH2 := func() (probeOutcome, bool) {
		return gatedProbe(t.cfg.Primary)
	}
	probeH3 := func() (probeOutcome, bool) {
		if t.closing() || (!skipIdleChecks() && !t.probeIdle()) {
			return probeOutcome{}, false
		}
		secondary, err := t.secondaryTransport()
		if err != nil {
			t.markH3Unsupported(err)
			return probeOutcome{status: probeFailed}, true
		}
		return gatedProbe(secondary)
	}

	var h2, h3 probeOutcome
	var ok bool
	if round%2 == 0 {
		h2, ok = probeH2()
		if ok {
			h3, ok = probeH3()
		}
	} else {
		h3, ok = probeH3()
		if ok {
			h2, ok = probeH2()
		}
	}
	if t.closing() {
		return
	}
	now := time.Now()
	t.stateMu.Lock()
	if t.closing() {
		t.stateMu.Unlock()
		return
	}
	if !ok {
		// 探针期间不再相对空闲：整轮作废并在下个判定周期重试，结果不计入路径质量。
		t.probeIdleSkips++
		t.probeInFlight = false
		t.nextProbeAt = time.Time{}
		t.retryRetainedUpgradeProbeLocked(now)
		t.stateMu.Unlock()
		return
	}
	actions := t.applyProbeRoundLocked(now, round, h2, h3, urgent, launch)
	t.probeInFlight = false
	t.evaluatePhaseLocked(now)
	t.retryRetainedUpgradeProbeLocked(now)
	t.stateMu.Unlock()
	t.performProbeRoundActions(actions)
}

type probeRoundActions struct {
	recycleH3 bool
	healPath  bool
}

func (t *Transport) performProbeRoundActions(actions probeRoundActions) {
	if actions.recycleH3 {
		t.recycleSecondaryIdle()
	}
	if actions.healPath {
		t.startPathHeal()
	}
}

func (t *Transport) noteProbePathOutcomeLocked(h2, h3 probeOutcome) probeRoundActions {
	var actions probeRoundActions
	if h2.status == probeOK || h3.status == probeOK {
		if t.pathDown.Load() {
			t.pathEpoch++
			t.wakePathHeal()
		}
		t.pathDown.Store(false)
		t.pathHealAttempt = 0
	}
	if h2.status == probeFailed && h3.status == probeFailed {
		t.pathEpoch++
		t.pathDown.Store(true)
		if len(t.pathHealBackoff) > 0 {
			t.pathHealAttempt = min(t.pathHealAttempt+1, len(t.pathHealBackoff))
		}
		actions.healPath = true
	}
	if h2.status == probeOK && h3.status == probeFailed {
		// 成对探针确认问题只在 h3 侧时，先收掉旧 QUIC 连接，下一轮探针才不会继续命中同一条连接。
		actions.recycleH3 = true
	}
	return actions
}

// applyProbeRoundLocked 记录一轮探针结果并维护 h3 探针失败冷却。调用方必须持有 stateMu。
func (t *Transport) applyProbeRoundLocked(now time.Time, round uint64, h2, h3 probeOutcome, urgent bool, launch probeRoundLaunch) probeRoundActions {
	if h2.status == probeUnsupported || h3.status == probeUnsupported {
		t.probeUnsupportedUntil.Store(now.Add(config.H3UpgradeProbeUnsupportedCooldown).UnixNano())
		log.Info("[TRANSPORT] probe endpoint unavailable, pausing h3 upgrade probes",
			"cooldown", config.H3UpgradeProbeUnsupportedCooldown)
		t.quality.h2.recordProbeInconclusive()
		t.quality.h3.recordProbeInconclusive()
		if upgradePhase(t.upgrade.Load()) != upgradeOff {
			t.revertUpgradeLocked(now, "probe endpoint unavailable", 0)
		}
		return probeRoundActions{}
	}
	t.probeUnsupportedUntil.Store(0)
	if h2.status == probeRateLimited || h3.status == probeRateLimited {
		phase := upgradePhase(t.upgrade.Load())
		interval, maxBackoff := t.probeIntervalForPhase(phase)
		if t.probeBackoff == 0 {
			t.probeBackoff = interval
		} else {
			t.probeBackoff = min(t.probeBackoff*2, maxBackoff)
		}
		t.nextProbeAt = now.Add(t.probeBackoff)
		t.probeBackoffUntil = t.nextProbeAt
		urgentBackoff := min(t.probeBackoff, config.H3UpgradeProbeUrgentMaxBackoff)
		t.probeUrgentBackoffUntil = now.Add(urgentBackoff)
		if urgent && phase != upgradeOff {
			// 限流不是故障归因结果：保留已请求的 urgent 探针，退避到期后自动重试。
			t.probeUrgentPending = true
		}
		log.Debug("[TRANSPORT] h3 upgrade probe rate limited",
			"backoff", t.probeBackoff,
			"urgent_backoff", urgentBackoff)
		return probeRoundActions{}
	}
	actions := t.noteProbePathOutcomeLocked(h2, h3)
	if urgent {
		t.applyUrgentProbeResultLocked(now, h2, h3)
		return actions
	}

	phase := upgradePhase(t.upgrade.Load())
	switch h2.status {
	case probeOK:
		t.quality.h2.recordProbeSuccess(now, round, h2.rtt, h2.bps)
	case probeFailed:
		t.quality.h2.recordProbeFailure(now, round)
	default:
		t.quality.h2.recordProbeInconclusive()
	}

	switch h3.status {
	case probeOK:
		t.quality.h3.recordProbeSuccess(now, round, h3.rtt, h3.bps)
		t.noteH3ProbeSuccessLocked()
	case probeFailed:
		t.quality.h3.recordProbeFailure(now, round)
		t.noteH3ProbeFailureLocked(now, h2.status == probeOK)
	default:
		t.quality.h3.recordProbeInconclusive()
	}
	offPhase := launch.phase == upgradeOff && phase == upgradeOff && launch.epoch == t.upgradeEpoch.Load()
	qualityMiss := t.h3UpgradeQualityMissLocked(now)
	t.updateProbeRetryLocked(now, offPhase, launch.startup, h2.status, h3.status, qualityMiss)
	return actions
}

func (t *Transport) resetProbeRetryLocked() {
	t.probeRetryCount = 0
	t.probeRetryQuality = false
}

// h3UpgradeQualityMissLocked 报告刚记录的成功配对探针是否仍不足以触发升级；H2 已劣化且
// H3 达到下限时会进入修复型 trial，不属于质量不达标。调用方必须持有 stateMu。
func (t *Transport) h3UpgradeQualityMissLocked(now time.Time) bool {
	p2, p3, ok := probePairFresh(t.quality.h2, t.quality.h3, now)
	if !ok {
		return false
	}
	if !probeAboveFloor(p3) {
		return true
	}
	return !h2ProbeDegraded(&t.quality.h2, now) && !betterQuality(p2, p3)
}

// updateProbeRetryLocked 为 off 相位 h2 成功但 h3 无有效样本的轮次安排短退避；启动首轮
// 质量不达标只植入一次质量重试序列，后续同序列的配对探针仍不达标时继续消耗该预算。
// 重试只提前 nextProbeAt，不豁免空闲门控，实际发起仍受 h3 冷却与限流退避约束。调用方必须持有 stateMu。
func (t *Transport) updateProbeRetryLocked(now time.Time, offPhase, startup bool, h2, h3 probeStatus, qualityMiss bool) {
	if !offPhase {
		t.resetProbeRetryLocked()
		return
	}
	if h3 == probeOK {
		if !qualityMiss {
			t.resetProbeRetryLocked()
			return
		}
		if t.retryProbePending || h2 != probeOK {
			return
		}
		if startup {
			t.probeRetryQuality = true
		}
		if !t.probeRetryQuality {
			t.resetProbeRetryLocked()
			return
		}
	} else if t.retryProbePending || h2 != probeOK {
		return
	} else if h3 != probeFailed && h3 != probeInconclusive {
		return
	}
	if t.probeRetryCount >= config.H3UpgradeProbeRetryLimit {
		t.nextProbeAt = now.Add(t.probeInterval)
		return
	}
	backoff := min(config.H3UpgradeProbeRetryBase<<t.probeRetryCount, config.H3UpgradeProbeRetryMax)
	t.probeRetryCount++
	retryAt := now.Add(backoff)
	if t.nextProbeAt.IsZero() || retryAt.Before(t.nextProbeAt) {
		t.nextProbeAt = retryAt
	}
	log.Debug("[TRANSPORT] h3 probe retry scheduled",
		"attempt", t.probeRetryCount,
		"backoff", backoff)
}

// applyUrgentProbeResultLocked 只把故障归因探针结果用于 h3 单侧失败计数，不写入质量样本，
// 避免繁忙流量下的吞吐/RTT 失真影响升级质量判定。调用方必须持有 stateMu。
func (t *Transport) applyUrgentProbeResultLocked(now time.Time, h2, h3 probeOutcome) {
	switch h3.status {
	case probeOK:
		t.noteH3ProbeSuccessLocked()
	case probeFailed:
		t.noteH3ProbeFailureLocked(now, h2.status == probeOK)
	}
}

// noteH3ProbeSuccessLocked 清掉 h3 探针的失败与限流状态；质量探针和故障归因探针共用。
func (t *Transport) noteH3ProbeSuccessLocked() {
	t.h3ProbeFailStreak = 0
	t.probeBackoff = 0
	t.probeBackoffUntil = time.Time{}
	t.probeUrgentBackoffUntil = time.Time{}
}

// noteH3ProbeFailureLocked 记录归因到 h3 的单侧探针失败；h2 同轮也未成功时不能归因，
// 只清连续计数。两个路径同时失败不能撤销升级。调用方必须持有 stateMu。
func (t *Transport) noteH3ProbeFailureLocked(now time.Time, h2OK bool) {
	if !h2OK {
		t.h3ProbeFailStreak = 0
		return
	}
	t.h3ProbeFailStreak++
	if t.h3ProbeFailStreak < config.HTTP3RescueFailThreshold {
		return
	}
	t.h3ProbeFailStreak = 0
	t.h3ProbeCooldownUntil.Store(now.Add(config.HTTP3RescueCooldown).UnixNano())
	log.Warn("[TRANSPORT] h3 probes keep failing, pausing quality probes", "cooldown", config.HTTP3RescueCooldown)
	if upgradePhase(t.upgrade.Load()) != upgradeOff {
		t.revertUpgradeLocked(now, "h3 probes keep failing", config.H3UpgradeCooldown)
	}
}

// evaluatePhaseLocked 按当前相位推进判定，并在 h3 不可用时结束试用/保留态。
func (t *Transport) evaluatePhaseLocked(now time.Time) {
	phase := upgradePhase(t.upgrade.Load())
	if phase != upgradeOff && !t.h2Down.Load() && (t.h3Skipped() || t.probeEndpointUnsupported(now)) {
		t.revertUpgradeLocked(now, "h3 upgrade prerequisites unavailable during the upgrade", config.H3UpgradeCooldown)
		phase = upgradeOff
	}
	switch phase {
	case upgradeOff:
		t.tryStartUpgradeLocked(now)
	case upgradeTrial:
		t.evaluateTrialLocked(now)
	case upgradeUpgraded:
		t.evaluateUpgradedLocked(now)
	}
}

// tryStartUpgradeLocked 在质量条件、Alt-Svc 与冷却都允许时进入 trial。调用方必须持有 stateMu。
func (t *Transport) tryStartUpgradeLocked(now time.Time) {
	blocked, startReason := t.upgradeDecisionLocked(now)
	if blocked != "" {
		if t.blockedReason != blocked {
			// 空闲门控的具体子原因随流量抖动，只在进入/离开 busy 时记日志；最新原因仍在统计快照里。
			if !isProbeIdleBlockedReason(t.blockedReason) || !isProbeIdleBlockedReason(blocked) {
				log.Info("[TRANSPORT] h3 upgrade blocked", "reason", blocked)
			}
			t.blockedReason = blocked
		}
		return
	}
	t.startTrialLocked(now, startReason)
}

// upgradeDecisionLocked 返回未进入 trial 的原因；blocked 为空时 startReason 是要启动的试用类型。
// 调用方必须持有 stateMu。原因描述尽量复用 probeState 的口径，避免与探针状态字段矛盾。
func (t *Transport) upgradeDecisionLocked(now time.Time) (blocked string, startReason upgradeReason) {
	switch {
	case t.h2Down.Load():
		if t.h3Skipped() {
			return "h2 is down; h3 rescue unavailable", reasonNone
		}
		return "h2 is down; using h3 rescue", reasonNone
	case t.probeEndpointUnsupported(now):
		return "probe endpoint unavailable", reasonNone
	case t.h3ProbeCoolingDown(now):
		return "h3 quality probes cooling down", reasonNone
	case now.Before(t.cooldownUntil):
		return "waiting for upgrade cooldown", reasonNone
	case t.cfg.AltSvc == nil || !t.cfg.AltSvc.AdvertisedH3(now):
		return "server does not advertise h3", reasonNone
	case t.h3Skipped():
		return "h3 is unavailable", reasonNone
	}
	if h2ProbeDegraded(&t.quality.h2, now) {
		// 升级判定以 /v3/probe 为前提：必须已有 h3 的健康探针结果，不能把新流交给未经验证的路径。
		if !h3ProbeReady(&t.quality.h3, now) {
			if reason := t.upgradeProbeIdleBlockLocked(now); reason != "" {
				return reason, reasonNone
			}
			return h3ProbeBlockedReason(&t.quality.h3, now), reasonNone
		}
		return "", reasonRepair
	}
	p2, p3, ok := probePairFresh(t.quality.h2, t.quality.h3, now)
	if !ok {
		if reason := t.upgradeProbeIdleBlockLocked(now); reason != "" {
			return reason, reasonNone
		}
		return pairProbeBlockedReason(&t.quality.h2, &t.quality.h3, now), reasonNone
	}
	if !probeAboveFloor(p3) {
		return "h3 probe below the quality floor", reasonNone
	}
	if !betterQuality(p2, p3) {
		return "h3 is not clearly better than h2", reasonNone
	}
	return "", reasonOpportunity
}

// upgradeProbeIdleBlockLocked 返回等待新质量探针时被空闲门控挡住的具体原因；探针已到期且
// 没有其它调度阻塞时才归因到空闲门控。调用方必须持有 stateMu。
func (t *Transport) upgradeProbeIdleBlockLocked(now time.Time) string {
	if upgradePhase(t.upgrade.Load()) != upgradeOff {
		return ""
	}
	gate := t.probeLaunchGateLocked(now, false)
	if !gate.ready || gate.startupForce || gate.retryForce {
		return ""
	}
	return gate.idleBlock
}

// h3ProbeBlockedReason 复述 h3ProbeReady 拒绝的那份探针证据；调用方已确认 h3ProbeReady 为 false。
func h3ProbeBlockedReason(p *pathState, now time.Time) string {
	switch p.probeState(now) {
	case "inconclusive":
		return "h3 probe was inconclusive"
	case "failed":
		return "h3 probe failed"
	case "ok":
		if !probeAboveFloor(p.probe) {
			return "h3 probe below the quality floor"
		}
	}
	return "waiting for a fresh h3 probe"
}

// pairProbeBlockedReason 复述 probePairFresh 拒绝的原因：单个路径的状态优先于缺少配对轮次。
func pairProbeBlockedReason(h2, h3 *pathState, now time.Time) string {
	s2, s3 := h2.probeState(now), h3.probeState(now)
	switch {
	case s2 == "inconclusive":
		return "h2 probe was inconclusive"
	case s3 == "inconclusive":
		return "h3 probe was inconclusive"
	case s2 == "failed":
		return "h2 probe failed"
	case s3 == "failed":
		return "h3 probe failed"
	case s2 != "ok":
		return "waiting for a fresh h2 probe"
	case s3 != "ok":
		return "waiting for a fresh h3 probe"
	default:
		return "waiting for a paired h2/h3 probe"
	}
}

// startTrialLocked 初始化 trial 状态并把当前探针轮次标记为已消费，避免触发本次 trial 的
// 探针被立即重复计为第一次确认。
func (t *Transport) startTrialLocked(now time.Time, reason upgradeReason) {
	trial := trialState{
		reason:    reason,
		startedAt: now,
		until:     now.Add(config.H3UpgradeTrialTimeout),
	}
	trial.lastProbeRound = max(t.quality.h2.probe.round, t.quality.h3.probe.round)
	t.trial = trial
	t.upgradeFailStreak = 0
	t.retryProbePending = false
	t.resetProbeRetryLocked()
	t.h3Failures.Store(0)
	t.upgradeEpoch.Add(1)
	t.upgradeReason.Store(int32(reason))
	t.upgrade.Store(int32(upgradeTrial))
	t.blockedReason = ""
	t.nextProbeAt = now.Add(t.trialProbeInterval)
	log.Info("[TRANSPORT] h3 upgrade trial started",
		"reason", reason.String(),
		"timeout", config.H3UpgradeTrialTimeout)
}

// evaluateTrialLocked 消费新的探针轮次并判定保留/拒绝。调用方必须持有 stateMu。
func (t *Transport) evaluateTrialLocked(now time.Time) {
	// 修复型的前提是 h2 仍处于探针确认的劣化状态：只有新鲜的 h2 成功探针达到健康线才算恢复，
	// 无结论或过期证据不能结束试用。
	if t.trial.reason == reasonRepair && h2ProbeHealthy(&t.quality.h2, now) {
		t.revertUpgradeLocked(now, "h2 probe recovered during repair trial", 0)
		return
	}
	if !now.Before(t.trial.until) {
		t.revertUpgradeLocked(now, "trial ended without enough evidence", config.H3UpgradeCooldown)
		return
	}
	pair := func() (qualitySample, qualitySample, bool) {
		p2, p3, ok := probePairFresh(t.quality.h2, t.quality.h3, now)
		if !ok || p2.round <= t.trial.lastProbeRound {
			return qualitySample{}, qualitySample{}, false
		}
		return p2, p3, true
	}

	if t.trial.reason == reasonOpportunity {
		p2, p3, ok := pair()
		if !ok {
			return
		}
		t.trial.lastProbeRound = p2.round
		if !probeAboveFloor(p3) {
			return
		}
		t.recordTrialVerdictLocked(now, betterQuality(p2, p3), p3)
		return
	}

	// 修复型：只由 /v3/probe 确认。配对探针以当前 h2 探针为参照；h2 探针持续失败时
	// 允许健康的 h3 探针单独确认，避免低流量下反复超时。
	if p2, p3, ok := pair(); ok {
		t.trial.lastProbeRound = p2.round
		if !probeAboveFloor(p3) {
			return
		}
		t.recordTrialVerdictLocked(now, repairBetter(p3, p2), p3)
		return
	}
	h3Probe := t.quality.h3.probe
	if !t.quality.h3.probeFailed && !t.quality.h3.probeInconclusive && probeFresh(h3Probe, now) &&
		h3Probe.round > t.trial.lastProbeRound && h2ProbeDegraded(&t.quality.h2, now) {
		t.trial.lastProbeRound = h3Probe.round
		if !probeAboveFloor(h3Probe) {
			return
		}
		ref := qualitySample{}
		if !t.quality.h2.probeFailed && probeFresh(t.quality.h2.probe, now) {
			ref = t.quality.h2.probe
		}
		t.recordTrialVerdictLocked(now, repairBetter(h3Probe, ref), h3Probe)
	}
}

// recordTrialVerdictLocked 任一轮有利立即晋升；未达标累计 H3UpgradeRevertSamples 轮后回退。
func (t *Transport) recordTrialVerdictLocked(now time.Time, favorable bool, h3Sample qualitySample) {
	if favorable {
		t.trial.confirm++
		t.promoteUpgradeLocked(now, h3Sample)
		return
	}
	t.trial.reject++
	if t.trial.reject >= config.H3UpgradeRevertSamples {
		t.revertUpgradeLocked(now, "h3 did not meet the quality threshold", config.H3UpgradeCooldown)
	}
}

func (t *Transport) promoteUpgradeLocked(now time.Time, h3 qualitySample) {
	reason := t.trial.reason
	t.upgrade.Store(int32(upgradeUpgraded))
	t.upgraded = upgradedState{lastProbeRound: t.trial.lastProbeRound}
	t.h3Failures.Store(0)
	t.lastTrial = t.trial
	t.trial = trialState{}
	t.retryProbePending = false
	t.resetProbeRetryLocked()
	t.nextProbeAt = now.Add(t.reviewInterval)
	log.Info("[TRANSPORT] h3 upgrade confirmed by quality",
		"reason", reason.String(),
		"h3_kb_s", int64(h3.goodputBPS/1024),
		"h3_rtt_ms", h3.rtt.Milliseconds())
}

// evaluateUpgradedLocked 用后台探针持续复核：h2 达到测速下限且 h3 不再明显更优（连续两轮）时
// 回退 h2。下限外的慢速样本不参与切换；探针失败等故障回退由 applyProbeRoundLocked 处理。
func (t *Transport) evaluateUpgradedLocked(now time.Time) {
	p2, p3, ok := probePairFresh(t.quality.h2, t.quality.h3, now)
	if !ok || p2.round <= t.upgraded.lastProbeRound {
		return
	}
	t.upgraded.lastProbeRound = p2.round
	h2AtFloor := probeAboveFloor(p2)
	h3Better := betterQuality(p2, p3)
	if !h2AtFloor || h3Better {
		t.upgraded.notBetterStreak = 0
		return
	}
	t.upgraded.notBetterStreak++
	if t.upgraded.notBetterStreak >= config.H3UpgradeConfirmSamples {
		t.revertUpgradeLocked(now, "h2 recovered and h3 is not clearly better", 0)
	}
}

// revertUpgradeLocked 回到 h2：清空 trial/upgraded 状态。cooldown>0 时进入升级冷却，
// 下一次质量探针取冷却结束与常态节拍的较早者并豁免一次空闲门控；冷却只阻止进入 trial，探针仍可先取证。
// 调用方必须持有 stateMu。
func (t *Transport) revertUpgradeLocked(now time.Time, reason string, cooldown time.Duration) {
	phase := upgradePhase(t.upgrade.Swap(int32(upgradeOff)))
	if phase == upgradeTrial {
		t.lastTrial = t.trial
	}
	t.upgradeReason.Store(int32(reasonNone))
	t.trial = trialState{}
	t.upgraded = upgradedState{}
	t.upgradeFailStreak = 0
	t.probeUrgentPending = false
	t.h3Failures.Store(0)
	t.upgradeEpoch.Add(1)
	t.retryProbePending = false
	t.resetProbeRetryLocked()
	nextProbeAt := now.Add(t.probeInterval)
	if cooldown > 0 {
		deadline := now.Add(cooldown)
		t.cooldownUntil = deadline
		if deadline.Before(nextProbeAt) {
			nextProbeAt = deadline
		}
		t.retryProbePending = true
	}
	t.nextProbeAt = nextProbeAt
	if phase == upgradeOff {
		return
	}
	t.lastExitReason = reason
	log.Info("[TRANSPORT] leaving the h3 upgrade, back to h2",
		"phase", phase.String(), "reason", reason, "cooldown", cooldown)
}

// abandonUpgrade 在升级相位里遇到 h3 不可用或开流失败时退回 h2 并进入升级冷却。只有当前相位
// 仍属于该 epoch 时才生效，旧请求的失败不能撤销新 trial/保留态或覆盖当前冷却。
func (t *Transport) abandonUpgrade(epoch uint64, reason string) {
	t.stateMu.Lock()
	defer t.stateMu.Unlock()
	if upgradePhase(t.upgrade.Load()) == upgradeOff || t.upgradeEpoch.Load() != epoch {
		return
	}
	t.revertUpgradeLocked(time.Now(), reason, config.H3UpgradeCooldown)
}

// observeUpgradeResult 消费升级流的首个真实结果：成功清零，连续传输失败达到阈值只请求即时探针；
// 不直接撤销升级或设置冷却，是否降级由成对探针的归因结果决定。
func (t *Transport) observeUpgradeResult(epoch uint64, ok bool) {
	t.stateMu.Lock()
	defer t.stateMu.Unlock()
	if upgradePhase(t.upgrade.Load()) == upgradeOff || t.upgradeEpoch.Load() != epoch || t.h2Down.Load() {
		return
	}
	if ok {
		t.upgradeFailStreak = 0
		return
	}
	if t.upgradeFailStreak < config.H3UpgradeStreamFailThreshold {
		t.upgradeFailStreak++
		if t.upgradeFailStreak < config.H3UpgradeStreamFailThreshold {
			return
		}
	}
	if t.requestUpgradeProbeLocked(time.Now()) {
		t.upgradeFailStreak = 0
	}
}

// requestUpgradeProbeLocked 请求一轮故障归因探针，由 maybeLaunchProbeLocked 在下一判定周期发起。
// 最小间隔避免真实流持续失败而探针成功时反复重探；在飞探针或限流退避不满足时返回 false，
// 调用方保留失败计数，等待下一次失败或探针结束后重试。
func (t *Transport) requestUpgradeProbeLocked(now time.Time) bool {
	if t.probeUrgentPending {
		return true
	}
	if t.probeInFlight {
		return false
	}
	if now.Before(t.probeUrgentBackoffUntil) {
		return false
	}
	if !t.lastProbeAt.IsZero() && now.Sub(t.lastProbeAt) < config.H3UpgradeStreamProbeMinInterval {
		return false
	}
	t.probeUrgentPending = true
	t.nextProbeAt = time.Time{}
	return true
}

// retryRetainedUpgradeProbeLocked 在探针结束后重放飞行期间因 probeInFlight 被拒绝的
// upgradeFailStreak。仍在最小间隔或 urgent 短退避内时挂起请求并把截止时间排到最早可发起
// 时刻，由后续判定周期自动重试，不依赖新的真实流失败。调用方必须持有 stateMu。
func (t *Transport) retryRetainedUpgradeProbeLocked(now time.Time) {
	if upgradePhase(t.upgrade.Load()) == upgradeOff || t.h2Down.Load() || t.probeUrgentPending ||
		t.upgradeFailStreak < config.H3UpgradeStreamFailThreshold {
		return
	}
	if t.requestUpgradeProbeLocked(now) {
		t.upgradeFailStreak = 0
		return
	}
	at := t.lastProbeAt.Add(config.H3UpgradeStreamProbeMinInterval)
	if t.probeUrgentBackoffUntil.After(at) {
		at = t.probeUrgentBackoffUntil
	}
	if at.After(now) {
		t.probeUrgentBackoffUntil = at
	}
	t.probeUrgentPending = true
}

func (t *Transport) clearNetworkSoftStateLocked() {
	t.clearH3RescueStateLocked()
	t.h3ProbeCooldownUntil.Store(0)
	t.h3ProbeFailStreak = 0
	t.cooldownUntil = time.Time{}
	t.upgradeFailStreak = 0
	t.retryProbePending = false
	t.resetProbeRetryLocked()
}

// startPathHeal 在成对探针确认 h2/h3 同时失败后，用轻量存活探测寻找恢复时机。
// 它不改变常态探针排期，直到任一路径有响应才要求一轮完整质量探针复核。
func (t *Transport) startPathHeal() {
	if t.closing() {
		return
	}
	if t.h2Down.Load() || !t.pathDown.Load() || !t.hasProbeEndpoint() {
		t.wakePathHeal()
		return
	}
	if !t.pathHealRunning.CompareAndSwap(false, true) {
		t.wakePathHeal()
		return
	}
	go t.pathHealLoop()
}

func (t *Transport) pathHealLoop() {
	seq := t.pathHealBackoff
	if len(seq) == 0 {
		seq = config.H3PathHealBackoff
	}
	for len(seq) > 0 && !t.closing() {
		t.stateMu.Lock()
		if !t.pathDown.Load() || t.h2Down.Load() {
			t.stateMu.Unlock()
			break
		}
		epoch := t.pathEpoch
		attempt := t.pathHealAttempt
		t.stateMu.Unlock()
		idx := max(attempt-1, 0)
		delay := seq[min(idx, len(seq)-1)]
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-t.pathHealWake:
				timer.Stop()
				continue
			case <-t.done:
				timer.Stop()
				t.pathHealRunning.Store(false)
				return
			}
		}
		if t.closing() {
			break
		}
		t.stateMu.Lock()
		if !t.pathDown.Load() || t.h2Down.Load() {
			t.stateMu.Unlock()
			break
		}
		if t.pathEpoch != epoch || t.pathHealAttempt != attempt {
			t.stateMu.Unlock()
			continue
		}
		t.stateMu.Unlock()
		h2OK := t.probeLiveness(t.cfg.Primary)
		h3OK := false
		if !h2OK && !t.h3Unsupported.Load() {
			secondary, err := t.secondaryTransport()
			if err != nil {
				t.markH3Unsupported(err)
			} else if t.probeLiveness(secondary) {
				h3OK = true
			}
		}
		if h2OK || h3OK {
			if t.finishPathHeal(epoch) {
				break
			}
			continue
		}
		t.stateMu.Lock()
		current := t.pathEpoch == epoch && t.pathDown.Load() && !t.h2Down.Load() && !t.closing()
		if current && len(seq) > 0 {
			t.pathHealAttempt = min(t.pathHealAttempt+1, len(seq))
		}
		t.stateMu.Unlock()
		if !current {
			continue
		}
		t.recyclePrimaryIdle()
		t.recycleSecondaryIdle()
	}
	t.pathHealRunning.Store(false)
	if !t.closing() && t.pathDown.Load() && !t.h2Down.Load() {
		t.startPathHeal()
	}
}

func (t *Transport) finishPathHeal(epoch uint64) bool {
	t.stateMu.Lock()
	if t.closing() || t.h2Down.Load() || !t.pathDown.Load() || t.pathEpoch != epoch {
		t.stateMu.Unlock()
		return false
	}
	t.stateMu.Unlock()
	// 旧空闲连接先于恢复状态发布回收，避免新请求在窗口里继续复用旧网络上的连接。
	t.CloseIdle()
	t.stateMu.Lock()
	if t.closing() || t.h2Down.Load() || !t.pathDown.Load() || t.pathEpoch != epoch {
		t.stateMu.Unlock()
		return false
	}
	t.clearNetworkSoftStateLocked()
	t.healProbePending = true
	t.nextProbeAt = time.Time{}
	t.pathDown.Store(false)
	t.pathEpoch++
	t.pathHealAttempt = 0
	t.stateMu.Unlock()
	log.Debug("[TRANSPORT] path liveness recovered, revalidating h3 upgrade")
	return true
}

// noteH2Recovered 在 h2 救援探测成功后清掉旧的 h2 探针证据，让升级判定尽快重新采样。
func (t *Transport) noteH2Recovered() {
	t.stateMu.Lock()
	t.quality.h2.probe = qualitySample{}
	t.quality.h2.probeFailed = false
	t.quality.h2.probeFailedAt = time.Time{}
	t.quality.h2.probeInconclusive = false
	t.clearNetworkSoftStateLocked()
	t.pathEpoch++
	t.pathDown.Store(false)
	t.pathHealAttempt = 0
	t.healProbePending = true
	t.nextProbeAt = time.Time{}
	t.stateMu.Unlock()
	t.wakePathHeal()
	t.wakeH3Recovery()
}

// probeScheduleAtLocked 计算对外可见的下一次质量探针时间：与 maybeLaunchProbeLocked 使用同一组
// 门禁，取内部节流点与各冷却截止时间的较晚者。探针执行中或已到期待空闲门控时没有未来排期，
// 返回零值；调用方必须持有 stateMu。
func (t *Transport) probeScheduleAtLocked(now time.Time) time.Time {
	if t.probeInFlight || t.h2Down.Load() || t.h3Unsupported.Load() ||
		t.cfg.ProbeEndpoint == "" || t.cfg.ProbeToken == "" {
		return time.Time{}
	}
	if upgradePhase(t.upgrade.Load()) == upgradeOff &&
		(t.cfg.AltSvc == nil || !t.cfg.AltSvc.AdvertisedH3(now)) {
		return time.Time{}
	}
	at := t.nextProbeAt
	if t.probeUrgentPending {
		// 待办的故障归因探针只受自己的短退避约束；真实流失败时若仍挂起，对外应展示
		// 这个更早的下一次探针时刻，而不是周期探针的排期。
		at = t.probeUrgentBackoffUntil
	} else if t.probeBackoffUntil.After(at) {
		at = t.probeBackoffUntil
	}
	nowNano := now.UnixNano()
	for _, until := range []int64{
		t.probeUnsupportedUntil.Load(),
		t.h3CooldownUntil.Load(),
		t.h3ProbeCooldownUntil.Load(),
	} {
		if until == 0 || nowNano >= until {
			continue
		}
		if deadline := time.Unix(0, until); at.IsZero() || deadline.After(at) {
			at = deadline
		}
	}
	if !at.After(now) {
		return time.Time{}
	}
	return at
}

// upgradeStats 导出 /stats 的升级诊断快照。
func (t *Transport) upgradeStats() *transport.H3UpgradeStats {
	now := time.Now()
	t.stateMu.Lock()
	phase := upgradePhase(t.upgrade.Load())
	reason := upgradeReason(t.upgradeReason.Load())
	h2, h3 := t.quality.h2, t.quality.h3
	idleSkips := t.probeIdleSkips
	lastExit := t.lastExitReason
	trial := t.trial
	if phase != upgradeTrial {
		trial = t.lastTrial
	}
	lastProbeAt := t.lastProbeAt
	probeRound := t.probeRound
	blocked := ""
	if phase == upgradeOff {
		blocked, _ = t.upgradeDecisionLocked(now)
	}
	nextProbeAt := t.probeScheduleAtLocked(now)
	cooldownUntil := t.cooldownUntil
	probeUnsupported := t.probeEndpointUnsupported(now)
	t.stateMu.Unlock()

	st := &transport.H3UpgradeStats{
		Phase:            phase.String(),
		Reason:           reason.String(),
		ProbeUnsupported: probeUnsupported,
		ProbeFloorBPS:    int64(config.H3UpgradeMinGoodput),
	}
	st.H2ProbeStatus = h2.probeState(now)
	st.H3ProbeStatus = h3.probeState(now)
	st.ProbeIdleSkips = idleSkips
	st.LastExitReason = lastExit
	st.BlockedReason = blocked
	if !trial.startedAt.IsZero() {
		startedAt := trial.startedAt.In(config.ChinaLocation())
		st.TrialStartedAt = &startedAt
	}
	st.TrialConfirm = trial.confirm
	st.TrialReject = trial.reject
	if !lastProbeAt.IsZero() {
		lastProbeAt = lastProbeAt.In(config.ChinaLocation())
		st.LastProbeAt = &lastProbeAt
	}
	st.ProbeRound = probeRound
	if !nextProbeAt.IsZero() {
		nextProbeAt = nextProbeAt.In(config.ChinaLocation())
		st.NextProbeAt = &nextProbeAt
	}
	if now.Before(cooldownUntil) {
		st.CooldownMS = cooldownUntil.Sub(now).Milliseconds()
	}
	var s2, s3 qualitySample
	if p2, p3, ok := probePairFresh(h2, h3, now); ok {
		st.ProbePaired = true
		s2, s3 = p2, p3
	} else {
		if probeFresh(h2.probe, now) {
			s2 = h2.probe
		}
		if probeFresh(h3.probe, now) {
			s3 = h3.probe
		}
	}
	st.H2GoodputBPS = s2.goodputBPS
	st.H3GoodputBPS = s3.goodputBPS
	st.H2RTTMs = durationMillis(s2.rtt)
	st.H3RTTMs = durationMillis(s3.rtt)
	return st
}

func durationMillis(d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return float64(d.Microseconds()) / 1000.0
}
