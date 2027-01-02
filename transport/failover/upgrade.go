package failover

import (
	"strings"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/diag"
)

// upgradePhase 是 auto 模式 h3 升级的相位：off 是默认的 h2 主路径；trial 用成对探针
// 验证 h3；upgraded 是质量确认后保留 h3，不再周期复核，仅由 h3 故障归因或不可用事件回退。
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

// reducer 是一次锁内状态迁移的上下文：env 是锁外采集的观测值，effects 由管理循环执行。
type reducer struct {
	c       *controller
	s       *state
	env     env
	effects []effect
}

func (r *reducer) add(e effect) { r.effects = append(r.effects, e) }
func (r *reducer) stat(k statKind) {
	r.add(statEffect{kind: k})
}
func (r *reducer) debug(msg string, args ...any) {
	r.add(logEffect{level: logDebug, msg: msg, args: args})
}
func (r *reducer) info(msg string, args ...any) {
	r.add(logEffect{level: logInfo, msg: msg, args: args})
}
func (r *reducer) warn(msg string, args ...any) {
	r.add(logEffect{level: logWarn, msg: msg, args: args})
}
func (r *reducer) nextTaskID() uint64 {
	r.s.taskSeq++
	return r.s.taskSeq
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (c *controller) probeIntervalForPhase(phase upgradePhase) (interval, maxBackoff time.Duration) {
	switch phase {
	case upgradeTrial:
		return c.trialProbeInterval, config.H3UpgradeProbeMaxBackoff
	case upgradeUpgraded:
		return c.reviewInterval, max(2*c.reviewInterval, config.H3UpgradeProbeMaxBackoff)
	default:
		return c.probeInterval, config.H3UpgradeProbeMaxBackoff
	}
}

func (c *controller) pathHealSeq() []time.Duration {
	if len(c.pathHealBackoff) == 0 {
		return config.H3PathHealBackoff
	}
	return c.pathHealBackoff
}

func h3CoolingDownAt(s *state, now time.Time) bool {
	return !s.h3CooldownUntil.IsZero() && now.Before(s.h3CooldownUntil)
}

// h3RescueUnavailableAt 报告 h3 救援当前是否不可用：时间冷却、存活探测在飞或旧空闲连接
// 尚未清理完成时都不能把新流交给 h3，避免复用尚未回收的旧连接。
func h3RescueUnavailableAt(s *state, now time.Time) bool {
	return s.h3Unsupported || h3CoolingDownAt(s, now) || s.recoveringH3 || s.cleaning[recoveryH3] != nil
}

func h3ProbeCoolingDownAt(s *state, now time.Time) bool {
	return !s.h3ProbeCooldownUntil.IsZero() && now.Before(s.h3ProbeCooldownUntil)
}

func probeEndpointUnsupportedAt(s *state, now time.Time) bool {
	return !s.probeUnsupportedUntil.IsZero() && now.Before(s.probeUnsupportedUntil)
}

func (r *reducer) h3Skipped() bool {
	return h3RescueUnavailableAt(r.s, r.env.now)
}

const probeIdleBusyPrefix = "client busy: "

func isProbeIdleBlockedReason(reason string) bool {
	return strings.HasPrefix(reason, probeIdleBusyPrefix)
}

// probeLaunchGate 是探针发起门禁的判定结果：ready 表示公共门禁都通过且排期已到；
// bypassIdle 表示本轮探针豁免空闲门控；非 urgent 且未豁免时 idleBlock 必须为空才放行。
type probeLaunchGate struct {
	ready        bool
	startupForce bool
	retryForce   bool
	healForce    bool
	slowForce    bool
	h3Allowed    bool
	bypassIdle   bool
	// retryAt 只在该轮不是被事件门禁挡住、而是尚有未来时间门禁时非零，供排期视图复用。
	retryAt time.Time
}

// h3ProbeAllowedAt 报告当前是否允许测 h3：off 相位还必须由服务端 Alt-Svc 宣告本端口 h3。
// h2 的常态探测不依赖这个结果，h3 不可用时 h2 仍继续测速。
func h3ProbeAllowedAt(s *state, c *controller, en env) bool {
	if !c.hasProbeEndpoint() || s.h3Unsupported || h3RescueUnavailableAt(s, en.now) ||
		h3ProbeCoolingDownAt(s, en.now) || probeEndpointUnsupportedAt(s, en.now) {
		return false
	}
	return s.upgrade != upgradeOff || en.advertisedH3
}

// h3ShortTermUnavailable 报告 off 相位 h3 当前不可测是否只源于短时冷却或恢复任务
// （h3 救援冷却、h3 探针冷却、恢复清理在飞）：这类不可用结束后 h3 会重新可用，慢证据
// 待办与 ack 应保留到那时；h3 unsupported、探针端点不可用、Alt-Svc 未宣告等不可用由调用方
// 清掉慢证据状态，避免待办一直卡住 h2 常态探针。
func h3ShortTermUnavailable(s *state, c *controller, en env) bool {
	if !c.hasProbeEndpoint() || s.h3Unsupported || probeEndpointUnsupportedAt(s, en.now) {
		return false
	}
	if s.upgrade == upgradeOff && !en.advertisedH3 {
		return false
	}
	return h3RescueUnavailableAt(s, en.now) || h3ProbeCoolingDownAt(s, en.now)
}

// probeLaunchGateOf 是探针发起与下一次排期的唯一门禁实现：公共/事件门禁立即返回，
// 时间门禁（节流、退避、冷却）统一算出截止时间；空闲门控只由实际发起/升级诊断计算，
// 排期视图不触发传输统计查询。
func probeLaunchGateOf(s *state, c *controller, en env, urgent bool) probeLaunchGate {
	now := en.now
	if s.probeInFlight || s.h2Down || !c.hasProbeEndpoint() {
		return probeLaunchGate{}
	}
	phase := s.upgrade
	if phase == upgradeOff && !en.advertisedH3 && !s.h3Seen {
		return probeLaunchGate{}
	}
	if !urgent && s.probeUrgentPending {
		// 周期探针让位给待办的故障归因探针；排期视图以 urgent 方式调用本函数。
		return probeLaunchGate{}
	}
	h3Allowed := h3ProbeAllowedAt(s, c, en)
	h3Required := urgent || s.startupProbePending || s.retryProbePending || s.healProbePending ||
		s.slowProbePending || phase == upgradeTrial || phase == upgradeUpgraded
	if h3Required && !h3Allowed {
		return probeLaunchGate{}
	}
	deadline := time.Time{}
	addDeadline := func(at time.Time) {
		if !at.IsZero() && (deadline.IsZero() || at.After(deadline)) {
			deadline = at
		}
	}
	if urgent {
		addDeadline(s.probeUrgentBackoffUntil)
	} else {
		addDeadline(s.probeBackoffUntil)
		if !s.healProbePending && !s.slowProbePending {
			// healForce 的复核与慢证据触发的复测由事件立即发起，不等待周期排期；但速率退避与冷却仍生效。
			addDeadline(s.nextProbeAt)
		}
	}
	addDeadline(s.probeUnsupportedUntil)
	if h3Required {
		addDeadline(s.h3CooldownUntil)
		addDeadline(s.h3ProbeCooldownUntil)
	}
	if deadline.After(now) {
		return probeLaunchGate{retryAt: deadline, h3Allowed: h3Allowed}
	}
	if urgent {
		return probeLaunchGate{ready: true, bypassIdle: true, h3Allowed: h3Allowed}
	}
	if s.healProbePending {
		return probeLaunchGate{
			ready: true, healForce: true, slowForce: s.slowProbePending,
			bypassIdle: true, h3Allowed: h3Allowed,
		}
	}
	if phase == upgradeOff && (s.startupProbePending || s.retryProbePending || s.slowProbePending) {
		return probeLaunchGate{
			ready:        true,
			startupForce: s.startupProbePending,
			retryForce:   s.retryProbePending,
			slowForce:    s.slowProbePending,
			h3Allowed:    h3Allowed,
			bypassIdle:   true,
		}
	}
	if phase == upgradeTrial {
		return probeLaunchGate{ready: true, bypassIdle: true, h3Allowed: h3Allowed}
	}
	if phase == upgradeUpgraded {
		// 升级成功后不再做周期复核；只有 urgent 归因探针和恢复后的 heal 复核能到这里。
		return probeLaunchGate{}
	}
	return probeLaunchGate{ready: true, h3Allowed: h3Allowed}
}

func (r *reducer) tick() {
	if r.s.closed {
		return
	}
	r.maybeLaunchProbe()
	r.evaluatePhase()
}

// maybeLaunchProbe 在需要时发起探针：启动首轮、trial 确认和故障归因探针做 h2/h3 成对测量；
// off 常态只先测 h2，h2 低于阈值或失败时由同一任务追加 h3；upgraded 不再做周期复核。
// 启动首轮、trial 确认、试用冷却后的重试、故障恢复复核与 h2 慢证据触发跳过空闲门控，
// 避免繁忙流量挡住能力验证、重试与劣化复测。
func (r *reducer) maybeLaunchProbe() {
	s := r.s
	now := r.env.now
	if r.env.advertisedH3 {
		s.h3Seen = true
	}
	if s.upgrade == upgradeOff && !h3ProbeAllowedAt(s, r.c, r.env) {
		// h3 不可用时不能在 off 态留下一次性待办：否则 h2 的常态测速也会被 h3Required 卡住。
		// 短时冷却（h3 探针/救援冷却、恢复任务在飞）结束后 h3 会重新可用，慢证据待办与 ack
		// 保留到那时；只有确实不可用才清掉。
		s.retryProbePending = false
		s.healProbePending = false
		s.probeUrgentPending = false
		if !h3ShortTermUnavailable(s, r.c, r.env) {
			s.slowProbePending = false
			s.slowProbeAcked = false
		}
		if s.h3Seen {
			// 已经宣告过 h3 后当前不可用（如 Alt-Svc 过期），不再保留启动首轮判定，避免永久阻塞 h2。
			s.startupProbePending = false
		}
		r.resetProbeRetry()
	}
	urgent := s.probeUrgentPending
	gate := probeLaunchGateOf(s, r.c, r.env, urgent)
	if !gate.ready {
		return
	}
	if !gate.bypassIdle && r.env.idleBlock != "" {
		s.probeIdleSkips++
		return
	}
	phase := s.upgrade
	interval, _ := r.c.probeIntervalForPhase(phase)
	retryH3 := s.h3RetryPending
	mode := probeModeOf(s)
	if urgent {
		s.probeUrgentPending = false
		s.upgradeFailStreak = 0
	}
	if gate.startupForce {
		s.startupProbePending = false
	}
	if gate.retryForce {
		s.retryProbePending = false
	}
	if gate.healForce {
		s.healProbePending = false
	}
	if gate.slowForce {
		s.slowProbePending = false
	}
	if retryH3 {
		s.h3RetryPending = false
	}
	s.probeInFlight = true
	s.probeRound++
	round := s.probeRound
	s.lastProbeAt = now
	if phase == upgradeUpgraded {
		s.nextProbeAt = time.Time{}
	} else {
		s.nextProbeAt = now.Add(interval)
	}
	launch := probeRoundLaunch{phase: phase, epoch: s.upgradeEpoch, evidence: s.probeEvidence, startup: gate.startupForce}
	task := probeTask{
		id:         r.nextTaskID(),
		round:      round,
		urgent:     urgent,
		bypassIdle: gate.bypassIdle,
		mode:       mode,
		h3Allowed:  gate.h3Allowed,
		launch:     launch,
	}
	s.probeTaskID = task.id
	r.add(launchProbeEffect{task: task})
}

// probeModeOf 返回下一轮质量探针的形态：off 常态先测 h2，只有强制重试/归因或升级相位才成对测量。
func probeModeOf(s *state) probeMode {
	if s.upgrade != upgradeOff {
		return probeBoth
	}
	if s.probeUrgentPending || s.startupProbePending || s.retryProbePending || s.healProbePending ||
		s.slowProbePending || s.h3RetryPending {
		return probeBoth
	}
	return probeH2First
}

// probeModeName 把探针形态映射为诊断值：h3 当前不可用时，无论原定优先还是成对，该轮都只测 h2。
func probeModeName(mode probeMode, h3Allowed bool) string {
	if !h3Allowed {
		return "h2_only"
	}
	if mode == probeBoth {
		return "h2_h3_paired"
	}
	return "h2_then_h3_if_degraded"
}

func (r *reducer) probeFinished(ev probeFinished) {
	s := r.s
	if s.closed || !s.probeInFlight || s.probeTaskID != ev.taskID {
		return
	}
	s.probeInFlight = false
	s.probeTaskID = 0
	if ev.launch.evidence != s.probeEvidence {
		return
	}
	if ev.result.aborted {
		s.nextProbeAt = time.Time{}
		return
	}
	if ev.result.h3Err != nil {
		r.h3BecameUnavailable(ev.result.h3Err)
	}
	now := r.env.now
	if ev.result.skipped {
		// 探针期间不再相对空闲：整轮作废并在下个判定周期重试，结果不计入路径质量。
		s.probeIdleSkips++
		s.nextProbeAt = time.Time{}
		r.retryRetainedUpgradeProbe(now)
		return
	}
	r.applyProbeRound(now, ev.round, ev.result.h2, ev.result.h3, ev.urgent, ev.launch, ev.result.h3Skipped)
	r.evaluatePhase()
	r.retryRetainedUpgradeProbe(now)
}

func (r *reducer) attemptOutcome(ev attemptOutcome) {
	switch ev.kind {
	case outcomeH2Failed:
		r.onH2Failed(ev.stamp, ev.cause)
	case outcomeRescue:
		r.observeRescue(ev.stamp, ev.ok)
	case outcomeUpgrade:
		if ev.hard {
			r.observeUpgradeHardFailure(ev.stamp)
		} else {
			r.observeUpgradeResult(ev.stamp, ev.ok)
		}
	}
}

func (r *reducer) onH2Failed(stamp routeStamp, cause error) {
	s := r.s
	now := r.env.now
	if s.h2Down || s.h2DownGen != stamp.h2Gen {
		return
	}
	s.h2DownGen++
	s.h2Down = true
	s.cooldownUntil = time.Time{}
	s.pathEpoch++
	s.pathDown = false
	s.slowProbePending = false
	s.slowProbeAcked = false
	s.slowProbeThrottleUntil = time.Time{}
	r.invalidateProbeEvidence()
	r.stopPathHeal()
	r.revertUpgrade(now, "h2 transport failed", 0)
	r.stat(statH2Down)
	r.warn("[TRANSPORT] h2 transport failed, falling back to h3", "err", errString(cause))
	if !s.recovering {
		s.h2RecoveryAttempt = 0
		s.h2RecoveryTaskID = 0
		s.h2RecoveryDueAt = time.Time{}
		r.scheduleH2RecoveryAfter(now)
	}
}

// observeRescue 把救援流的首个结果变成 h3 的可用性信号：拿到响应即清零，连续失败
// 达到阈值就暂停 h3。救援流的 Open 不等握手，没有这一层的话服务端没开 h3 或 UDP 被
// 封锁时，负缓存永远不生效。
func (r *reducer) observeRescue(stamp routeStamp, ok bool) {
	s := r.s
	now := r.env.now
	// 相位、h2Down 与代次检查必须和计数在同一把锁内完成：否则旧 h2Down 阶段的救援结果
	// 会插进新 trial 计数，或在 h2 恢复后累加失败并触发救援冷却。
	if s.upgrade != upgradeOff || !s.h2Down || s.h2DownGen != stamp.h2Gen {
		return
	}
	if ok {
		r.stat(statH3RescueOK)
		s.h3Failures = 0
		if s.cleaning[recoveryH3] != nil {
			// 恢复清理仍在执行：成功只能作废本次判定的发布时机，不能取消清理或提前清冷却。
			return
		}
		if s.recoveringH3 && s.h3RecoveryTaskID != 0 {
			// 真实救援流已经证明 h3 可用：停止存活探测，改走“清理完成后再发布”的路径。
			r.beginH3RescueCleanup()
			return
		}
		r.clearH3RescueState()
		return
	}
	r.stat(statH3RescueFail)
	s.h3Failures++
	if s.h3Failures < config.HTTP3RescueFailThreshold {
		return
	}
	s.h3Failures = 0
	cooldown := r.armH3RescueCooldown(now)
	r.warn("[TRANSPORT] h3 rescue keeps failing, pausing h3", "cooldown", cooldown)
}

func nextH3RescueCooldown(prev time.Duration) time.Duration {
	if prev <= 0 {
		return config.HTTP3RescueCooldownBase
	}
	return min(prev*2, config.HTTP3RescueCooldownMax)
}

func (r *reducer) armH3RescueCooldown(now time.Time) time.Duration {
	s := r.s
	s.h3RescueEpoch++
	s.h3RescueBackoff = nextH3RescueCooldown(s.h3RescueBackoff)
	s.h3CooldownUntil = now.Add(s.h3RescueBackoff)
	return s.h3RescueBackoff
}

func (r *reducer) clearH3RescueState() {
	s := r.s
	s.h3RescueEpoch++
	s.h3Failures = 0
	s.h3RescueBackoff = 0
	s.h3CooldownUntil = time.Time{}
	r.cancelH3Recovery()
}

func (r *reducer) cancelH3Recovery() {
	s := r.s
	if s.recoveringH3 && s.h3RecoveryTaskID != 0 {
		r.add(cancelTaskEffect{id: s.h3RecoveryTaskID})
		s.h3RecoveryTaskID = 0
	}
	if clean := s.cleaning[recoveryH3]; clean != nil {
		r.add(cancelTaskEffect{id: clean.id})
		s.cleaning[recoveryH3] = nil
	}
	s.recoveringH3 = false
}

func (r *reducer) h3BecameUnavailable(cause error) {
	s := r.s
	if s.h3Unsupported {
		return
	}
	s.h3Unsupported = true
	s.startupProbePending = false
	s.retryProbePending = false
	s.healProbePending = false
	s.slowProbePending = false
	s.slowProbeAcked = false
	s.slowProbeThrottleUntil = time.Time{}
	s.probeUrgentPending = false
	r.resetProbeRetry()
	r.stat(statH3Unsupported)
	r.warn("[TRANSPORT] h3 transport unavailable on this server, not retrying", "err", errString(cause))
	r.cancelH3Recovery()
}

// beginH3RescueCleanup 进入 h3 救援恢复的清理阶段：保持旧冷却/路由语义，清理完成事件
// 由 reducer 校验代次后再发布恢复。已取消的存活探测不算清理任务，可以被替换。
func (r *reducer) beginH3RescueCleanup() {
	s := r.s
	cleanupID := r.nextTaskID()
	s.cleaning[recoveryH3] = &cleanupState{id: cleanupID, h3RescueEpoch: s.h3RescueEpoch}
	s.recoveringH3 = true
	if s.h3RecoveryTaskID != 0 {
		r.add(cancelTaskEffect{id: s.h3RecoveryTaskID})
		s.h3RecoveryTaskID = 0
	}
	r.add(launchCleanupEffect{task: cleanupTask{id: cleanupID, kind: recoveryH3, scope: idleScope{secondary: true}}})
}

// applyProbeRound 记录一轮探针结果并维护 h3 探针失败冷却。
func (r *reducer) applyProbeRound(now time.Time, round uint64, h2, h3 probeOutcome, urgent bool, launch probeRoundLaunch, h3Skipped bool) {
	s := r.s
	if h3Skipped {
		r.applyH2OnlyProbeRound(now, round, h2)
		return
	}
	if h2.status == probeUnsupported || h3.status == probeUnsupported {
		s.probeUnsupportedUntil = now.Add(config.H3UpgradeProbeUnsupportedCooldown)
		r.info("[TRANSPORT] probe endpoint unavailable, pausing h3 upgrade probes",
			"cooldown", config.H3UpgradeProbeUnsupportedCooldown)
		s.quality.h2.recordProbeInconclusive()
		s.quality.h3.recordProbeInconclusive()
		if s.upgrade != upgradeOff {
			r.revertUpgrade(now, "probe endpoint unavailable", 0)
		}
		return
	}
	s.probeUnsupportedUntil = time.Time{}
	if h2.status == probeRateLimited || h3.status == probeRateLimited {
		phase := s.upgrade
		interval, maxBackoff := r.c.probeIntervalForPhase(phase)
		if s.probeBackoff == 0 {
			s.probeBackoff = interval
		} else {
			s.probeBackoff = min(s.probeBackoff*2, maxBackoff)
		}
		s.nextProbeAt = now.Add(s.probeBackoff)
		s.probeBackoffUntil = s.nextProbeAt
		urgentBackoff := min(s.probeBackoff, config.H3UpgradeProbeUrgentMaxBackoff)
		s.probeUrgentBackoffUntil = now.Add(urgentBackoff)
		if urgent && phase != upgradeOff {
			// 限流不是故障归因结果：保留已请求的 urgent 探针，退避到期后自动重试。
			s.probeUrgentPending = true
		}
		r.debug("[TRANSPORT] h3 upgrade probe rate limited",
			"backoff", s.probeBackoff,
			"urgent_backoff", urgentBackoff)
		return
	}
	r.noteProbePathOutcome(h2, h3)
	if urgent {
		r.applyUrgentProbeResult(now, h2, h3)
		return
	}

	phase := s.upgrade
	switch h2.status {
	case probeOK:
		s.quality.h2.recordProbeSuccess(now, round, h2.rtt, h2.bps)
		r.rearmSlowEvidence(h2.bps)
	case probeFailed:
		s.quality.h2.recordProbeFailure(now, round)
	default:
		s.quality.h2.recordProbeInconclusive()
	}

	switch h3.status {
	case probeOK:
		s.quality.h3.recordProbeSuccess(now, round, h3.rtt, h3.bps)
		r.noteH3ProbeSuccess()
	case probeFailed:
		s.quality.h3.recordProbeFailure(now, round)
		r.noteH3ProbeFailure(now, h2.status == probeOK)
	default:
		s.quality.h3.recordProbeInconclusive()
	}
	offPhase := launch.phase == upgradeOff && phase == upgradeOff && launch.epoch == s.upgradeEpoch
	qualityMiss := r.h3UpgradeQualityMiss(now)
	r.updateProbeRetry(now, offPhase, launch.startup, h2.status, h3.status, qualityMiss)
}

// applyH2OnlyProbeRound 记录只测了 h2 的轮次：h3 未探测，不能写 h3 质量、失败计数或路径结论。
func (r *reducer) applyH2OnlyProbeRound(now time.Time, round uint64, h2 probeOutcome) {
	s := r.s
	// 只测了 h2 的轮次不能保留 h3 重试预算；否则后续机会型升级会被旧计数污染。
	r.resetProbeRetry()
	if h2.status == probeUnsupported {
		s.probeUnsupportedUntil = now.Add(config.H3UpgradeProbeUnsupportedCooldown)
		r.info("[TRANSPORT] probe endpoint unavailable, pausing h3 upgrade probes",
			"cooldown", config.H3UpgradeProbeUnsupportedCooldown)
		s.quality.h2.recordProbeInconclusive()
		s.nextProbeAt = now.Add(config.H3UpgradeProbeUnsupportedCooldown)
		return
	}
	s.probeUnsupportedUntil = time.Time{}
	if h2.status == probeRateLimited {
		if s.probeBackoff == 0 {
			s.probeBackoff = r.c.probeInterval
		} else {
			s.probeBackoff = min(s.probeBackoff*2, config.H3UpgradeProbeMaxBackoff)
		}
		s.nextProbeAt = now.Add(s.probeBackoff)
		s.probeBackoffUntil = s.nextProbeAt
		r.debug("[TRANSPORT] h2 probe rate limited", "backoff", s.probeBackoff)
		return
	}
	r.noteProbePathOutcome(h2, probeOutcome{status: probeInconclusive})
	switch h2.status {
	case probeOK:
		s.quality.h2.recordProbeSuccess(now, round, h2.rtt, h2.bps)
		r.rearmSlowEvidence(h2.bps)
		s.probeBackoff = 0
		s.probeBackoffUntil = time.Time{}
	case probeFailed:
		s.quality.h2.recordProbeFailure(now, round)
	default:
		s.quality.h2.recordProbeInconclusive()
	}
}

func (r *reducer) noteProbePathOutcome(h2, h3 probeOutcome) {
	s := r.s
	if h2.status == probeOK || h3.status == probeOK {
		if s.pathDown {
			if s.cleaning[recoveryPath] != nil {
				// 清理仍在执行：成功不能取消清理或提前清 pathDown，等 cleanupFinished 发布。
			} else {
				// 真实探针已证明路径恢复：同样先回收旧空闲连接，再发布恢复。
				r.beginPathCleanup()
			}
		} else {
			s.pathHealAttempt = 0
			r.stopPathHeal()
		}
	}
	if h2.status == probeFailed && h3.status == probeFailed {
		s.pathEpoch++
		s.pathDown = true
		r.invalidateProbeEvidence()
		if seq := r.c.pathHealSeq(); len(seq) > 0 {
			s.pathHealAttempt = min(s.pathHealAttempt+1, len(seq))
		}
		r.schedulePathHeal(r.env.now)
	}
	if h2.status == probeOK && h3.status == probeFailed {
		// 成对探针确认问题只在 h3 侧时，先收掉旧 QUIC 连接，下一轮探针才不会继续命中同一条连接。
		r.add(closeIdleEffect{scope: idleScope{secondary: true}})
	}
}

// invalidateProbeEvidence 推进质量证据代并取消在飞探针；旧结果到达时只归还任务占位。
func (r *reducer) invalidateProbeEvidence() {
	s := r.s
	s.probeEvidence++
	if s.probeTaskID != 0 {
		r.add(cancelTaskEffect{id: s.probeTaskID})
		s.probeTaskID = 0
	}
	s.probeInFlight = false
}

// beginPathCleanup 进入路径自愈的清理阶段：保持 pathDown 旧路由语义，清理完成并校验
// 路径代次后才发布恢复。若存活探测仍在飞，取消它改由清理流程收尾。
func (r *reducer) beginPathCleanup() {
	s := r.s
	cleanupID := r.nextTaskID()
	s.cleaning[recoveryPath] = &cleanupState{id: cleanupID, pathEpoch: s.pathEpoch}
	s.pathHealRunning = true
	s.pathHealDueAt = time.Time{}
	if s.pathHealTaskID != 0 {
		r.add(cancelTaskEffect{id: s.pathHealTaskID})
		s.pathHealTaskID = 0
	}
	r.add(launchCleanupEffect{task: cleanupTask{id: cleanupID, kind: recoveryPath, scope: idleScope{primary: true, secondary: true}}})
}

func (r *reducer) resetProbeRetry() {
	r.s.probeRetryCount = 0
	r.s.probeRetryQuality = false
	r.s.h3RetryPending = false
}

// h3UpgradeQualityMiss 报告刚记录的成功配对探针是否仍不足以触发升级；H2 已劣化且
// H3 达到下限时会进入修复型 trial，不属于质量不达标。
func (r *reducer) h3UpgradeQualityMiss(now time.Time) bool {
	s := r.s
	p2, p3, ok := probePairFresh(s.quality.h2, s.quality.h3, now)
	if !ok {
		return false
	}
	if !probeAboveFloor(p3) {
		return true
	}
	return !h2ProbeDegraded(&s.quality.h2, now) && !betterQuality(p2, p3)
}

// updateProbeRetry 为 off 相位 h2 成功但 h3 无有效样本的轮次安排短退避；启动首轮
// 质量不达标只植入一次质量重试序列，后续同序列的配对探针仍不达标时继续消耗该预算。
// 重试只提前 nextProbeAt，不豁免空闲门控，实际发起仍受 h3 冷却与限流退避约束。
func (r *reducer) updateProbeRetry(now time.Time, offPhase, startup bool, h2, h3 probeStatus, qualityMiss bool) {
	s := r.s
	if !offPhase {
		r.resetProbeRetry()
		return
	}
	if h3 == probeOK {
		if !qualityMiss {
			r.resetProbeRetry()
			return
		}
		if s.retryProbePending || h2 != probeOK {
			return
		}
		if startup {
			s.probeRetryQuality = true
		}
		if !s.probeRetryQuality {
			r.resetProbeRetry()
			return
		}
	} else if s.retryProbePending || h2 != probeOK {
		return
	} else if h3 != probeFailed && h3 != probeInconclusive {
		return
	}
	if s.probeRetryCount >= config.H3UpgradeProbeRetryLimit {
		s.h3RetryPending = false
		s.nextProbeAt = now.Add(r.c.probeInterval)
		return
	}
	backoff := min(config.H3UpgradeProbeRetryBase<<s.probeRetryCount, config.H3UpgradeProbeRetryMax)
	s.probeRetryCount++
	s.h3RetryPending = true
	retryAt := now.Add(backoff)
	if s.nextProbeAt.IsZero() || retryAt.Before(s.nextProbeAt) {
		s.nextProbeAt = retryAt
	}
	r.debug("[TRANSPORT] h3 probe retry scheduled",
		"attempt", s.probeRetryCount,
		"backoff", backoff)
}

// applyUrgentProbeResult 只把故障归因探针结果用于 h3 单侧失败计数，不写入质量样本，
// 避免繁忙流量下的吞吐/RTT 失真影响升级质量判定。
func (r *reducer) applyUrgentProbeResult(now time.Time, h2, h3 probeOutcome) {
	switch h3.status {
	case probeOK:
		r.noteH3ProbeSuccess()
	case probeFailed:
		r.noteH3ProbeFailure(now, h2.status == probeOK)
	}
}

// noteH3ProbeSuccess 清掉 h3 探针的失败与限流状态；质量探针和故障归因探针共用。
// 仍有待办 urgent 时保留其退避，否则成功探针会抹掉在飞期间硬失败刚排好的最小间隔。
func (r *reducer) noteH3ProbeSuccess() {
	s := r.s
	s.h3ProbeFailStreak = 0
	s.probeBackoff = 0
	s.probeBackoffUntil = time.Time{}
	if !s.probeUrgentPending {
		s.probeUrgentBackoffUntil = time.Time{}
	}
}

// noteH3ProbeFailure 记录归因到 h3 的单侧探针失败；h2 同轮也未成功时不能归因，
// 只清连续计数。两个路径同时失败不能撤销升级。
func (r *reducer) noteH3ProbeFailure(now time.Time, h2OK bool) {
	s := r.s
	if !h2OK {
		s.h3ProbeFailStreak = 0
		return
	}
	s.h3ProbeFailStreak++
	if s.h3ProbeFailStreak < config.HTTP3RescueFailThreshold {
		return
	}
	s.h3ProbeFailStreak = 0
	s.h3ProbeCooldownUntil = now.Add(config.HTTP3RescueCooldown)
	r.warn("[TRANSPORT] h3 probes keep failing, pausing quality probes", "cooldown", config.HTTP3RescueCooldown)
	if s.upgrade != upgradeOff {
		r.revertUpgrade(now, "h3 probes keep failing", config.H3UpgradeCooldown)
	}
}

// evaluatePhase 按当前相位推进判定，并在 h3 不可用时结束试用/保留态。
func (r *reducer) evaluatePhase() {
	s := r.s
	now := r.env.now
	phase := s.upgrade
	if phase != upgradeOff && !s.h2Down && (r.h3Skipped() || probeEndpointUnsupportedAt(s, now)) {
		r.revertUpgrade(now, "h3 upgrade prerequisites unavailable during the upgrade", config.H3UpgradeCooldown)
		phase = s.upgrade
	}
	switch phase {
	case upgradeOff:
		r.tryStartUpgrade(now)
	case upgradeTrial:
		r.evaluateTrial(now)
	case upgradeUpgraded:
		// 升级后不再周期复核；h3 故障由 urgent 归因探针和 h3Unavailable 事件处理。
	}
}

// tryStartUpgrade 在质量条件、Alt-Svc 与冷却都允许时进入 trial。
func (r *reducer) tryStartUpgrade(now time.Time) {
	s := r.s
	blocked, startReason := upgradeDecisionOf(s, r.c, r.env, now)
	if blocked != "" {
		if s.blockedReason != blocked {
			// 空闲门控的具体子原因随流量抖动，只在进入/离开 busy 时记日志；最新原因仍在统计快照里。
			if !isProbeIdleBlockedReason(s.blockedReason) || !isProbeIdleBlockedReason(blocked) {
				r.info("[TRANSPORT] h3 upgrade blocked", "reason", blocked)
			}
			s.blockedReason = blocked
		}
		return
	}
	r.startTrial(now, startReason)
}

// upgradeDecisionOf 返回未进入 trial 的原因；blocked 为空时 startReason 是要启动的试用类型。
// 原因描述尽量复用 probeState 的口径，避免与探针状态字段矛盾。
func upgradeDecisionOf(s *state, c *controller, en env, now time.Time) (blocked string, startReason upgradeReason) {
	switch {
	case s.h2Down:
		if h3RescueUnavailableAt(s, now) {
			return "h2 is down; h3 rescue unavailable", reasonNone
		}
		return "h2 is down; using h3 rescue", reasonNone
	case probeEndpointUnsupportedAt(s, now):
		return "probe endpoint unavailable", reasonNone
	case h3ProbeCoolingDownAt(s, now):
		return "h3 quality probes cooling down", reasonNone
	case now.Before(s.cooldownUntil):
		return "waiting for upgrade cooldown", reasonNone
	case !en.advertisedH3:
		return "server does not advertise h3", reasonNone
	case h3RescueUnavailableAt(s, now):
		return "h3 is unavailable", reasonNone
	}
	if h2ProbeDegraded(&s.quality.h2, now) {
		// 升级判定以 /v3/probe 为前提：必须已有 h3 的健康探针结果，不能把新流交给未经验证的路径。
		if !h3ProbeReady(&s.quality.h3, now) {
			if reason := upgradeProbeIdleBlockOf(s, c, en, now); reason != "" {
				return reason, reasonNone
			}
			return h3ProbeBlockedReason(&s.quality.h3, now), reasonNone
		}
		return "", reasonRepair
	}
	p2, p3, ok := probePairFresh(s.quality.h2, s.quality.h3, now)
	if !ok {
		if reason := upgradeProbeIdleBlockOf(s, c, en, now); reason != "" {
			return reason, reasonNone
		}
		return pairProbeBlockedReason(&s.quality.h2, &s.quality.h3, now), reasonNone
	}
	if !probeAboveFloor(p3) {
		return "h3 probe below the quality floor", reasonNone
	}
	if !betterQuality(p2, p3) {
		return "h3 is not clearly better than h2", reasonNone
	}
	return "", reasonOpportunity
}

// upgradeProbeIdleBlockOf 返回等待新质量探针时被空闲门控挡住的具体原因；探针已到期且
// 没有其它调度阻塞时才归因到空闲门控。
func upgradeProbeIdleBlockOf(s *state, c *controller, en env, now time.Time) string {
	if s.upgrade != upgradeOff {
		return ""
	}
	gate := probeLaunchGateOf(s, c, en, false)
	if !gate.ready || gate.bypassIdle || gate.startupForce || gate.retryForce {
		return ""
	}
	return en.idleBlock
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

// startTrial 初始化 trial 状态并把当前探针轮次标记为已消费，避免触发本次 trial 的
// 探针被立即重复计为第一次确认。
func (r *reducer) startTrial(now time.Time, reason upgradeReason) {
	s := r.s
	trial := trialState{
		reason:    reason,
		startedAt: now,
		until:     now.Add(config.H3UpgradeTrialTimeout),
	}
	trial.lastProbeRound = max(s.quality.h2.probe.round, s.quality.h3.probe.round)
	s.trial = trial
	s.upgradeFailStreak = 0
	s.retryProbePending = false
	s.slowProbePending = false
	r.resetProbeRetry()
	s.h3Failures = 0
	s.upgradeEpoch++
	s.upgradeReason = reason
	s.upgrade = upgradeTrial
	s.blockedReason = ""
	s.nextProbeAt = now.Add(r.c.trialProbeInterval)
	r.info("[TRANSPORT] h3 upgrade trial started",
		"reason", reason.String(),
		"timeout", config.H3UpgradeTrialTimeout)
}

// evaluateTrial 消费新的探针轮次并判定保留/拒绝。
func (r *reducer) evaluateTrial(now time.Time) {
	s := r.s
	// 修复型的前提是 h2 仍处于探针确认的劣化状态：只有新鲜的 h2 成功探针达到健康线才算恢复，
	// 无结论或过期证据不能结束试用。
	if s.trial.reason == reasonRepair && h2ProbeHealthy(&s.quality.h2, now) {
		r.revertUpgrade(now, "h2 probe recovered during repair trial", 0)
		return
	}
	if !now.Before(s.trial.until) {
		r.revertUpgrade(now, "trial ended without enough evidence", config.H3UpgradeCooldown)
		return
	}
	pair := func() (qualitySample, qualitySample, bool) {
		p2, p3, ok := probePairFresh(s.quality.h2, s.quality.h3, now)
		if !ok || p2.round <= s.trial.lastProbeRound {
			return qualitySample{}, qualitySample{}, false
		}
		return p2, p3, true
	}

	if s.trial.reason == reasonOpportunity {
		p2, p3, ok := pair()
		if !ok {
			return
		}
		s.trial.lastProbeRound = p2.round
		if !probeAboveFloor(p3) {
			return
		}
		r.recordTrialVerdict(now, betterQuality(p2, p3), p3)
		return
	}

	// 修复型：只由 /v3/probe 确认。配对探针以当前 h2 探针为参照；h2 探针持续失败时
	// 允许健康的 h3 探针单独确认，避免低流量下反复超时。
	if p2, p3, ok := pair(); ok {
		s.trial.lastProbeRound = p2.round
		if !probeAboveFloor(p3) {
			return
		}
		r.recordTrialVerdict(now, repairBetter(p3, p2), p3)
		return
	}
	h3Probe := s.quality.h3.probe
	if !s.quality.h3.probeFailed && !s.quality.h3.probeInconclusive && probeFresh(h3Probe, now) &&
		h3Probe.round > s.trial.lastProbeRound && h2ProbeDegraded(&s.quality.h2, now) {
		s.trial.lastProbeRound = h3Probe.round
		if !probeAboveFloor(h3Probe) {
			return
		}
		ref := qualitySample{}
		if !s.quality.h2.probeFailed && probeFresh(s.quality.h2.probe, now) {
			ref = s.quality.h2.probe
		}
		r.recordTrialVerdict(now, repairBetter(h3Probe, ref), h3Probe)
	}
}

// recordTrialVerdict 任一轮有利立即晋升；未达标累计 H3UpgradeRevertSamples 轮后回退。
func (r *reducer) recordTrialVerdict(now time.Time, favorable bool, h3Sample qualitySample) {
	s := r.s
	if favorable {
		s.trial.confirm++
		r.promoteUpgrade(now, h3Sample)
		return
	}
	s.trial.reject++
	if s.trial.reject >= config.H3UpgradeRevertSamples {
		r.revertUpgrade(now, "h3 did not meet the quality threshold", config.H3UpgradeCooldown)
	}
}

func (r *reducer) promoteUpgrade(now time.Time, h3 qualitySample) {
	s := r.s
	reason := s.trial.reason
	s.upgrade = upgradeUpgraded
	s.h3Failures = 0
	s.lastTrial = s.trial
	s.trial = trialState{}
	s.retryProbePending = false
	s.slowProbePending = false
	r.resetProbeRetry()
	s.nextProbeAt = time.Time{}
	r.info("[TRANSPORT] h3 upgrade confirmed by quality",
		"reason", reason.String(),
		"h3_kb_s", int64(h3.goodputBPS/1024),
		"h3_rtt_ms", h3.rtt.Milliseconds())
}

// revertUpgrade 回到 h2：清空 trial/upgraded 状态。cooldown>0 时进入升级冷却，
// 下一次质量探针取冷却结束与常态节拍的较早者并豁免一次空闲门控；冷却只阻止进入 trial，探针仍可先取证。
func (r *reducer) revertUpgrade(now time.Time, reason string, cooldown time.Duration) {
	s := r.s
	phase := s.upgrade
	s.upgrade = upgradeOff
	if phase == upgradeTrial {
		s.lastTrial = s.trial
	}
	s.upgradeReason = reasonNone
	s.trial = trialState{}
	s.upgradeFailStreak = 0
	s.probeUrgentPending = false
	s.h3Failures = 0
	s.upgradeEpoch++
	s.retryProbePending = false
	s.slowProbePending = false
	r.resetProbeRetry()
	nextProbeAt := now.Add(r.c.probeInterval)
	if cooldown > 0 {
		deadline := now.Add(cooldown)
		s.cooldownUntil = deadline
		if deadline.Before(nextProbeAt) {
			nextProbeAt = deadline
		}
		s.retryProbePending = true
	}
	s.nextProbeAt = nextProbeAt
	if phase == upgradeOff {
		return
	}
	s.lastExitReason = reason
	r.info("[TRANSPORT] leaving the h3 upgrade, back to h2",
		"phase", phase.String(), "reason", reason, "cooldown", cooldown)
}

// abandonUpgrade 在升级相位里遇到 h3 不可用或开流失败时退回 h2 并进入升级冷却。只有当前相位
// 仍属于该 epoch 时才生效，旧请求的失败不能撤销新 trial/保留态或覆盖当前冷却。
func (r *reducer) abandonUpgrade(epoch uint64, reason string) {
	s := r.s
	if s.upgrade == upgradeOff || s.upgradeEpoch != epoch {
		return
	}
	r.revertUpgrade(r.env.now, reason, config.H3UpgradeCooldown)
}

// observeUpgradeResult 消费升级流的首个真实结果：成功清零，连续传输失败达到阈值只请求即时探针；
// 不直接撤销升级或设置冷却，是否降级由成对探针的归因结果决定。
func (r *reducer) observeUpgradeResult(stamp routeStamp, ok bool) {
	s := r.s
	if s.upgrade == upgradeOff || s.upgradeEpoch != stamp.upgradeEpoch || s.h2Down {
		return
	}
	if ok {
		s.upgradeFailStreak = 0
		return
	}
	if s.upgradeFailStreak < config.H3UpgradeStreamFailThreshold {
		s.upgradeFailStreak++
		if s.upgradeFailStreak < config.H3UpgradeStreamFailThreshold {
			return
		}
	}
	now := r.env.now
	if r.requestUpgradeProbe(now) {
		s.upgradeFailStreak = 0
		return
	}
	// 探针不在飞（刚结束）但仍在最小间隔/短退避内：证据不能滞留到下一次周期探针，
	// 与探针结束时的处理一致，挂起 urgent 并把短退避排到最早可发起时刻。探针在飞时
	// 由探针任务结束时统一重放，避免在飞期间被成功结果清掉的退避被提前占位。
	if !s.probeInFlight {
		r.retryRetainedUpgradeProbe(now)
	}
}

// observeUpgradeHardFailure 消费 408 或连接所有者确认的 h3 故障：这类证据不等待连续
// 第二次失败，也不被随后某条流成功清零，直接请求归因探针。
func (r *reducer) observeUpgradeHardFailure(stamp routeStamp) {
	s := r.s
	if s.upgrade == upgradeOff || s.upgradeEpoch != stamp.upgradeEpoch || s.h2Down {
		return
	}
	now := r.env.now
	if r.requestUpgradeProbe(now) {
		s.upgradeFailStreak = 0
		return
	}
	s.upgradeFailStreak = max(s.upgradeFailStreak, config.H3UpgradeStreamFailThreshold)
	if s.probeInFlight {
		// 在飞探针结束前不能发新探针，但硬失败不能只靠可被成功流清零的计数保留。
		s.probeUrgentPending = true
		if !s.lastProbeAt.IsZero() {
			at := s.lastProbeAt.Add(config.H3UpgradeStreamProbeMinInterval)
			if s.probeUrgentBackoffUntil.Before(at) {
				s.probeUrgentBackoffUntil = at
			}
		}
		return
	}
	r.retryRetainedUpgradeProbe(now)
}

// requestSlowEvidence 消费 h2 上报的慢证据（被动采样疑似或同代探针确认降级）：off 相位
// 排一轮立即发起的成对质量复测（不等周期排期、不豁免节流与冷却），让 h3 升级判定无需等
// 常态周期即可拿到新鲜样本；疑似证据由这轮探针自行确认，误报只多一轮测量。h2 判死、升级
// 相位或既有待办（urgent/启动/重试/heal）已会触发复测时不叠加；同一段劣化只触发一次（ack
// 由 h2 探针恢复健康、网络软状态清理或 h2 判死重新武装），持续劣化时不让 genpool 每代一次
// 的慢确认反复触发成对测量；每次触发还进入独立固定冷却，冷却期内不因快探针清除 ack 而重复触发。
func (r *reducer) requestSlowEvidence(kind transport.SlowEvidenceKind) {
	s := r.s
	now := r.env.now
	if s.closed || s.h2Down || s.upgrade != upgradeOff || s.slowProbeAcked ||
		s.probeUrgentPending || s.startupProbePending || s.retryProbePending || s.healProbePending {
		return
	}
	if !h3ProbeAllowedAt(s, r.c, r.env) && !h3ShortTermUnavailable(s, r.c, r.env) {
		return
	}
	if now.Before(s.slowProbeThrottleUntil) {
		return
	}
	s.slowProbeAcked = true
	s.slowProbePending = true
	s.slowProbeThrottleUntil = now.Add(config.H3UpgradeSlowEvidenceCooldown)
	s.nextProbeAt = time.Time{}
	r.info("[TRANSPORT] h2 slow evidence, scheduling an immediate quality probe", "kind", kind.String())
	// 立即尝试发起：慢证据的价值就在于不等下一次策略 tick；被时间门禁挡住时由后续 tick 重试。
	r.maybeLaunchProbe()
}

// rearmSlowEvidence 在某轮 h2 质量探针达到 256KiB/s 慢速门槛后清除慢证据 ack：
// 劣化被探针确认修复后，下一次劣化才值得再抢占一轮即时复测；此时残留的慢证据待办已过时，一并清掉。
// 慢证据的固定冷却由 requestSlowEvidence 独立维护，不在这里清除。
func (r *reducer) rearmSlowEvidence(bps float64) {
	if bps >= float64(config.H3UpgradeH2SlowThreshold) {
		r.s.slowProbeAcked = false
		r.s.slowProbePending = false
	}
}

// requestUpgradeProbe 请求一轮故障归因探针，由 maybeLaunchProbe 在下一判定周期发起。
// 最小间隔避免真实流持续失败而探针成功时反复重探；在飞探针或限流退避不满足时返回 false，
// 调用方保留失败计数，等待下一次失败或探针结束后重试。
func (r *reducer) requestUpgradeProbe(now time.Time) bool {
	s := r.s
	if s.probeUrgentPending {
		return true
	}
	if s.probeInFlight {
		return false
	}
	if now.Before(s.probeUrgentBackoffUntil) {
		return false
	}
	if !s.lastProbeAt.IsZero() && now.Sub(s.lastProbeAt) < config.H3UpgradeStreamProbeMinInterval {
		return false
	}
	s.probeUrgentPending = true
	s.nextProbeAt = time.Time{}
	return true
}

// retryRetainedUpgradeProbe 在探针结束后重放飞行期间因 probeInFlight 被拒绝的
// upgradeFailStreak。仍在最小间隔或 urgent 短退避内时挂起请求并把截止时间排到最早可发起
// 时刻，由后续判定周期自动重试，不依赖新的真实流失败。
func (r *reducer) retryRetainedUpgradeProbe(now time.Time) {
	s := r.s
	if s.upgrade == upgradeOff || s.h2Down || s.probeUrgentPending ||
		s.upgradeFailStreak < config.H3UpgradeStreamFailThreshold {
		return
	}
	if r.requestUpgradeProbe(now) {
		s.upgradeFailStreak = 0
		return
	}
	at := s.lastProbeAt.Add(config.H3UpgradeStreamProbeMinInterval)
	if s.probeUrgentBackoffUntil.After(at) {
		at = s.probeUrgentBackoffUntil
	}
	if at.After(now) {
		s.probeUrgentBackoffUntil = at
	}
	s.probeUrgentPending = true
}

func (r *reducer) clearNetworkSoftState() {
	s := r.s
	r.clearH3RescueState()
	s.h3ProbeCooldownUntil = time.Time{}
	s.h3ProbeFailStreak = 0
	s.cooldownUntil = time.Time{}
	s.upgradeFailStreak = 0
	s.retryProbePending = false
	s.slowProbePending = false
	s.slowProbeAcked = false
	s.slowProbeThrottleUntil = time.Time{}
	r.resetProbeRetry()
}

func (r *reducer) h2ProbeBackoffFor(attempt int) time.Duration {
	seq := r.c.cfg.probeBackoff
	if len(seq) == 0 {
		seq = config.H3ProbeBackoff
	}
	idx := max(attempt, 0)
	if idx >= len(seq) {
		idx = len(seq) - 1
	}
	return seq[idx]
}

// scheduleH2RecoveryAfter 按尝试序号安排下一次 h2 恢复探测；首次为退避序列首项，
// 后续以上一轮探测完成时刻为锚点。
func (r *reducer) scheduleH2RecoveryAfter(now time.Time) {
	s := r.s
	if !s.h2Down || s.closed || s.recovering || !r.c.hasProbeEndpoint() {
		s.h2RecoveryDueAt = time.Time{}
		return
	}
	s.h2RecoveryDueAt = now.Add(r.h2ProbeBackoffFor(s.h2RecoveryAttempt))
}

func (r *reducer) pathHealBackoffFor(attempt int) time.Duration {
	seq := r.c.pathHealSeq()
	idx := max(attempt-1, 0)
	if idx >= len(seq) {
		idx = len(seq) - 1
	}
	return seq[idx]
}

func (r *reducer) schedulePathHeal(now time.Time) {
	s := r.s
	if !s.pathDown || s.h2Down || s.pathHealRunning || s.closed || !r.c.hasProbeEndpoint() {
		s.pathHealDueAt = time.Time{}
		return
	}
	s.pathHealDueAt = now.Add(r.pathHealBackoffFor(s.pathHealAttempt))
}

func (r *reducer) stopPathHeal() {
	s := r.s
	if s.pathHealTaskID != 0 {
		r.add(cancelTaskEffect{id: s.pathHealTaskID})
		s.pathHealTaskID = 0
	}
	// 已入队的旧空闲连接清理必须执行完；完成事件是否发布恢复由 epoch/路由状态校验决定。
	if s.cleaning[recoveryPath] == nil {
		s.pathHealRunning = false
	}
	s.pathHealDueAt = time.Time{}
	s.pathHealEpoch = 0
}

// startDueRecovery 在到期事件里发起恢复任务：h2 恢复、h3 救援恢复与路径自愈各有
// 独立的任务 ID 与到期锚点，同一时刻最多各一个。
func (r *reducer) startDueRecovery() {
	s := r.s
	now := r.env.now
	if s.closed {
		return
	}
	if s.h2Down && !s.recovering && r.c.hasProbeEndpoint() &&
		!s.h2RecoveryDueAt.IsZero() && !s.h2RecoveryDueAt.After(now) {
		s.recovering = true
		id := r.nextTaskID()
		s.h2RecoveryTaskID = id
		s.h2RecoveryDueAt = time.Time{}
		r.add(launchLivenessEffect{task: livenessTask{id: id, kind: livenessH2, gen: s.h2DownGen}})
	}
	if s.h2Down && !s.h3Unsupported && !s.recoveringH3 && s.cleaning[recoveryH3] == nil &&
		r.c.hasProbeEndpoint() && !s.h3CooldownUntil.IsZero() && !now.Before(s.h3CooldownUntil) {
		s.recoveringH3 = true
		id := r.nextTaskID()
		s.h3RecoveryTaskID = id
		r.add(launchLivenessEffect{task: livenessTask{id: id, kind: livenessH3, epoch: s.h3RescueEpoch}})
	}
	if s.pathDown && !s.h2Down && !s.pathHealRunning && r.c.hasProbeEndpoint() &&
		!s.pathHealDueAt.IsZero() && !s.pathHealDueAt.After(now) {
		s.pathHealRunning = true
		id := r.nextTaskID()
		s.pathHealTaskID = id
		s.pathHealDueAt = time.Time{}
		s.pathHealEpoch = s.pathEpoch
		r.add(launchLivenessEffect{task: livenessTask{id: id, kind: livenessPath, epoch: s.pathEpoch}})
	}
}

func (r *reducer) recoveryFinished(ev recoveryFinished) {
	s := r.s
	now := r.env.now
	switch ev.kind {
	case livenessH2:
		if !s.recovering || s.h2RecoveryTaskID != ev.taskID {
			return
		}
		s.h2RecoveryTaskID = 0
		if !s.h2Down {
			s.recovering = false
			s.h2RecoveryAttempt = 0
			s.h2RecoveryDueAt = time.Time{}
			return
		}
		if ev.result.ok && ev.gen == s.h2DownGen {
			s.h2RecoveryAttempt++
			cleanupID := r.nextTaskID()
			scope := idleScope{primary: true, secondary: true}
			s.cleaning[recoveryH2] = &cleanupState{id: cleanupID, h2Gen: ev.gen}
			r.add(launchCleanupEffect{task: cleanupTask{id: cleanupID, kind: recoveryH2, scope: scope}})
			return
		}
		s.recovering = false
		s.h2RecoveryAttempt++
		if ev.result.ok {
			// 探测成功但代次已变：不清理、不发布，按下一档退避重新探测当前代。
			r.scheduleH2RecoveryAfter(now)
			return
		}
		r.add(closeIdleEffect{scope: idleScope{primary: true}})
		r.scheduleH2RecoveryAfter(now)
	case livenessH3:
		if !s.recoveringH3 || s.h3RecoveryTaskID != ev.taskID {
			return
		}
		s.h3RecoveryTaskID = 0
		if ev.result.h3Err != nil {
			r.h3BecameUnavailable(ev.result.h3Err)
			return
		}
		if !s.h2Down || s.h3Unsupported {
			s.recoveringH3 = false
			return
		}
		if ev.epoch != s.h3RescueEpoch {
			s.recoveringH3 = false
			return
		}
		if ev.result.ok {
			r.beginH3RescueCleanup()
			return
		}
		s.recoveringH3 = false
		if !s.h3CooldownUntil.IsZero() {
			r.armH3RescueCooldown(now)
		}
		r.add(closeIdleEffect{scope: idleScope{secondary: true}})
	case livenessPath:
		if !s.pathHealRunning || s.pathHealTaskID != ev.taskID {
			return
		}
		s.pathHealTaskID = 0
		if ev.result.h3Err != nil {
			r.h3BecameUnavailable(ev.result.h3Err)
		}
		if s.h2Down || !s.pathDown || ev.epoch != s.pathEpoch {
			s.pathHealRunning = false
			r.schedulePathHeal(now)
			return
		}
		if ev.result.h2OK || ev.result.h3OK {
			r.beginPathCleanup()
			return
		}
		s.pathHealRunning = false
		if seq := r.c.pathHealSeq(); len(seq) > 0 {
			s.pathHealAttempt = min(s.pathHealAttempt+1, len(seq))
		}
		r.add(closeIdleEffect{scope: idleScope{primary: true, secondary: true}})
		r.schedulePathHeal(now)
	}
}

// cleanupFinished 只在清理完成事件仍属于当前恢复任务且路由戳未变时发布恢复。
func (r *reducer) cleanupFinished(ev cleanupFinished) {
	s := r.s
	now := r.env.now
	clean := s.cleaning[ev.kind]
	if clean == nil || clean.id != ev.taskID {
		return
	}
	s.cleaning[ev.kind] = nil
	if s.closed {
		return
	}
	switch ev.kind {
	case recoveryH2:
		s.h2RecoveryTaskID = 0
		if !s.h2Down || s.h2DownGen != clean.h2Gen {
			s.recovering = false
			if s.h2Down {
				r.scheduleH2RecoveryAfter(now)
			} else {
				s.h2RecoveryAttempt = 0
				s.h2RecoveryDueAt = time.Time{}
			}
			return
		}
		s.recovering = false
		s.h2Down = false
		s.h2RecoveryAttempt = 0
		s.h2RecoveryDueAt = time.Time{}
		r.noteH2Recovered()
		r.stat(statH2Recovered)
		r.info("[TRANSPORT] h2 transport recovered, switching back")
	case recoveryH3:
		s.h3RecoveryTaskID = 0
		valid := s.h2Down && !s.h3Unsupported && s.h3RescueEpoch == clean.h3RescueEpoch && !s.h3CooldownUntil.IsZero()
		if !valid {
			s.recoveringH3 = false
			return
		}
		r.clearH3RescueState()
		s.recoveringH3 = false
		r.info("[TRANSPORT] h3 rescue liveness recovered, clearing cooldown")
	case recoveryPath:
		s.pathHealTaskID = 0
		if s.h2Down || !s.pathDown || s.pathEpoch != clean.pathEpoch {
			s.pathHealRunning = false
			r.schedulePathHeal(now)
			return
		}
		s.pathHealRunning = false
		r.clearNetworkSoftState()
		s.healProbePending = true
		s.nextProbeAt = time.Time{}
		r.invalidateProbeEvidence()
		s.pathDown = false
		s.pathEpoch++
		s.pathHealAttempt = 0
		s.pathHealDueAt = time.Time{}
		r.debug("[TRANSPORT] path liveness recovered, revalidating h3 upgrade")
	}
}

// noteH2Recovered 在 h2 救援探测成功后清掉旧的 h2 探针证据，让升级判定尽快重新采样。
func (r *reducer) noteH2Recovered() {
	s := r.s
	s.quality.h2 = pathState{}
	r.clearNetworkSoftState()
	r.invalidateProbeEvidence()
	s.pathEpoch++
	s.pathDown = false
	s.pathHealAttempt = 0
	r.stopPathHeal()
	s.healProbePending = true
	s.nextProbeAt = time.Time{}
}

// probeScheduleOf 从同一个门禁推导对外可见的下一次质量探针时间与形态：时间门禁未到时返回
// 截止时间与该轮形态；可立即发起（含仅剩空闲门控）或存在事件/永久阻塞时没有未来排期。
func probeScheduleOf(s *state, c *controller, en env, now time.Time) (time.Time, string) {
	gate := probeLaunchGateOf(s, c, en, s.probeUrgentPending)
	if gate.ready || !gate.retryAt.After(now) {
		return time.Time{}, ""
	}
	return gate.retryAt, probeModeName(probeModeOf(s), gate.h3Allowed)
}

// h3StateOf 是 H3State 的唯一推导；hasSecondary 为假表示 h3 池尚未惰性建出。
func h3StateOf(s *state, c *controller, now time.Time, hasSecondary bool) diag.H3State {
	switch {
	case s.h3Unsupported:
		return diag.H3StateUnsupported
	case h3RescueUnavailableAt(s, now):
		return diag.H3StateCooling
	case !hasSecondary && !c.cfg.canBuildSecondary:
		return diag.H3StateOff
	case s.h2Down:
		return diag.H3StateActive
	case s.upgrade == upgradeTrial:
		return diag.H3StateTrial
	case s.upgrade == upgradeUpgraded:
		return diag.H3StateUpgraded
	default:
		return diag.H3StateStandby
	}
}

// upgradeStatsOf 从同一份状态快照导出 /stats 的升级诊断。
func upgradeStatsOf(s *state, c *controller, en env, now time.Time) *diag.H3UpgradeStats {
	phase := s.upgrade
	reason := s.upgradeReason
	h2, h3 := s.quality.h2, s.quality.h3
	trial := s.trial
	if phase != upgradeTrial {
		trial = s.lastTrial
	}
	blocked := ""
	if phase == upgradeOff {
		blocked, _ = upgradeDecisionOf(s, c, en, now)
	}
	nextProbeAt, probeMode := probeScheduleOf(s, c, en, now)
	cooldownUntil := s.cooldownUntil
	probeUnsupported := probeEndpointUnsupportedAt(s, now)

	st := &diag.H3UpgradeStats{
		Phase:            phase.String(),
		Reason:           reason.String(),
		ProbeUnsupported: probeUnsupported,
		ProbeFloorBPS:    int64(config.H3UpgradeMinGoodput),
		ProbeMode:        probeMode,
	}
	st.H2ProbeStatus = h2.probeState(now)
	st.H3ProbeStatus = h3.probeState(now)
	st.ProbeIdleSkips = s.probeIdleSkips
	st.LastExitReason = s.lastExitReason
	st.BlockedReason = blocked
	if !trial.startedAt.IsZero() {
		startedAt := trial.startedAt.In(config.ChinaLocation())
		st.TrialStartedAt = &startedAt
	}
	st.TrialConfirm = trial.confirm
	st.TrialReject = trial.reject
	if !s.lastProbeAt.IsZero() {
		lastProbeAt := s.lastProbeAt.In(config.ChinaLocation())
		st.LastProbeAt = &lastProbeAt
	}
	st.ProbeRound = s.probeRound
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
