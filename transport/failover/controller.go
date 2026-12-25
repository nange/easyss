package failover

import (
	"context"
	"sync"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport/diag"
)

// clock 是控制器的时钟来源；生产默认 systemClock，测试注入假时钟驱动确定性轨迹。
type clock interface {
	Now() time.Time
	NewTimer(d time.Duration) timer
}

// timer 是 clock 创建的单次定时器；Reset 可复用同一个定时器。
type timer interface {
	C() <-chan time.Time
	Stop()
	Reset(d time.Duration)
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }
func (systemClock) NewTimer(d time.Duration) timer {
	return &systemTimer{t: time.NewTimer(d)}
}

type systemTimer struct{ t *time.Timer }

func (s *systemTimer) C() <-chan time.Time { return s.t.C }
func (s *systemTimer) Stop()               { s.t.Stop() }
func (s *systemTimer) Reset(d time.Duration) {
	if !s.t.Stop() {
		select {
		case <-s.t.C:
		default:
		}
	}
	s.t.Reset(d)
}

// taskRunner 执行控制器排出的短时任务：质量探针、存活探测与空闲连接回收。
// 实现只做网络 I/O 并返回结果，不改策略状态；结果由控制器按任务授权校验后生效。
type taskRunner interface {
	RunProbe(ctx context.Context, task probeTask) probeResult
	RunLiveness(ctx context.Context, task livenessTask) livenessResult
	CloseIdle(ctx context.Context, scope idleScope)
	IdleBlock() string
}

// probeSource 是一轮质量探针的实际发起来源；结果解释只读发起时冻结的来源。
type probeSource uint8

const (
	probeSourcePeriodic probeSource = iota
	probeSourceStartup
	probeSourceRetry
	probeSourceHeal
	probeSourceUrgent
	probeSourceTrialConfirm
	probeSourceReview
)

func (s probeSource) String() string {
	switch s {
	case probeSourceStartup:
		return "startup"
	case probeSourceRetry:
		return "retry"
	case probeSourceHeal:
		return "heal"
	case probeSourceUrgent:
		return "urgent"
	case probeSourceTrialConfirm:
		return "trial-confirm"
	case probeSourceReview:
		return "review"
	default:
		return "periodic"
	}
}

// probeTask 是一轮探针的不可变启动快照：runner 只按它执行，结果到达时再与当前授权逐项核对。
type probeTask struct {
	id         uint64
	grant      uint64
	round      uint64
	urgent     bool
	bypassIdle bool
	mode       probeRoundMode
	source     probeSource
	launch     probeRoundLaunch
}

type probeResult struct {
	h2, h3  probeOutcome
	skipped bool // 探针期间不再空闲：整轮作废
	aborted bool // 控制器关闭取消了整轮探测
	h3Err   error
}

type livenessKind uint8

const (
	livenessH2 livenessKind = iota
	livenessH3
	livenessPath
)

type livenessTask struct {
	id    uint64
	kind  livenessKind
	epoch uint64
	gen   uint64
}

type livenessResult struct {
	ok    bool
	h2OK  bool
	h3OK  bool
	h3Err error
}

type idleScope struct {
	primary   bool
	secondary bool
}

type cleanupTask struct {
	id    uint64
	kind  recoveryKind
	scope idleScope
}

type recoveryKind uint8

const (
	recoveryH2 recoveryKind = iota
	recoveryH3
	recoveryPath
	recoveryKindCount
)

// routeTarget 是控制器给新流的路由目标。
type routeTarget uint8

const (
	routePrimary routeTarget = iota
	routeSecondary
)

// routeStamp 是新流打开时捕获的路由戳：h2 失效按 h2Gen 去重，升级流结果按 upgradeEpoch 去重，
// 救援流结果按 h2Gen 与 h3RescueEpoch 去重。
type routeStamp struct {
	h2Gen         uint64
	upgradeEpoch  uint64
	h3RescueEpoch uint64
	phase         upgradePhase
	reason        upgradeReason
}

type routeDecision struct {
	target routeTarget
	stamp  routeStamp
	rescue bool
	err    error
}

// probeRoundLaunch 记录探针发起时的相位、升级代号、质量证据代和启动首轮标记；结果解释
// 只读这份冻结快照，迁移与吊销按当前授权核对这些代次。
type probeRoundLaunch struct {
	phase    upgradePhase
	epoch    uint64
	evidence uint64
	startup  bool
}

// probeGrant 是控制器为在飞探针铸造的唯一授权；spec 在发起时冻结，只有当前 active 的
// 这一份授权能被一份结果消费。
type probeGrant struct {
	gen  uint64
	task probeTask
}

type env struct {
	now          time.Time
	advertisedH3 bool
	idleBlock    string
}

type cleanupState struct {
	id            uint64
	h2Gen         uint64
	pathEpoch     uint64
	h3RescueEpoch uint64
}

type state struct {
	// 路径与路由
	h2Down               bool
	h2DownGen            uint64
	h3Unsupported        bool
	h3Failures           int
	h3CooldownUntil      time.Time
	h3ProbeCooldownUntil time.Time
	pathDown             bool
	pathEpoch            uint64

	// 使用偏好与质量证据
	upgrade               upgradePhase
	upgradeReason         upgradeReason
	upgradeEpoch          uint64
	canaryCounter         uint64
	cooldownUntil         time.Time
	trial                 trialState
	lastTrial             trialState
	upgraded              upgradedState
	quality               qualityTracker
	upgradeFailStreak     int
	probeUnsupportedUntil time.Time
	lastExitReason        string
	blockedReason         string

	// 质量探针排期
	probeInFlight           bool
	probeTaskID             uint64
	probeGrantSeq           uint64
	probeGrant              *probeGrant
	probeRound              uint64
	probeEvidence           uint64 // 质量证据代：h2/路径故障与恢复推进，独立于升级相位 epoch。
	nextProbeAt             time.Time
	lastProbeAt             time.Time
	probeUrgentPending      bool
	probeBackoffUntil       time.Time
	probeUrgentBackoffUntil time.Time
	probeBackoff            time.Duration
	startupProbePending     bool
	retryProbePending       bool
	healProbePending        bool
	probeRetryCount         int
	probeRetryQuality       bool
	h3ProbeFailStreak       int
	probeIdleSkips          uint64

	// 恢复工作：调度到期时间由状态推导，任务结果带 ID/路由戳校验
	recovering        bool
	h2RecoveryTaskID  uint64
	h2RecoveryDueAt   time.Time
	h2RecoveryAttempt int
	recoveringH3      bool
	h3RecoveryTaskID  uint64
	h3RescueBackoff   time.Duration
	h3RescueEpoch     uint64
	pathHealRunning   bool
	pathHealTaskID    uint64
	pathHealDueAt     time.Time
	pathHealAttempt   int
	pathHealEpoch     uint64
	cleaning          [recoveryKindCount]*cleanupState

	// 管理循环的固定策略 tick 格点
	nextTick time.Time
	taskSeq  uint64
	closed   bool
}

type effect interface{ isEffect() }

type launchProbeEffect struct{ task probeTask }
type launchLivenessEffect struct{ task livenessTask }
type launchCleanupEffect struct{ task cleanupTask }
type closeIdleEffect struct{ scope idleScope }
type cancelTaskEffect struct{ id uint64 }
type logEffect struct {
	level logLevel
	msg   string
	args  []any
}
type statEffect struct{ kind statKind }

func (launchProbeEffect) isEffect()    {}
func (launchLivenessEffect) isEffect() {}
func (launchCleanupEffect) isEffect()  {}
func (closeIdleEffect) isEffect()      {}
func (cancelTaskEffect) isEffect()     {}
func (logEffect) isEffect()            {}
func (statEffect) isEffect()           {}

type logLevel uint8

const (
	logDebug logLevel = iota
	logInfo
	logWarn
)

type statKind uint8

const (
	statH2Down statKind = iota
	statH3Unsupported
	statH3RescueOK
	statH3RescueFail
	statH2Recovered
)

type event interface{ isEvent() }

type attemptOutcome struct {
	kind  outcomeKind
	stamp routeStamp
	ok    bool
	cause error
}
type outcomeKind uint8

const (
	outcomeH2Failed outcomeKind = iota
	outcomeRescue
	outcomeUpgrade
)

// probeFinished 只携带发起时冻结的探针快照；身份与授权由控制器按 active grant 校验。
type probeFinished struct {
	task   probeTask
	result probeResult
}

type recoveryFinished struct {
	taskID uint64
	kind   livenessKind
	epoch  uint64
	gen    uint64
	result livenessResult
}

type cleanupFinished struct {
	taskID uint64
	kind   recoveryKind
}

type h3BecameUnavailable struct{ cause error }

func (attemptOutcome) isEvent()      {}
func (probeFinished) isEvent()       {}
func (recoveryFinished) isEvent()    {}
func (cleanupFinished) isEvent()     {}
func (h3BecameUnavailable) isEvent() {}

type controllerConfig struct {
	probeEndpoint     string
	probeToken        string
	rescueTimeout     time.Duration
	probeBackoff      []time.Duration
	altSvc            *AltSvc
	canBuildSecondary bool
}

type controller struct {
	mu      sync.Mutex
	st      state
	pending []effect
	wake    chan struct{}
	clock   clock
	runner  taskRunner
	cfg     controllerConfig

	tickInterval       time.Duration
	probeInterval      time.Duration
	trialProbeInterval time.Duration
	reviewInterval     time.Duration
	pathHealBackoff    []time.Duration

	ctx      context.Context
	cancel   context.CancelFunc
	loopDone chan struct{}
	wg       sync.WaitGroup
	active   map[uint64]context.CancelFunc
	started  bool
}

func newController(cfg controllerConfig, clock clock, runner taskRunner, tickInterval time.Duration) *controller {
	if tickInterval <= 0 {
		tickInterval = config.H3UpgradeCheckInterval
	}
	if clock == nil {
		clock = systemClock{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &controller{
		wake:               make(chan struct{}, 1),
		clock:              clock,
		runner:             runner,
		cfg:                cfg,
		tickInterval:       tickInterval,
		probeInterval:      config.H3UpgradeProbeInterval,
		trialProbeInterval: config.H3UpgradeTrialProbeInterval,
		reviewInterval:     config.H3UpgradeReviewInterval,
		pathHealBackoff:    config.H3PathHealBackoff,
		ctx:                ctx,
		cancel:             cancel,
		loopDone:           make(chan struct{}),
		active:             make(map[uint64]context.CancelFunc),
	}
	c.st = state{
		startupProbePending: true,
		nextTick:            clock.Now().Add(tickInterval),
	}
	return c
}

func (c *controller) start() {
	if c.started {
		return
	}
	c.started = true
	go c.loop()
}

func (c *controller) hasProbeEndpoint() bool {
	return c.cfg.probeEndpoint != "" && c.cfg.probeToken != ""
}

func (c *controller) observe(now time.Time) env {
	advertised := false
	if c.cfg.altSvc != nil {
		advertised = c.cfg.altSvc.AdvertisedH3(now)
	}
	return env{now: now, advertisedH3: advertised}
}

func (c *controller) observeFull(now time.Time) env {
	e := c.observe(now)
	if c.runner != nil {
		e.idleBlock = c.runner.IdleBlock()
	}
	return e
}

func (c *controller) signal() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// send 投递不需要空闲统计观测的事件：恢复与清理结果只做状态迁移。
func (c *controller) send(ev event) {
	now := c.clock.Now()
	c.sendWithEnv(ev, c.observe(now))
}

func (c *controller) sendWithEnv(ev event, en env) {
	c.mu.Lock()
	if c.st.closed {
		c.mu.Unlock()
		return
	}
	r := &reducer{c: c, s: &c.st, env: en}
	r.handle(ev)
	c.pending = append(c.pending, r.effects...)
	c.mu.Unlock()
	c.signal()
}

func (r *reducer) handle(ev event) {
	switch ev := ev.(type) {
	case attemptOutcome:
		r.attemptOutcome(ev)
	case probeFinished:
		r.probeFinished(ev)
	case recoveryFinished:
		r.recoveryFinished(ev)
	case cleanupFinished:
		r.cleanupFinished(ev)
	case h3BecameUnavailable:
		r.h3BecameUnavailable(ev.cause)
	}
}

func (c *controller) loop() {
	defer close(c.loopDone)
	var timer timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		c.mu.Lock()
		if c.st.closed {
			c.pending = nil
			c.mu.Unlock()
			return
		}
		effects := c.pending
		c.pending = nil
		c.mu.Unlock()

		c.runEffects(effects)

		c.mu.Lock()
		if c.st.closed {
			c.pending = nil
			c.mu.Unlock()
			return
		}
		if len(c.pending) > 0 {
			c.mu.Unlock()
			continue
		}
		next := c.nextDeadlineLocked()
		c.mu.Unlock()

		now := c.clock.Now()
		if !next.IsZero() && !next.After(now) {
			c.timeDue(now)
			continue
		}
		wait := time.Duration(1<<62 - 1)
		if !next.IsZero() {
			wait = next.Sub(now)
		}
		if timer == nil {
			timer = c.clock.NewTimer(wait)
		} else {
			timer.Reset(wait)
		}
		// 计算等待时长与武装定时器之间时钟可能已越过截止时间；此时立即重算，
		// 不能等一个按旧 now 计算的定时器晚到才处理到期事件。
		if !next.IsZero() && !c.clock.Now().Before(next) {
			timer.Stop()
			continue
		}
		select {
		case <-c.ctx.Done():
			return
		case <-timer.C():
			c.timeDue(c.clock.Now())
		case <-c.wake:
			timer.Stop()
		}
	}
}

// nextDeadlineLocked 返回下一次管理循环需要看状态的时刻：固定策略 tick 与各恢复任务
// 自身的到期时间的较早者。恢复任务在清理中或已在飞时不产生新截止时间。
func (c *controller) nextDeadlineLocked() time.Time {
	s := &c.st
	next := s.nextTick
	add := func(at time.Time) {
		if at.IsZero() {
			return
		}
		if next.IsZero() || at.Before(next) {
			next = at
		}
	}
	if s.h2Down && !s.recovering && c.hasProbeEndpoint() {
		add(s.h2RecoveryDueAt)
	}
	if s.h2Down && !s.h3Unsupported && !s.recoveringH3 && s.cleaning[recoveryH3] == nil &&
		c.hasProbeEndpoint() && !s.h3CooldownUntil.IsZero() {
		add(s.h3CooldownUntil)
	}
	if s.pathDown && !s.h2Down && !s.pathHealRunning && c.hasProbeEndpoint() {
		add(s.pathHealDueAt)
	}
	return next
}

func (c *controller) timeDue(now time.Time) {
	en := c.observe(now)
	idleSampled := false
	for {
		c.mu.Lock()
		if c.st.closed {
			c.mu.Unlock()
			return
		}
		tickDue := !c.st.nextTick.IsZero() && !c.st.nextTick.After(now)
		if tickDue && !idleSampled {
			// 空闲统计只在门禁时间已到且本轮不豁免时才会被 reducer 读取。
			gate := probeLaunchGateOf(&c.st, c, en, c.st.probeUrgentPending)
			if gate.ready && !gate.bypassIdle {
				c.mu.Unlock()
				en.idleBlock = c.runner.IdleBlock()
				idleSampled = true
				continue
			}
		}
		r := &reducer{c: c, s: &c.st, env: en}
		if tickDue {
			r.tick()
			for !c.st.nextTick.After(now) {
				c.st.nextTick = c.st.nextTick.Add(c.tickInterval)
			}
		}
		r.startDueRecovery()
		c.pending = append(c.pending, r.effects...)
		c.mu.Unlock()
		return
	}
}

func (c *controller) runEffects(effects []effect) {
	for _, e := range effects {
		switch e := e.(type) {
		case launchProbeEffect:
			c.launchProbe(e.task)
		case launchLivenessEffect:
			c.launchLiveness(e.task)
		case launchCleanupEffect:
			c.launchCleanup(e.task)
		case closeIdleEffect:
			c.launchCloseIdle(e.scope)
		case cancelTaskEffect:
			c.cancelTask(e.id)
		case logEffect:
			switch e.level {
			case logInfo:
				log.Info(e.msg, e.args...)
			case logWarn:
				log.Warn(e.msg, e.args...)
			default:
				log.Debug(e.msg, e.args...)
			}
		case statEffect:
			c.recordStat(e.kind)
		}
	}
}

func (c *controller) recordStat(kind statKind) {
	switch kind {
	case statH2Down:
		stats.RecordH2Down()
	case statH3Unsupported:
		stats.RecordH3Unsupported()
	case statH3RescueOK:
		stats.RecordH3RescueOK()
	case statH3RescueFail:
		stats.RecordH3RescueFail()
	case statH2Recovered:
		stats.RecordH2Recovered()
	}
}

func (c *controller) cancelTask(id uint64) {
	c.mu.Lock()
	cancel := c.active[id]
	delete(c.active, id)
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (c *controller) taskContext(id uint64) (context.Context, bool) {
	if c.ctx.Err() != nil {
		return nil, false
	}
	ctx, cancel := context.WithCancel(c.ctx)
	c.mu.Lock()
	c.active[id] = cancel
	c.mu.Unlock()
	return ctx, true
}

func (c *controller) finishTask(id uint64) {
	c.mu.Lock()
	cancel := c.active[id]
	delete(c.active, id)
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (c *controller) launchProbe(task probeTask) {
	ctx, spec, ok := c.beginProbeTask(task)
	if !ok {
		return
	}
	c.wg.Go(func() {
		defer c.finishTask(spec.id)
		if !c.probeGrantIsActive(spec) {
			return
		}
		res := c.runner.RunProbe(ctx, spec)
		if c.ctx.Err() != nil {
			return
		}
		now := c.clock.Now()
		c.sendWithEnv(probeFinished{task: spec, result: res}, c.observeFull(now))
	})
}

// beginProbeTask 只在传入任务仍是 controller 当前 active 授权时登记任务 ctx；已被吊销或
// 替换的排队效果因此不会启动 runner。
func (c *controller) beginProbeTask(task probeTask) (context.Context, probeTask, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	g := c.st.probeGrant
	if c.st.closed || c.ctx.Err() != nil || g == nil || g.gen != task.grant || g.task != task {
		return nil, probeTask{}, false
	}
	ctx, cancel := context.WithCancel(c.ctx)
	c.active[task.id] = cancel
	return ctx, g.task, true
}

// probeGrantIsActive 在调用 runner 前复核授权仍未被吊销；之后的吊销只会取消任务 ctx，
// 迟到的结果仍按授权身份被拒。
func (c *controller) probeGrantIsActive(task probeTask) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	g := c.st.probeGrant
	return !c.st.closed && c.ctx.Err() == nil && g != nil && g.gen == task.grant && g.task == task
}

func (c *controller) launchLiveness(task livenessTask) {
	ctx, ok := c.taskContext(task.id)
	if !ok {
		return
	}
	c.wg.Go(func() {
		defer c.finishTask(task.id)
		res := c.runner.RunLiveness(ctx, task)
		if c.ctx.Err() != nil {
			return
		}
		c.send(recoveryFinished{
			taskID: task.id,
			kind:   task.kind,
			epoch:  task.epoch,
			gen:    task.gen,
			result: res,
		})
	})
}

func (c *controller) launchCleanup(task cleanupTask) {
	ctx, ok := c.taskContext(task.id)
	if !ok {
		return
	}
	c.wg.Go(func() {
		defer c.finishTask(task.id)
		c.runner.CloseIdle(ctx, task.scope)
		if c.ctx.Err() != nil {
			return
		}
		c.send(cleanupFinished{taskID: task.id, kind: task.kind})
	})
}

func (c *controller) launchCloseIdle(scope idleScope) {
	if c.ctx.Err() != nil {
		return
	}
	c.wg.Go(func() {
		c.runner.CloseIdle(c.ctx, scope)
	})
}

func (c *controller) close() {
	c.mu.Lock()
	c.st.closed = true
	c.pending = nil
	c.mu.Unlock()
	c.cancel()
	c.signal()
	<-c.loopDone
	c.wg.Wait()
}

// route 在锁内调用路由判定并同步推进 canary 计数；h3 不可用导致退回 h2 时同时结束升级相位。
func (c *controller) Route() routeDecision {
	now := c.clock.Now()
	en := c.observe(now)
	c.mu.Lock()
	defer c.mu.Unlock()
	s := &c.st
	if s.closed {
		return routeDecision{err: errClosed}
	}
	stamp := s.stamp()
	r := &reducer{c: c, s: s, env: en}
	switch {
	case s.h2Down:
		if h3RescueUnavailableAt(s, now) {
			return routeDecision{stamp: stamp, err: errH2Unavailable}
		}
		return routeDecision{target: routeSecondary, stamp: stamp, rescue: true}
	case s.upgrade != upgradeOff:
		if s.upgrade == upgradeTrial && s.upgradeReason == reasonOpportunity {
			s.canaryCounter++
			if s.canaryCounter%config.H3UpgradeCanaryDivisor != 0 {
				return routeDecision{target: routePrimary, stamp: stamp}
			}
		}
		if h3RescueUnavailableAt(s, now) {
			r.revertUpgrade(now, "h3 unavailable during the upgrade", config.H3UpgradeCooldown)
			c.pending = append(c.pending, r.effects...)
			stamp = s.stamp()
			c.signal()
			return routeDecision{target: routePrimary, stamp: stamp}
		}
		return routeDecision{target: routeSecondary, stamp: stamp}
	default:
		return routeDecision{target: routePrimary, stamp: stamp}
	}
}

// stamp 把当前状态快照进 routeStamp；调用方必须持 c.mu，回调结果按这些代次校验。
func (s *state) stamp() routeStamp {
	return routeStamp{
		h2Gen:         s.h2DownGen,
		upgradeEpoch:  s.upgradeEpoch,
		h3RescueEpoch: s.h3RescueEpoch,
		phase:         s.upgrade,
		reason:        s.upgradeReason,
	}
}

func (c *controller) rescueSkipped() bool {
	now := c.clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	return h3RescueUnavailableAt(&c.st, now)
}

func (c *controller) snapshot(now time.Time, en env, hasSecondary bool) (diag.H3State, *diag.H3UpgradeStats) {
	c.mu.Lock()
	st := c.st
	c.mu.Unlock()
	return h3StateOf(&st, c, now, hasSecondary), upgradeStatsOf(&st, c, en, now)
}

func (c *controller) reportH2Failure(stamp routeStamp, cause error) {
	c.sendWithEnv(attemptOutcome{kind: outcomeH2Failed, stamp: stamp, cause: cause}, c.observe(c.clock.Now()))
}

func (c *controller) reportRescue(stamp routeStamp, ok bool) {
	c.sendWithEnv(attemptOutcome{kind: outcomeRescue, stamp: stamp, ok: ok}, c.observe(c.clock.Now()))
}

func (c *controller) reportUpgradeResult(stamp routeStamp, ok bool) {
	c.sendWithEnv(attemptOutcome{kind: outcomeUpgrade, stamp: stamp, ok: ok}, c.observe(c.clock.Now()))
}

func (c *controller) reportH3Unavailable(cause error) {
	c.sendWithEnv(h3BecameUnavailable{cause: cause}, c.observe(c.clock.Now()))
}

func (c *controller) abandonUpgrade(epoch uint64, reason string) {
	now := c.clock.Now()
	en := c.observe(now)
	c.mu.Lock()
	if c.st.closed {
		c.mu.Unlock()
		return
	}
	r := &reducer{c: c, s: &c.st, env: en}
	r.abandonUpgrade(epoch, reason)
	c.pending = append(c.pending, r.effects...)
	c.mu.Unlock()
	if len(r.effects) > 0 {
		c.signal()
	}
}

func (c *controller) h3UnsupportedNow() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st.h3Unsupported
}
