package failover

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/diag"
)

// Config 组合 h2 与 h3 两条传输：h2 是默认路径，被判死时启用 h3 救援；
// 同时按路径质量（h2 劣化或 h3 明确更优）试用 h3 并在确认后保留。
type Config struct {
	// Primary 是 h2 传输，始终存在。
	Primary transport.Transport
	// BuildSecondary 惰性创建 h3 传输：h2 正常的常规路径不占 UDP socket。
	BuildSecondary func() (transport.Transport, error)
	// ProbeEndpoint/ProbeToken 同时用于 h2 恢复探测与 h2/h3 质量探针；token 为空时二者都不可用，
	// h2 判死后不再尝试恢复。
	ProbeEndpoint string
	ProbeToken    string
	// RescueTimeout 是恢复探测等待首个响应头的上限。
	RescueTimeout time.Duration
	// ProbeBackoff 覆盖恢复探测的退避序列；为空时用 config.H3ProbeBackoff。
	ProbeBackoff []time.Duration
	// AltSvc 记录服务端响应里的 Alt-Svc 宣告，由 h2 传输的 OnResponse 回调写入。
	AltSvc *AltSvc
}

type probeRoundMode uint8

const (
	probeRoundPeriodic probeRoundMode = iota
	probeRoundTrial
)

// probeRoundModeKey 将整轮测量模式随 ctx 传入默认 probeFn；测试替换的 probeFn 可忽略。
type probeRoundModeKey struct{}

// Transport 是 auto 模式的状态机：h2 判死后走 h3，h2 恢复后切回；按路径质量在 h2 劣化或
// h3 明确更优时试用并保留 h3（见 upgrade.go）。
//
// Open 绝不等响应头。响应头依赖调用方写出 bootstrap 记录，而 bootstrap 只能在 Open 返回
// 之后写——在 Open 里等会与协议本身死锁（服务端读完首记录才提交 200）。判死因此放在流的
// 失效信号上：代理层确认连接已死时调 InvalidateConn，流级失败未能确证连接已死时调
// RetireConn（只退役换代、不关旧连接）；两者都据此触发降级切换 h3，或消费 h3 的恢复结果。
type Transport struct {
	cfg Config

	mu           sync.Mutex
	secondary    transport.Transport
	secondaryErr error

	// done 在 Close 时关闭，用来打断恢复探测的退避睡眠：否则 h2 判死期间关闭客户端会
	// 留下一个永远对已关闭传输重试的 goroutine。
	done      chan struct{}
	closeOnce sync.Once
	ctx       context.Context
	cancel    context.CancelFunc

	h2Down        atomic.Bool
	h2DownMu      sync.Mutex
	h2DownGen     atomic.Uint64
	h3Unsupported atomic.Bool
	recovering    atomic.Bool
	warnedH3      atomic.Bool

	// h3Failures 是救援路径的连续 h3 失败次数，达到阈值后按 h3CooldownUntil 暂停 h3：
	// 流的 Open 只表示"流已交出"，握手失败在首写/等响应时才出现（见 observeRescue）。
	h3Failures           atomic.Int32
	h3CooldownUntil      atomic.Int64
	h3ProbeCooldownUntil atomic.Int64
	recoveringH3         atomic.Bool
	pathDown             atomic.Bool
	pathHealRunning      atomic.Bool
	h3RecoveryWake       chan struct{}
	pathHealWake         chan struct{}

	// 升级到 h3 的状态：upgrade/upgradeReason/probeUnsupportedUntil 是原子镜像（Open/Stats 只读），
	// 其余字段由 stateMu 保护。
	upgrade                 atomic.Int32
	upgradeReason           atomic.Int32
	upgradeEpoch            atomic.Uint64
	probeUnsupportedUntil   atomic.Int64
	canaryCounter           atomic.Uint64
	stateMu                 sync.Mutex
	cooldownUntil           time.Time
	trial                   trialState
	lastTrial               trialState // 最近一次结束的 trial；保留开始时间与确认/拒绝计数供退出后诊断
	upgraded                upgradedState
	quality                 qualityTracker
	upgradeFailStreak       int // 升级流首响应传输失败连续次数；达到阈值只请求即时探针
	probeInFlight           bool
	startupProbePending     bool   // 启动后首轮质量探针绕过空闲门控；发起即消费
	retryProbePending       bool   // 试用失败进入冷却后的下一次质量探针绕过空闲门控；发起或进入新 trial 即消费
	probeRound              uint64 // 最近一轮探针（含故障归因探针）的轮次
	nextProbeAt             time.Time
	lastProbeAt             time.Time // 最近一轮探针（含故障归因探针）发起时间，用于节流真实流失败触发的探测
	probeUrgentPending      bool      // 真实流失败请求的故障归因探针，等待下一判定周期发起
	probeBackoffUntil       time.Time // 周期探针的端点限流退避截止，独立于可被提前的 nextProbeAt
	probeUrgentBackoffUntil time.Time // 故障归因探针的短限流退避截止，不随复核周期放大
	probeBackoff            time.Duration
	// off 相位单侧 h3 质量探针失败的短退避状态，由 stateMu 保护。
	probeRetryCount   int
	probeRetryQuality bool // 本次短退避序列由启动首轮质量不达标触发
	h3ProbeFailStreak int
	h3RescueBackoff   time.Duration
	h3RescueEpoch     uint64
	healProbePending  bool // 故障恢复后的下一次质量探针绕过空闲门控；发起即消费
	pathHealAttempt   int
	pathHealBackoff   []time.Duration
	pathEpoch         uint64
	probeIdleSkips    uint64
	lastExitReason    string
	blockedReason     string
	// upgradeCheck 是升级判定循环的周期（测试可传大值让循环只由手动 tick 驱动）。
	upgradeCheck       time.Duration
	probeInterval      time.Duration
	trialProbeInterval time.Duration
	reviewInterval     time.Duration
	// probeFn 执行单条传输的质量测量或故障归因探针；测试可替换为确定性桩，生产默认走 probeTransport。
	probeFn func(context.Context, transport.Transport) probeOutcome
	// probeSpeed 返回当前隧道上传/下载速度（字节/秒），只含真实代理流；测试可注入。
	probeSpeed func() (uploadBPS, downloadBPS int64)
}

func New(cfg Config) *Transport {
	return newTransport(cfg, config.H3UpgradeCheckInterval)
}

// newTransport 是带判定周期的构造器；周期只由 New 与包内测试指定，不暴露成配置。
func newTransport(cfg Config, upgradeCheck time.Duration) *Transport {
	if upgradeCheck <= 0 {
		upgradeCheck = config.H3UpgradeCheckInterval
	}
	ctx, cancel := context.WithCancel(context.Background())
	t := &Transport{
		cfg:                 cfg,
		done:                make(chan struct{}),
		ctx:                 ctx,
		cancel:              cancel,
		upgradeCheck:        upgradeCheck,
		probeInterval:       config.H3UpgradeProbeInterval,
		trialProbeInterval:  config.H3UpgradeTrialProbeInterval,
		reviewInterval:      config.H3UpgradeReviewInterval,
		startupProbePending: true,
		pathHealBackoff:     config.H3PathHealBackoff,
		h3RecoveryWake:      make(chan struct{}, 1),
		pathHealWake:        make(chan struct{}, 1),
	}
	t.probeFn = func(ctx context.Context, tr transport.Transport) probeOutcome {
		if mode, _ := ctx.Value(probeRoundModeKey{}).(probeRoundMode); mode == probeRoundTrial {
			return probeTransport(ctx, tr, cfg.ProbeEndpoint, cfg.ProbeToken)
		}
		return probePeriodicTransport(ctx, tr, cfg.ProbeEndpoint, cfg.ProbeToken)
	}
	t.probeSpeed = func() (int64, int64) {
		snap := stats.Collect()
		return snap.UploadSpeed, snap.DownloadSpeed
	}
	go t.runUpgrade()
	return t
}

// closing 报告传输是否已关闭。
func (t *Transport) closing() bool {
	select {
	case <-t.done:
		return true
	default:
		return false
	}
}

func (t *Transport) Open(ctx context.Context, req transport.OpenRequest) (transport.Stream, error) {
	// 关闭后不再开流：并发的 Open 会惰性建出 h3 传输，而 Close 已经跑完，那个传输
	// 与它的 UDP socket 永远不会被关闭。
	if t.closing() {
		return nil, errClosed
	}
	// 代次与 epoch 都在相位读取前捕获：期间若判死/相位切换，旧代流的结果只作用在旧代上，
	// 不会撤销新相位或把已恢复的 h2 再次判死。
	gen := t.h2DownGen.Load()
	// epoch 在相位读取前捕获：期间若相位切换，旧 epoch 的结果/失败只会被忽略，
	// 不会撤销新相位。
	epoch := t.upgradeEpoch.Load()
	switch {
	case t.h2Down.Load():
		return t.openSecondary(ctx, req, errH2Unavailable)
	case upgradePhase(t.upgrade.Load()) != upgradeOff:
		return t.openUpgraded(ctx, req, epoch, gen)
	default:
		return t.openPrimary(ctx, req, gen)
	}
}

// openPrimary 在 h2 上开流：开流阶段失败就是 h2 不可用，本次把错误如实返回，代理层按自己的
// 重试预算重来时会直接走 h3。
func (t *Transport) openPrimary(ctx context.Context, req transport.OpenRequest, gen uint64) (transport.Stream, error) {
	stream, err := t.cfg.Primary.Open(ctx, req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		t.markH2DownForGen(gen, err)
		return nil, err
	}
	dead := func(err error) { t.markH2DownForGen(gen, err) }
	return &watchStream{Stream: stream, callerCtx: ctx, onDead: dead, onWriteError: dead}, nil
}

// shouldRouteH2 决定 trial 里的新流是否仍走 h2：机会型 trial 只把 1/4 新流作为 canary 交给
// h3，其余留在 h2 控制影响面。
func (t *Transport) shouldRouteH2() bool {
	if upgradePhase(t.upgrade.Load()) != upgradeTrial || upgradeReason(t.upgradeReason.Load()) != reasonOpportunity {
		return false
	}
	return t.canaryCounter.Add(1)%config.H3UpgradeCanaryDivisor != 0
}

// openUpgraded 在升级到 h3 的相位里开流：机会型 trial 的 h2 canary 走主传输；h3 不可用或
// 开流失败时让本次请求回到 h2。开流失败计入真实流失败信号，是否撤销升级由成对探针判定。
func (t *Transport) openUpgraded(ctx context.Context, req transport.OpenRequest, epoch, gen uint64) (transport.Stream, error) {
	if t.shouldRouteH2() {
		return t.openPrimary(ctx, req, gen)
	}
	if t.h3Skipped() {
		t.abandonUpgrade(epoch, "h3 unavailable during the upgrade")
		return t.openPrimary(ctx, req, gen)
	}
	secondary, err := t.secondaryTransport()
	if err != nil {
		t.markH3Unsupported(err)
		t.abandonUpgrade(epoch, "h3 transport unavailable")
		return t.openPrimary(ctx, req, gen)
	}
	t.warnH3Once()
	stream, err := secondary.Open(ctx, req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		t.observeUpgradeResult(epoch, false)
		return t.openPrimary(ctx, req, gen)
	}
	return &watchStream{
		Stream:    stream,
		callerCtx: ctx,
		onRescue:  func(ok bool) { t.observeUpgradeResult(epoch, ok) },
	}, nil
}

func (t *Transport) openSecondary(ctx context.Context, req transport.OpenRequest, cause error) (transport.Stream, error) {
	if t.closing() {
		return nil, errClosed
	}
	// 服务端明确没有 h3，或连续救援失败后的冷却期内：按 h2 不可用直接报错。继续尝试
	// 会让每个请求都白等一次握手超时（最长 5s），负反馈的全部意义就在于此。
	gen := t.h2DownGen.Load()
	if t.h3Skipped() {
		return nil, cause
	}
	secondary, err := t.secondaryTransport()
	if err != nil {
		t.markH3Unsupported(err)
		return nil, cause
	}
	stats.RecordH3Rescue()
	t.warnH3Once()
	stream, err := secondary.Open(ctx, req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		t.markH3Unsupported(err)
		return nil, cause
	}
	// 这里不挂 onDead：某条 QUIC 连接死掉由连接池自己换代重拨，判成"服务端不支持 h3"
	// 会让一次网络切换永久关掉救援路径。onRescue 只消费首个真实结果。
	return &watchStream{
		Stream:    stream,
		callerCtx: ctx,
		onRescue:  func(ok bool) { t.observeRescue(gen, ok) },
	}, nil
}

func (t *Transport) secondaryTransport() (transport.Transport, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closing() {
		return nil, errClosed
	}
	if t.secondary != nil {
		return t.secondary, nil
	}
	if t.secondaryErr != nil {
		return nil, t.secondaryErr
	}
	if t.cfg.BuildSecondary == nil {
		t.secondaryErr = errH3Unavailable
		return nil, t.secondaryErr
	}
	secondary, err := t.cfg.BuildSecondary()
	if err != nil {
		t.secondaryErr = err
		return nil, err
	}
	t.secondary = secondary
	return secondary, nil
}

// warnH3Once 在首次真正走 h3 时打一条实验性提示。
func (t *Transport) warnH3Once() {
	if t.warnedH3.CompareAndSwap(false, true) {
		log.Warn("[TRANSPORT] h3 is an experimental transport: used when h2 fails or a quality-checked upgrade selects h3")
	}
}

func (t *Transport) markH2Down(cause error) {
	t.markH2DownForGen(t.h2DownGen.Load(), cause)
}

// markH2DownForGen 只接受属于 gen 这一代的失效信号：h2 恢复后，旧代流迟到的
// InvalidateConn/ErrConnRetired 不能把新代重新判死。
func (t *Transport) markH2DownForGen(gen uint64, cause error) {
	t.h2DownMu.Lock()
	if t.h2Down.Load() || t.h2DownGen.Load() != gen {
		t.h2DownMu.Unlock()
		return
	}
	t.h2DownGen.Add(1)
	t.h2Down.Store(true)
	t.h2DownMu.Unlock()
	t.stateMu.Lock()
	t.cooldownUntil = time.Time{}
	t.pathEpoch++
	t.pathDown.Store(false)
	t.revertUpgradeLocked(time.Now(), "h2 transport failed", 0)
	t.stateMu.Unlock()
	stats.RecordH2Down()
	log.Warn("[TRANSPORT] h2 transport failed, falling back to h3", "err", cause.Error())
	t.startRecovery()
	t.startH3Recovery()
	t.wakePathHeal()
}

func (t *Transport) markH3Unsupported(cause error) {
	if !t.h3Unsupported.CompareAndSwap(false, true) {
		return
	}
	stats.RecordH3Unsupported()
	log.Warn("[TRANSPORT] h3 transport unavailable on this server, not retrying", "err", cause.Error())
}

// h3CoolingDown 报告连续救援失败后的暂停期是否还没过。
func (t *Transport) h3CoolingDown() bool {
	until := t.h3CooldownUntil.Load()
	return until != 0 && time.Now().UnixNano() < until
}

func (t *Transport) h3Skipped() bool {
	return t.h3Unsupported.Load() || t.h3CoolingDown()
}

func (t *Transport) hasProbeEndpoint() bool {
	return t.cfg.ProbeEndpoint != "" && t.cfg.ProbeToken != ""
}

func (t *Transport) wakeH3Recovery() {
	select {
	case t.h3RecoveryWake <- struct{}{}:
	default:
	}
}

func (t *Transport) wakePathHeal() {
	select {
	case t.pathHealWake <- struct{}{}:
	default:
	}
}

// observeRescue 把救援流的首个结果变成 h3 的可用性信号：拿到响应即清零，连续失败
// 达到阈值就暂停 h3。救援流的 Open 不等握手，没有这一层的话服务端没开 h3 或 UDP 被
// 封锁时，负缓存永远不生效。
func (t *Transport) observeRescue(gen uint64, ok bool) {
	// 相位、h2Down 与代次检查必须和计数在同一把锁内完成：否则旧 h2Down 阶段的救援结果
	// 会插进新 trial 计数，或在 h2 恢复后累加失败并触发救援冷却。
	now := time.Now()
	t.stateMu.Lock()
	if upgradePhase(t.upgrade.Load()) != upgradeOff || !t.h2Down.Load() || t.h2DownGen.Load() != gen {
		t.stateMu.Unlock()
		return
	}
	if ok {
		t.clearH3RescueStateLocked()
		stats.RecordH3RescueOK()
		t.stateMu.Unlock()
		t.wakeH3Recovery()
		return
	}
	stats.RecordH3RescueFail()
	if t.h3Failures.Add(1) < config.HTTP3RescueFailThreshold {
		t.stateMu.Unlock()
		return
	}
	t.h3Failures.Store(0)
	cooldown := t.armH3RescueCooldownLocked(now)
	t.stateMu.Unlock()
	log.Warn("[TRANSPORT] h3 rescue keeps failing, pausing h3",
		"cooldown", cooldown)
	t.startH3Recovery()
}

func nextH3RescueCooldown(prev time.Duration) time.Duration {
	if prev <= 0 {
		return config.HTTP3RescueCooldownBase
	}
	return min(prev*2, config.HTTP3RescueCooldown)
}

func (t *Transport) armH3RescueCooldownLocked(now time.Time) time.Duration {
	t.h3RescueEpoch++
	t.h3RescueBackoff = nextH3RescueCooldown(t.h3RescueBackoff)
	t.h3CooldownUntil.Store(now.Add(t.h3RescueBackoff).UnixNano())
	return t.h3RescueBackoff
}

func (t *Transport) clearH3RescueStateLocked() {
	t.h3RescueEpoch++
	t.h3Failures.Store(0)
	t.h3RescueBackoff = 0
	t.h3CooldownUntil.Store(0)
}

// startH3Recovery 在 h2 判死、h3 又因连续救援失败暂停时，在冷却结束后用轻量存活探测复核
// 并续期：不依赖用户请求触发，恢复成功后立即允许请求再次尝试 h3。
func (t *Transport) startH3Recovery() {
	if t.closing() {
		return
	}
	if !t.h2Down.Load() || !t.h3CoolingDown() || t.h3Unsupported.Load() || !t.hasProbeEndpoint() {
		t.wakeH3Recovery()
		return
	}
	if !t.recoveringH3.CompareAndSwap(false, true) {
		t.wakeH3Recovery()
		return
	}
	go t.h3RecoveryLoop()
}

func (t *Transport) h3RecoveryLoop() {
	for !t.closing() && t.h2Down.Load() {
		t.stateMu.Lock()
		until := t.h3CooldownUntil.Load()
		t.stateMu.Unlock()
		if until == 0 {
			break
		}
		if wait := time.Until(time.Unix(0, until)); wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
			case <-t.h3RecoveryWake:
				timer.Stop()
				continue
			case <-t.done:
				timer.Stop()
				t.recoveringH3.Store(false)
				return
			}
		}
		if t.closing() || !t.h2Down.Load() || t.h3Unsupported.Load() {
			break
		}
		t.stateMu.Lock()
		until = t.h3CooldownUntil.Load()
		epoch := t.h3RescueEpoch
		t.stateMu.Unlock()
		if until == 0 {
			break
		}
		if time.Now().Before(time.Unix(0, until)) {
			continue
		}
		ok := t.probeH3Liveness()
		t.stateMu.Lock()
		if t.closing() || !t.h2Down.Load() || t.h3Unsupported.Load() {
			t.stateMu.Unlock()
			break
		}
		if t.h3RescueEpoch != epoch {
			t.stateMu.Unlock()
			continue
		}
		if ok {
			t.stateMu.Unlock()
			t.recycleSecondaryIdle()
			t.stateMu.Lock()
			if t.closing() || !t.h2Down.Load() || t.h3Unsupported.Load() {
				t.stateMu.Unlock()
				break
			}
			if t.h3RescueEpoch != epoch {
				t.stateMu.Unlock()
				continue
			}
			t.clearH3RescueStateLocked()
			t.stateMu.Unlock()
			log.Info("[TRANSPORT] h3 rescue liveness recovered, clearing cooldown")
			break
		}
		if t.h3CooldownUntil.Load() != 0 {
			t.armH3RescueCooldownLocked(time.Now())
		}
		t.stateMu.Unlock()
		t.recycleSecondaryIdle()
	}
	t.recoveringH3.Store(false)
	if !t.closing() && t.h2Down.Load() && t.h3CoolingDown() {
		t.startH3Recovery()
	}
}

func (t *Transport) probeH3Liveness() bool {
	secondary, err := t.secondaryTransport()
	if err != nil {
		t.markH3Unsupported(err)
		return false
	}
	return t.probeLiveness(secondary)
}

// startRecovery 在 h2 判死期间按退避序列探测它是否恢复。退出与判死的竞态由
// recoveryLoop 尾部复查处理：清掉 recovering 之后若 h2Down 又变回 true，重新起一轮。
func (t *Transport) startRecovery() {
	if !t.hasProbeEndpoint() {
		// 没有探测令牌就只能等进程重启：盲试会让每个请求都多付一次握手超时。
		return
	}
	if t.closing() || !t.recovering.CompareAndSwap(false, true) {
		return
	}
	go t.recoveryLoop()
}

func (t *Transport) recoveryLoop() {
	backoff := t.cfg.ProbeBackoff
	if len(backoff) == 0 {
		backoff = config.H3ProbeBackoff
	}
	for i := 0; t.h2Down.Load() && !t.closing(); i++ {
		delay := backoff[len(backoff)-1]
		if i < len(backoff) {
			delay = backoff[i]
		}
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-t.done:
			timer.Stop()
			t.recovering.Store(false)
			return
		}
		if !t.h2Down.Load() {
			break
		}
		gen := t.h2DownGen.Load()
		if t.probePrimary() {
			if t.finishH2Recovery(gen) {
				stats.RecordH2Recovered()
				log.Info("[TRANSPORT] h2 transport recovered, switching back")
				break
			}
			if t.closing() || !t.h2Down.Load() {
				break
			}
			continue
		}
		t.recyclePrimaryIdle()
	}
	// 先清标志再复查：清标志与判死之间的窗口里若又发生一次 markH2Down，它的
	// startRecovery 会因为 recovering 仍为 true 而退出，h2 就永久停在 down。
	t.recovering.Store(false)
	if t.h2Down.Load() && !t.closing() {
		t.startRecovery()
	}
}

func (t *Transport) finishH2Recovery(gen uint64) bool {
	t.h2DownMu.Lock()
	defer t.h2DownMu.Unlock()
	if t.closing() || !t.h2Down.Load() || t.h2DownGen.Load() != gen {
		return false
	}
	// 旧空闲连接必须先于恢复状态发布回收，否则窗口内的新请求可能拿到刚判定故障的连接。
	t.CloseIdle()
	t.h2Down.Store(false)
	t.noteH2Recovered()
	return true
}

func (t *Transport) probePrimary() bool {
	return t.probeLiveness(t.cfg.Primary)
}

func (t *Transport) probeLiveness(tr transport.Transport) bool {
	timeout := t.cfg.RescueTimeout
	if timeout <= 0 {
		timeout = config.HTTP3RescueTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	stream, err := tr.Open(ctx, transport.OpenRequest{
		Endpoint:     t.cfg.ProbeEndpoint,
		Salt:         t.cfg.ProbeToken,
		HighPriority: true,
		Probe:        true,
		Target:       "probe",
	})
	if err != nil {
		return false
	}
	defer stream.Close() //nolint:errcheck
	return stream.AwaitResponse(ctx) == nil
}

func (t *Transport) CloseIdle() {
	t.cfg.Primary.CloseIdle()
	if secondary := t.loadSecondary(); secondary != nil {
		secondary.CloseIdle()
	}
}

func (t *Transport) recyclePrimaryIdle() {
	if !t.closing() {
		t.cfg.Primary.CloseIdle()
	}
}

func (t *Transport) recycleSecondaryIdle() {
	if t.closing() {
		return
	}
	if secondary := t.loadSecondary(); secondary != nil {
		secondary.CloseIdle()
	}
}

func (t *Transport) Close() error {
	t.closeOnce.Do(func() {
		close(t.done)
		t.cancel()
	})
	t.mu.Lock()
	secondary := t.secondary
	t.mu.Unlock()
	err := t.cfg.Primary.Close()
	if secondary != nil {
		if cerr := secondary.Close(); err == nil {
			err = cerr
		}
	}
	return err
}

func (t *Transport) loadSecondary() transport.Transport {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.secondary
}

func (t *Transport) Stats() transport.TransportStats {
	ts := t.cfg.Primary.Stats()
	ts.H3Upgrade = t.upgradeStats()
	secondary := t.loadSecondary()
	phase := upgradePhase(t.upgrade.Load())
	if secondary == nil {
		// h3 池是惰性创建的：还没建就仍是待命状态。判死与冷却必须在提前返回之前判，
		// 否则它们恰好发生在池没建出来的时候（构建立即失败、救援先失败）会被遮成 standby。
		switch {
		case t.h3Unsupported.Load():
			ts.H3State = diag.H3StateUnsupported
		case t.h3CoolingDown():
			ts.H3State = diag.H3StateCooling
		case t.cfg.BuildSecondary == nil:
			ts.H3State = diag.H3StateOff
		case t.h2Down.Load():
			ts.H3State = diag.H3StateActive
		case phase == upgradeTrial:
			ts.H3State = diag.H3StateTrial
		case phase == upgradeUpgraded:
			ts.H3State = diag.H3StateUpgraded
		default:
			ts.H3State = diag.H3StateStandby
		}
		return ts
	}
	h3 := secondary.Stats()
	ts.H3Conns = h3.Conns
	ts.H3ActiveStreams = h3.ActiveStreams
	ts.H3ConnsStatus = h3.H3ConnsStatus
	ts.H3Congestion = h3.H3Congestion
	if len(h3.GrowEvents) > 0 {
		// 两条传输各自维护自己的环形缓冲；合并后仍按时间最新在前，避免只看 h2 的
		// 增长事件而漏掉 h3 的 crowding/rotation。
		merged := make([]diag.GrowEvent, 0, len(ts.GrowEvents)+len(h3.GrowEvents))
		merged = append(merged, ts.GrowEvents...)
		merged = append(merged, h3.GrowEvents...)
		slices.SortStableFunc(merged, func(a, b diag.GrowEvent) int {
			return b.Time.Compare(a.Time)
		})
		ts.GrowEvents = merged
	}
	switch {
	case t.h3Unsupported.Load():
		ts.H3State = diag.H3StateUnsupported
	case t.h3CoolingDown():
		ts.H3State = diag.H3StateCooling
	case t.h2Down.Load():
		ts.H3State = diag.H3StateActive
	case phase == upgradeTrial:
		ts.H3State = diag.H3StateTrial
	case phase == upgradeUpgraded:
		ts.H3State = diag.H3StateUpgraded
	default:
		ts.H3State = diag.H3StateStandby
	}
	return ts
}

// ServerAddr 实现 transport.ServerAddrDescriber：auto 的两条传输面向同一服务端，
// 归因取主传输配置的地址即可。没有它，默认协议下握手失败日志的 server 字段恒为空。
func (t *Transport) ServerAddr() string {
	if d, ok := t.cfg.Primary.(transport.ServerAddrDescriber); ok {
		return d.ServerAddr()
	}
	return ""
}

// watchStream 把底层流的失效信号转成降级判定：引擎在确认连接已死时调 InvalidateConn，
// 在无法确证连接已死、只需换连接重试时调 RetireConn；两者都消费首个真实结果（由 failover
// 侧 CAS/one-shot 保证只上报一次）。读写错误里带 transport.ErrConnRetired 说明这一代连接
// 已作废。
type watchStream struct {
	transport.Stream
	// callerCtx 是 Open 时的调用方上下文：只有它已结束时，写错误里的 context 取消/超时
	// 才是调用方收尾；否则是传输内部超时（如 http2 dialCtx），必须按路径故障处理。
	callerCtx context.Context
	// onDead 由失效信号触发（InvalidateConn / RetireConn / ErrConnRetired）；nil 表示这一侧
	// 没有降级动作。
	onDead func(error)
	// onWriteError 只在 h2 侧设置，且只在 bootstrap 记录写出去之前生效：那时还写不进去，
	// 说明这一代连接根本建不起来；bootstrap 之后写失败属于流级收尾（目标先关、服务端
	// handler 返回），是常规事件，判死会误伤整条传输。
	onWriteError func(error)
	// onRescue 只在 h3 流上设置：消费首个真实结果（是否拿到响应）给救援负反馈/触发升级探测用。
	onRescue func(ok bool)
	// bootstrapped 由代理层在首记录冲刷完成后标记。
	bootstrapped atomic.Bool
	// reported 让一条流只上报首个结果：代理层会对同一条流等两次响应（引导窗口与
	// 判死前的收尾），第二次的结论属于同一条流。
	reported atomic.Bool
}

func (s *watchStream) Read(p []byte) (int, error) {
	n, err := s.Stream.Read(p)
	s.observe(err)
	return n, err
}

func (s *watchStream) Write(p []byte) (int, error) {
	n, err := s.Stream.Write(p)
	if err != nil && !s.bootstrapped.Load() && !s.isTeardown(err) {
		// 服务端明确拒绝不是传输层失败：原样返回交给代理层分类。判死会永久关掉这条传输，
		// 而恢复探测打的是同一个服务端，拒绝的原因不会自己消失。
		if transport.IsHandshakeRejected(err) || transport.IsServerAnsweredWithPage(err) {
			s.reportRescue(true)
			return n, err
		}
		if s.onWriteError != nil {
			s.onWriteError(err)
		}
		s.reportRescue(false)
		// 首记录都写不出去，说明这一代连接建不起来。报成 io.ErrClosedPipe 让代理层换一条流
		// 重试，而 h2 已判死，重试自然落到 h3。错误原文保留在包装里。
		return n, fmt.Errorf("%w: %w", io.ErrClosedPipe, err)
	}
	s.observe(err)
	return n, err
}

// isTeardown 报告写错误是否只是流在收尾（对端关闭、调用方取消/超时），与连接可用性无关。
// 调用方 ctx 已结束时任何写错误都可能是收尾（取消同时关闭连接）；调用方 ctx 仍存活时
// 只有对端正常关闭算收尾，DeadlineExceeded 等可能是内部拨号预算（http2 dialCtx）到期。
func (s *watchStream) isTeardown(err error) bool {
	if errors.Is(err, io.EOF) {
		return true
	}
	// 连接池换代把尚未发出的请求拒之门外（入口拒绝或拨号阶段被拒）：请求没有到达
	// 服务端，不是路径故障，由代理层换一条新流重试即可。
	if errors.Is(err, transport.ErrPoolRetired) || errors.Is(err, transport.ErrDialRetired) {
		return true
	}
	// 来源标记优先于调用方 ctx 的当前状态：拨号预算已先到期时，即使调用方随后也到期，
	// 这次失败仍属于 h2 路径故障，不能因处理得晚而丢失。
	if errors.Is(err, transport.ErrInternalDialTimeout) {
		return false
	}
	if s.callerCtx != nil {
		return s.callerCtx.Err() != nil
	}
	// 未携带调用方 ctx 时保留旧的 Canceled 收尾口径；DeadlineExceeded 默认按故障处理。
	return errors.Is(err, context.Canceled)
}

// reportRescue 上报 h3 流的首个结果；无回调与重复调用都是空操作。
func (s *watchStream) reportRescue(ok bool) {
	if s.onRescue == nil || s.reported.Swap(true) {
		return
	}
	s.onRescue(ok)
}

func (s *watchStream) observe(err error) {
	if err == nil || errors.Is(err, io.EOF) {
		return
	}
	// onDead 为 nil 表示这一侧没有降级动作（h3 救援路径）：连接换代由连接池自己重拨，
	// 这里什么都不做，绝不能对 nil 求值。
	if s.onDead != nil && errors.Is(err, transport.ErrConnRetired) &&
		!errors.Is(err, transport.ErrPoolRetired) && !errors.Is(err, transport.ErrDialRetired) {
		s.onDead(err)
	}
}

func (s *watchStream) AwaitResponse(ctx context.Context) error {
	err := s.Stream.AwaitResponse(ctx)
	switch {
	case err == nil || transport.IsServerAnsweredWithPage(err):
		// 拿到任何响应都证明救援通路可用：网页应答是配置问题，不是传输问题。
		s.reportRescue(true)
	case errors.Is(err, transport.ErrPoolRetired) || errors.Is(err, transport.ErrDialRetired):
		// 连接池换代把未发出的请求拒之门外，不是路径结论；代理层会换新流重试，
		// settleDeadStream 再次调用本方法时也不得据此上报负反馈。
	case errors.Is(err, context.Canceled) || isContextDone(ctx):
		// 调用方取消/超时（含 bootstrap 响应窗口到期）不是路径失败，与 Write 路径的
		// isTeardown 口径一致。awaiter 自己返回的 DeadlineExceeded 仍按失败计；
		// 等待窗口到期后的真实结论由随后 ConnAlive/InvalidateConn 的首个 known 结果上报。
	case !transport.IsHandshakeRejected(err):
		s.reportRescue(false)
	}
	return err
}

// isContextDone 报告等待响应所用 ctx 是否已因调用方取消/超时而结束。
func isContextDone(ctx context.Context) bool {
	return errors.Is(ctx.Err(), context.Canceled) || errors.Is(ctx.Err(), context.DeadlineExceeded)
}

func (s *watchStream) ConnAlive(ctx context.Context) (alive, ok bool) {
	if ctx.Err() != nil {
		return false, false
	}
	alive, ok = s.Stream.ConnAlive(ctx)
	if !ok || ctx.Err() != nil {
		// 探测 ctx 已结束（调用方超时或判活预算到期）不是已知结论，不上报失败；
		// 真实失效由 InvalidateConn 成功时补报。
		return false, false
	}
	// bootstrap 等待窗口到期后，调用方会问同连接是否存活：这是首个真实结论，
	// 慢成功要清掉旧失败，死连接要计入救援/升级负反馈。
	s.reportRescue(alive)
	return alive, ok
}

// RetireConn 转发底层的软退役：本流的下一次 Open 换到新一代连接，旧连接上的其他在飞流
// 不受影响；同时仍按原口径向 failover 上报这一首个结果，使 h2→h3 切换/救援负反馈不因
// 不再硬关连接而丢失。底层无法退役时返回 false，不产生任何上报。
func (s *watchStream) RetireConn() bool {
	if !s.Stream.RetireConn() {
		return false
	}
	if s.onDead != nil {
		s.onDead(errRetiredForRetry)
	}
	s.reportRescue(false)
	return true
}

func (s *watchStream) InvalidateConn() bool {
	// 底层流无法按代失效时没有真正采取任何动作，不能据此判死整条传输。
	if !s.Stream.InvalidateConn() {
		return false
	}
	if s.onDead != nil {
		s.onDead(errInvalidated)
	}
	// 等待窗口与 ConnAlive 都没能给出结论、最终由判死重试收尾时，失效本身证明这条
	// 路径拿不到响应。reported 保证与 ConnAlive/AwaitResponse 的首个结论 one-shot。
	s.reportRescue(false)
	return true
}

func (s *watchStream) MarkBootstrapSent() {
	s.bootstrapped.Store(true)
	s.Stream.MarkBootstrapSent()
}

var (
	_ transport.Transport           = (*Transport)(nil)
	_ transport.ServerAddrDescriber = (*Transport)(nil)
)

var (
	_ transport.Stream = (*watchStream)(nil)
)
