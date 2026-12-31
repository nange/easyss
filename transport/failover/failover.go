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
// 启动时按路径质量判定一次，之后 h2 常态只测 h2，慢于阈值或失败时才追加 h3。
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
	// probeRoundConfirm 是慢速确认探针：不预热，单次 512KiB 测量，仅在 h2 结果落在
	// 256KiB/s 门槛附近的抖动带时追加一轮。
	probeRoundConfirm
)

// probeRoundModeKey 将整轮测量模式随 ctx 传入默认 probeFn；测试替换的 probeFn 可忽略。
type probeRoundModeKey struct{}

// Transport 是 auto 模式的门面：持有 h2、惰性创建的 h3 与控制器，负责资源生命周期。
// 路由、升级、探针排期与恢复等策略状态全部由 controller 独占。
//
// Open 绝不等响应头。响应头依赖调用方写出 bootstrap 记录，而 bootstrap 只能在 Open 返回
// 之后写——在 Open 里等会与协议本身死锁（服务端读完首记录才提交 200）。判死因此放在尝试的
// Abort 上：会话层确认连接已死并成功失效连接后调用 Abort(AbortDead)，这里据此切换到 h3。
type Transport struct {
	cfg    Config
	ctl    *controller
	runner *autoRunner

	mu           sync.Mutex
	secondary    transport.Transport
	secondaryErr error

	// stopSlowEvidence 解除 h2 慢证据观察者；Close 时调用，nil 表示底层传输不支持该通知。
	stopSlowEvidence func()

	// done 在 Close 时关闭：Open 与惰性构造据此拒绝新工作，避免关闭后再建出 h3。
	done      chan struct{}
	closeOnce sync.Once
	// openGate 串行化 Open 准入与 Close 封口；Close 等待已进入的 Open 返回后再关闭底层传输。
	openGate        sync.Mutex
	openWG          sync.WaitGroup
	admissionClosed bool

	warnedH3 atomic.Bool
}

func New(cfg Config) *Transport {
	return newTransport(cfg, config.H3UpgradeCheckInterval)
}

// newTransport 是带判定周期的构造器；周期只由 New 与包内测试指定，不暴露成配置。
func newTransport(cfg Config, upgradeCheck time.Duration) *Transport {
	if upgradeCheck <= 0 {
		upgradeCheck = config.H3UpgradeCheckInterval
	}
	t := &Transport{cfg: cfg, done: make(chan struct{})}
	r := &autoRunner{t: t}
	r.probeFn = func(ctx context.Context, tr transport.Transport) probeOutcome {
		if mode, _ := ctx.Value(probeRoundModeKey{}).(probeRoundMode); mode == probeRoundTrial || mode == probeRoundConfirm {
			return probeTransport(ctx, tr, cfg.ProbeEndpoint, cfg.ProbeToken)
		}
		return probePeriodicTransport(ctx, tr, cfg.ProbeEndpoint, cfg.ProbeToken)
	}
	r.probeSpeed = func() (int64, int64) {
		snap := stats.Collect()
		return snap.UploadSpeed, snap.DownloadSpeed
	}
	t.runner = r
	t.ctl = newController(controllerConfig{
		probeEndpoint:     cfg.ProbeEndpoint,
		probeToken:        cfg.ProbeToken,
		rescueTimeout:     cfg.RescueTimeout,
		probeBackoff:      cfg.ProbeBackoff,
		altSvc:            cfg.AltSvc,
		canBuildSecondary: cfg.BuildSecondary != nil,
	}, systemClock{}, r, upgradeCheck)
	r.c = t.ctl
	if notifier, ok := cfg.Primary.(transport.SlowEvidenceNotifier); ok {
		t.stopSlowEvidence = notifier.OnSlowEvidence(t.ctl.reportSlowEvidence)
	}
	t.ctl.start()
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

func (t *Transport) Open(ctx context.Context, req transport.OpenRequest) (transport.Attempt, error) {
	// 关闭后不再开流：并发的 Open 会惰性建出 h3 传输，而 Close 已经跑完，那个传输
	// 与它的 UDP socket 永远不会被关闭。
	if !t.beginOpen() {
		return nil, errClosed
	}
	defer t.openWG.Done()
	if t.closing() {
		return nil, errClosed
	}
	dec := t.ctl.Route()
	if dec.err != nil {
		return nil, dec.err
	}
	if dec.target == routeSecondary {
		return t.openSecondary(ctx, req, dec)
	}
	return t.openPrimary(ctx, req, dec.stamp, false)
}

// openPrimary 在 h2 上开流：探针已确认 h2 路径不可用时，本次请求尚未写出 bootstrap，
// 在本次尚未尝试过 h3 且重新路由给出救援时直接尝试 h3；其余错误如实返回。
func (t *Transport) openPrimary(ctx context.Context, req transport.OpenRequest, stamp routeStamp, secondaryTried bool) (transport.Attempt, error) {
	if t.closing() {
		return nil, errClosed
	}
	stream, err := t.cfg.Primary.Open(ctx, req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		// 传输层的连接级错误只触发它自己的路径探针；failover 只消费探针确认后的结论。
		if errors.Is(err, transport.ErrPathUnavailable) {
			t.ctl.reportH2Failure(stamp, err)
			if secondaryTried {
				return nil, err
			}
			next := t.ctl.Route()
			if next.err != nil {
				return nil, next.err
			}
			if next.target == routeSecondary && next.rescue {
				return t.openSecondary(ctx, req, next)
			}
		}
		return nil, err
	}
	dead := func(err error) { t.ctl.reportH2Failure(stamp, err) }
	writeDead := func(err error) {
		if errors.Is(err, transport.ErrPathUnavailable) {
			dead(err)
		}
	}
	attempt := &watchAttempt{Attempt: stream, callerCtx: ctx, onDead: dead, onWriteError: writeDead}
	attempt.startConnectionFailureWatch()
	return attempt, nil
}

// openSecondary 在升级相位或 h2 判死的救援相位打开 h3 流。h3 不可用或开流失败时
// 让本次请求回到 h2，是否撤销升级由控制器的升级流结果判定。
func (t *Transport) openSecondary(ctx context.Context, req transport.OpenRequest, dec routeDecision) (transport.Attempt, error) {
	if t.closing() {
		return nil, errClosed
	}
	stamp := dec.stamp
	if dec.rescue {
		if t.ctl.rescueSkipped() {
			return nil, errH2Unavailable
		}
		secondary, err := t.secondaryTransport()
		if err != nil {
			if errors.Is(err, errClosed) {
				return nil, errClosed
			}
			t.ctl.reportH3Unavailable(err)
			return nil, errH2Unavailable
		}
		stats.RecordH3Rescue()
		t.warnH3Once()
		if t.closing() {
			return nil, errClosed
		}
		stream, err := secondary.Open(ctx, req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, err
			}
			if errors.Is(err, transport.ErrPathUnavailable) {
				t.ctl.reportRescue(stamp, false)
				return nil, errH2Unavailable
			}
			t.ctl.reportH3Unavailable(err)
			return nil, errH2Unavailable
		}
		attempt := &watchAttempt{
			Attempt:   stream,
			callerCtx: ctx,
			onRescue:  func(ok bool) { t.ctl.reportRescue(stamp, ok) },
		}
		return attempt, nil
	}
	secondary, err := t.secondaryTransport()
	if err != nil {
		if errors.Is(err, errClosed) {
			return nil, errClosed
		}
		t.ctl.reportH3Unavailable(err)
		t.ctl.abandonUpgrade(stamp.upgradeEpoch, "h3 transport unavailable")
		return t.openPrimary(ctx, req, stamp, true)
	}
	t.warnH3Once()
	if t.closing() {
		return nil, errClosed
	}
	stream, err := secondary.Open(ctx, req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		t.ctl.reportUpgradeResult(stamp, false)
		return t.openPrimary(ctx, req, stamp, true)
	}
	attempt := &watchAttempt{
		Attempt:   stream,
		callerCtx: ctx,
		onRescue:  func(ok bool) { t.ctl.reportUpgradeResult(stamp, ok) },
		onH3Failure: func(error) {
			t.ctl.reportUpgradeHardFailure(stamp)
		},
	}
	return attempt, nil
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

func (t *Transport) CloseIdle() {
	t.cfg.Primary.CloseIdle()
	if secondary := t.loadSecondary(); secondary != nil {
		secondary.CloseIdle()
	}
}

func (t *Transport) Close() error {
	t.openGate.Lock()
	t.closeOnce.Do(func() { close(t.done) })
	t.admissionClosed = true
	t.openGate.Unlock()
	t.openWG.Wait()
	// 先停止接收新路由并等待管理循环与在途任务退出，再关闭两条传输：否则任务可能
	// 在关闭后惰性建出 h3，或向已关闭的传输写探针。
	if t.stopSlowEvidence != nil {
		t.stopSlowEvidence()
	}
	t.ctl.close()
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

func (t *Transport) beginOpen() bool {
	t.openGate.Lock()
	defer t.openGate.Unlock()
	if t.admissionClosed {
		return false
	}
	t.openWG.Add(1)
	return true
}

func (t *Transport) loadSecondary() transport.Transport {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.secondary
}

func (t *Transport) Stats() transport.TransportStats {
	ts := t.cfg.Primary.Stats()
	secondary := t.loadSecondary()
	var h3 transport.TransportStats
	if secondary != nil {
		h3 = secondary.Stats()
	}
	now := t.ctl.clock.Now()
	up, down := t.runner.probeSpeed()
	en := t.ctl.observe(now)
	en.idleBlock = t.runner.idleBlockForStats(up, down, ts, h3, secondary != nil)
	state, upgrade := t.ctl.snapshot(now, en, secondary != nil)
	ts.H3Upgrade = upgrade
	if secondary == nil {
		// h3 池是惰性创建的：还没建就仍是待命状态。判死与冷却必须在提前返回之前判，
		// 否则它们恰好发生在池没建出来的时候（构建立即失败、救援先失败）会被遮成 standby。
		ts.H3State = state
		return ts
	}
	ts.H3Conns = h3.Conns
	ts.H3ActiveStreams = h3.ActiveStreams
	ts.H3ConnsStatus = h3.H3ConnsStatus
	ts.H3ExpiringTargets = h3.H3ExpiringTargets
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
	if len(ts.GrowEvents) > transport.MaxGrowEvents {
		ts.GrowEvents = ts.GrowEvents[:transport.MaxGrowEvents]
	}
	ts.H3State = state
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

// watchAttempt 把底层尝试的错误信号与 Abort 结论转成观测：Abort 已处理时按 disposition
// 投递该尝试的首结果，显式的连接故障结果说明这条流所在的连接已失效。每条尝试的首结果
// 只上报一次，h2 的代迁移由控制器按路由戳去重。
type watchAttempt struct {
	transport.Attempt
	// callerCtx 是 Open 时的调用方上下文：只有它已结束时，写错误里的 context 取消/超时
	// 才是调用方收尾；否则是传输内部超时（如 http2 dialCtx），必须按路径故障处理。
	callerCtx context.Context
	// onDead 由 Abort（AbortUnresponsive / AbortDead）或显式连接故障结果触发；nil
	// 表示这一侧没有降级动作。
	onDead func(error)
	// onWriteError 只在 h2 侧设置，且只在 bootstrap 记录写出去之前生效：那时还写不进去，
	// 说明这一代连接根本建不起来；bootstrap 之后写失败属于流级收尾（目标先关、服务端
	// handler 返回），是常规事件，判死会误伤整条传输。
	onWriteError func(error)
	// onRescue 只在 h3 流上设置：消费首个真实结果（是否拿到响应）给救援负反馈/触发升级探测用。
	onRescue func(ok bool)
	// onH3Failure 只在 h3 升级流上设置：消费 408、已确认连接故障等硬失败；它不受首结果
	// one-shot 限制，首响应成功后仍可再上报一次连接失效。救援态不设置，避免同一连接
	// 上的多条流把 h3 救援失败计数集中推过阈值。
	onH3Failure func(error)
	// bootstrapped 由会话层在首记录冲刷完成后标记。
	bootstrapped atomic.Bool
	// reported 让一条尝试只上报首个结果：会话层会对同一条流等两次响应（引导窗口与
	// 判死前的收尾），第二次的结论属于同一条尝试。
	reported atomic.Bool
	// connDeadReported 让同步返回的错误与连接所有者的异步通知只上报一次连接故障。
	connDeadReported atomic.Bool
	// hardFailureReported 让同一条 h3 升级尝试的 408/连接故障只上报一次，独立于首结果 one-shot。
	hardFailureReported atomic.Bool
}

// startConnectionFailureWatch 注册连接所有者独立确认的故障回调。它不经过 Read/Write
// 的返回路径，也不为每条流启动等待协程；流正常收尾时由 transport 丢弃订阅。
func (s *watchAttempt) startConnectionFailureWatch() {
	if s.onDead == nil {
		return
	}
	source, ok := s.Attempt.(transport.ConnectionFailureNotifier)
	if !ok {
		return
	}
	source.OnConnectionFailure(s.reportConnectionFailure)
}

func (s *watchAttempt) Read(p []byte) (int, error) {
	n, err := s.Attempt.Read(p)
	if err != nil && (transport.IsConnectionFailure(err) || errors.Is(err, transport.ErrPathUnavailable)) {
		s.reportHardFailure(err)
	}
	s.observe(err)
	return n, err
}

func (s *watchAttempt) Write(p []byte) (int, error) {
	n, err := s.Attempt.Write(p)
	if err != nil && !s.bootstrapped.Load() {
		if s.isTeardown(err) {
			return n, err
		}
		// 非 408 的明确拒绝是配置/限流结论，不是传输层失败：原样返回交给会话层分类。
		// 判死会永久关掉这条传输，而恢复探测打的是同一个服务端，拒绝的原因不会自己消失。
		if transport.IsHandshakeRejected(err) || transport.IsServerAnsweredWithPage(err) {
			if transport.IsHandshakeTimeout(err) {
				if s.onH3Failure != nil {
					s.reportHardFailure(err)
				} else {
					s.reportRescue(false)
				}
			} else {
				s.reportRescue(true)
			}
			return n, err
		}
		if s.onWriteError != nil {
			s.onWriteError(err)
		}
		if s.onH3Failure != nil &&
			(transport.IsConnectionFailure(err) || errors.Is(err, transport.ErrPathUnavailable) ||
				errors.Is(err, transport.ErrInternalDialTimeout)) {
			s.reportHardFailure(err)
		} else {
			s.reportRescue(false)
		}
		// 首记录都写不出去，说明这一代连接建不起来。报成 io.ErrClosedPipe 让会话层换一条流
		// 重试；是否切到 h3 由传输层路径探针与 failover 决定。错误原文保留在包装里。
		return n, fmt.Errorf("%w: %w", io.ErrClosedPipe, err)
	}
	s.observe(err)
	return n, err
}

// isTeardown 报告写错误是否只是流在收尾（对端关闭、调用方取消/超时），与连接可用性无关。
// 调用方 ctx 已结束时任何写错误都可能是收尾（取消同时关闭连接）；调用方 ctx 仍存活时
// 只有对端正常关闭算收尾，DeadlineExceeded 等可能是内部拨号预算（http2 dialCtx）到期。
func (s *watchAttempt) isTeardown(err error) bool {
	if errors.Is(err, io.EOF) {
		return true
	}
	// 连接池换代把尚未发出的请求拒之门外（入口拒绝或拨号阶段被拒）：请求没有到达
	// 服务端，不是路径故障，由会话层换一条新流重试即可。
	if errors.Is(err, transport.ErrPoolRetired) || errors.Is(err, transport.ErrDialRetired) {
		return true
	}
	// 来源标记优先于调用方 ctx 的当前状态：拨号预算已先到期时，即使调用方随后也到期，
	// 也不能把这次失败当作调用方收尾；传输层已据此触发路径确认。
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
func (s *watchAttempt) reportRescue(ok bool) {
	if s.onRescue == nil || s.reported.Swap(true) {
		return
	}
	s.onRescue(ok)
}

func (s *watchAttempt) reportHardFailure(err error) {
	if err == nil || s.onH3Failure == nil {
		return
	}
	if s.hardFailureReported.CompareAndSwap(false, true) {
		s.onH3Failure(err)
	}
}

func (s *watchAttempt) observe(err error) {
	if err == nil {
		return
	}
	if errors.Is(err, io.EOF) {
		return
	}
	// onDead 为 nil 表示这一侧没有降级动作（h3 救援路径）：连接换代由 genpool 封存
	// 当前代并新建代完成，这里什么都不做，绝不能对 nil 求值。
	if s.onDead != nil && errors.Is(err, transport.ErrPathUnavailable) &&
		!errors.Is(err, transport.ErrPoolRetired) && !errors.Is(err, transport.ErrDialRetired) {
		s.reportConnectionFailure(err)
	}
}

func (s *watchAttempt) reportConnectionFailure(err error) {
	if err == nil || s.onDead == nil || !errors.Is(err, transport.ErrPathUnavailable) {
		return
	}
	if s.connDeadReported.CompareAndSwap(false, true) {
		s.onDead(err)
	}
}

func (s *watchAttempt) AwaitResponse(ctx context.Context) error {
	err := s.Attempt.AwaitResponse(ctx)
	switch {
	case err == nil || transport.IsServerAnsweredWithPage(err):
		// 拿到任何响应都证明救援通路可用：网页应答是配置问题，不是传输问题。
		s.reportRescue(true)
	case transport.IsHandshakeTimeout(err):
		if s.onH3Failure != nil {
			s.reportHardFailure(err)
		} else {
			s.reportRescue(false)
		}
	case errors.Is(err, transport.ErrPoolRetired) || errors.Is(err, transport.ErrDialRetired):
		// 连接池换代把未发出的请求拒之门外，不是路径结论；会话层会换新流重试，
		// settleDeadStream 再次调用本方法时也不得据此上报负反馈。
	case errors.Is(err, context.Canceled) || isContextDone(ctx):
		// 调用方取消/超时（含 bootstrap 响应窗口到期）不是路径失败，与 Write 路径的
		// isTeardown 口径一致。awaiter 自己返回的 DeadlineExceeded 仍按失败计；
		// 等待窗口到期后的真实结论由随后 ConnAlive 的首个 known 结果或 Abort 已处理时的路径结论给出。
	case transport.IsConnectionFailure(err) || errors.Is(err, transport.ErrPathUnavailable):
		if s.onH3Failure != nil {
			s.reportHardFailure(err)
		} else {
			s.reportRescue(false)
		}
	case !transport.IsHandshakeRejected(err):
		s.reportRescue(false)
	}
	return err
}

// isContextDone 报告等待响应所用 ctx 是否已因调用方取消/超时而结束。
func isContextDone(ctx context.Context) bool {
	return errors.Is(ctx.Err(), context.Canceled) || errors.Is(ctx.Err(), context.DeadlineExceeded)
}

func (s *watchAttempt) ConnAlive(ctx context.Context) (alive, ok bool) {
	if ctx.Err() != nil {
		return false, false
	}
	alive, ok = s.Attempt.ConnAlive(ctx)
	if !ok || ctx.Err() != nil {
		// 探测 ctx 已结束（调用方超时或判活预算到期）不是已知结论，不上报失败；
		// 结论由后续 Abort 已处理时的路径结论补报。
		return false, false
	}
	// bootstrap 等待窗口到期后，调用方会问同连接是否存活：这是首个真实结论，
	// 慢成功要清掉旧失败，死连接要计入救援/升级负反馈。
	s.reportRescue(alive)
	return alive, ok
}

// Abort 先执行底层治理；已处理时把这次尝试的首个真实结果交给策略：软退役计入路径
// 不可用，硬失效计入路径死亡。返回 true 不代表本调用首次认领治理权，尝试首结果由
// reportRescue 的 one-shot 保证只上报一次。
func (s *watchAttempt) Abort(disposition transport.AbortDisposition) bool {
	if !s.Attempt.Abort(disposition) {
		// 治理没有生效时，这次尝试不再拥有可上报的路径结论：后续 settle 等 AwaitResponse
		// 只用于等待收尾，不能借迟到的响应影响升级/救援反馈。
		s.reported.Store(true)
		return false
	}
	switch disposition {
	case transport.AbortUnresponsive:
		if s.onDead != nil {
			s.onDead(errRetiredForRetry)
		}
		s.reportRescue(false)
	case transport.AbortDead:
		if s.onDead != nil {
			s.onDead(errInvalidated)
		}
		// 等待窗口与 ConnAlive 都没能给出结论、最终由判死重试收尾时，失效本身证明这条
		// 路径拿不到响应。reported 保证与 ConnAlive/AwaitResponse 的首个结论 one-shot。
		s.reportRescue(false)
	}
	return true
}

func (s *watchAttempt) MarkBootstrapSent() {
	s.bootstrapped.Store(true)
	s.Attempt.MarkBootstrapSent()
}

var (
	_ transport.Transport           = (*Transport)(nil)
	_ transport.ServerAddrDescriber = (*Transport)(nil)
)

var (
	_ transport.Attempt = (*watchAttempt)(nil)
)
