package genpool

import (
	"context"
	"sync"
	"time"

	"github.com/nange/easyss/v3/transport"
)

const (
	defaultPathProbeTimeout = 6 * time.Second
	defaultPathBackoffMin   = 5 * time.Second
	defaultPathBackoffMax   = 60 * time.Second
	defaultPathStableAfter  = 30 * time.Second
)

type pathProbeOutcome uint8

const (
	pathProbeReachable pathProbeOutcome = iota
	pathProbeUnreachable
	pathProbeInconclusive
)

type pathState uint8

const (
	pathHealthy pathState = iota
	pathProbing
	pathDown
	pathCooldown
)

type pathConfig struct {
	Clock       Clock
	Probe       func(context.Context) pathProbeOutcome
	Timeout     time.Duration
	BackoffMin  time.Duration
	BackoffMax  time.Duration
	StableAfter time.Duration
}

// pathGuard 把连接级故障和路径级故障分开：连接失败只触发一个新建物理连接的探针，
// 只有探针确认不可达才进入 Down。无探针能力时退化为有界退避，不产生路径故障结论。
type pathGuard struct {
	mu      sync.Mutex
	clock   Clock
	probe   func(context.Context) pathProbeOutcome
	timeout time.Duration
	min     time.Duration
	max     time.Duration
	stable  time.Duration

	state         pathState
	closed        bool
	probeAttempts int
	backoff       time.Duration
	healthySince  time.Time
	timer         Timer
	timerSeq      uint64
	changed       chan struct{}

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func newPathGuard(cfg pathConfig) *pathGuard {
	if cfg.Clock == nil {
		cfg.Clock = realClock{}
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultPathProbeTimeout
	}
	if cfg.BackoffMin <= 0 {
		cfg.BackoffMin = defaultPathBackoffMin
	}
	if cfg.BackoffMax < cfg.BackoffMin {
		cfg.BackoffMax = max(defaultPathBackoffMax, cfg.BackoffMin)
	}
	if cfg.StableAfter <= 0 {
		cfg.StableAfter = defaultPathStableAfter
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &pathGuard{
		clock: cfg.Clock, probe: cfg.Probe, timeout: cfg.Timeout,
		min: cfg.BackoffMin, max: cfg.BackoffMax, stable: cfg.StableAfter,
		changed: make(chan struct{}), ctx: ctx, cancel: cancel,
	}
}

func (g *pathGuard) notifyLocked() {
	close(g.changed)
	g.changed = make(chan struct{})
}

func (g *pathGuard) stopTimerLocked() {
	if g.timer != nil {
		g.timer.Stop()
		g.timer = nil
	}
	g.timerSeq++
}

func (g *pathGuard) scheduleLocked(d time.Duration) {
	g.stopTimerLocked()
	if g.closed {
		return
	}
	g.timerSeq++
	seq := g.timerSeq
	g.timer = g.clock.AfterFunc(d, func() { g.onTimer(seq) })
}

func (g *pathGuard) bumpBackoffLocked(now time.Time) {
	stable := !g.healthySince.IsZero() && now.Sub(g.healthySince) >= g.stable
	if g.backoff == 0 || stable {
		g.backoff = g.min
	} else {
		g.backoff = min(g.backoff*2, g.max)
	}
	g.healthySince = time.Time{}
}

// beforeOpen 是普通建代的入口。Suspect/退避期间请求等待同一个结果，不自行拨号。
func (g *pathGuard) beforeOpen(ctx context.Context) error {
	for {
		g.mu.Lock()
		if g.closed {
			g.mu.Unlock()
			return context.Canceled
		}
		switch g.state {
		case pathHealthy:
			g.mu.Unlock()
			return nil
		case pathDown:
			g.mu.Unlock()
			return transport.ErrPathUnavailable
		default:
			changed := g.changed
			g.mu.Unlock()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-changed:
			}
		}
	}
}

// noteFailure 只报告连接级故障；同一轮故障只启动一个确认探针。
func (g *pathGuard) noteFailure() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.state != pathHealthy {
		return
	}
	now := g.clock.Now()
	g.bumpBackoffLocked(now)
	if g.probe == nil {
		g.state = pathCooldown
		g.scheduleLocked(g.backoff)
		g.notifyLocked()
		return
	}
	g.startProbeLocked()
}

func (g *pathGuard) isDown() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.state == pathDown
}

func (g *pathGuard) isHealthy() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.state == pathHealthy
}

// confirm 供恢复任务触发或加入一次路径确认：健康立即返回 true；有探针在飞就等待同一结果；
// Down/Cooldown 时跳过退避计时立即发起一次探针。没有探针能力时不在调用方上下文里建代。
func (g *pathGuard) confirm(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return false
	}
	switch g.state {
	case pathHealthy:
		g.mu.Unlock()
		return true
	case pathProbing:
	default:
		if g.probe == nil {
			g.mu.Unlock()
			return false
		}
		g.stopTimerLocked()
		g.startProbeLocked()
	}
	changed := g.changed
	g.mu.Unlock()
	select {
	case <-ctx.Done():
		return false
	case <-changed:
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.closed && g.state == pathHealthy
}

func (g *pathGuard) startProbeLocked() {
	g.state = pathProbing
	g.probeAttempts++
	g.notifyLocked()
	probe := g.probe
	g.wg.Go(func() {
		ctx, cancel := context.WithTimeout(g.ctx, g.timeout)
		outcome := probe(ctx)
		cancel()
		g.finishProbe(outcome)
	})
}

func (g *pathGuard) finishProbe(outcome pathProbeOutcome) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return
	}
	now := g.clock.Now()
	switch outcome {
	case pathProbeReachable:
		g.state = pathHealthy
		g.healthySince = now
		g.probeAttempts = 0
		g.stopTimerLocked()
	case pathProbeUnreachable:
		if g.probeAttempts > 1 {
			g.bumpBackoffLocked(now)
		}
		g.state = pathDown
		g.scheduleLocked(g.backoff)
	default:
		// 本次探针无法下结论（例如容量暂时耗尽）：不能把配置或容量问题升级为
		// 路径死亡，退化为有界重试，保留下一次继续确认的能力。
		if g.probeAttempts > 1 {
			g.bumpBackoffLocked(now)
		}
		g.state = pathCooldown
		g.scheduleLocked(g.backoff)
	}
	g.notifyLocked()
}

func (g *pathGuard) onTimer(seq uint64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || seq != g.timerSeq {
		return
	}
	g.timer = nil
	switch g.state {
	case pathCooldown:
		g.state = pathHealthy
		g.healthySince = g.clock.Now()
		g.notifyLocked()
	case pathDown:
		g.startProbeLocked()
	}
}

func (g *pathGuard) close() {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	g.closed = true
	g.stopTimerLocked()
	g.cancel()
	g.notifyLocked()
	g.mu.Unlock()
	g.wg.Wait()
}
