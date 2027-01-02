package genpool

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/internal/probeutil"
)

type degradedProbeVerdict uint8

const (
	degradedProbeInconclusive degradedProbeVerdict = iota
	degradedProbeFast
	degradedProbeSlow
	degradedProbeUnsupported
)

type degradedProbeResult struct {
	verdict  degradedProbeVerdict
	speedBPS float64
}

type degradedProbeFunc func(context.Context, *Lease) degradedProbeResult

func degradedProbeCooldown(backoff int) time.Duration {
	d := config.DegradedProbeCooldown
	for i := 0; i < backoff && d < config.ProbeMaxBackoff; i++ {
		d *= 2
	}
	return min(d, config.ProbeMaxBackoff)
}

func (g *generation) stopStallTimerLocked() {
	if g.stallTimer != nil {
		g.stallTimer.Stop()
		g.stallTimer = nil
	}
	g.stallSeq++
}

func (p *pool) ensureStallTimerLocked(g *generation) {
	if g.stallTimer == nil {
		g.stallSeq++
		seq := g.stallSeq
		g.stallTimer = p.clock.AfterFunc(config.HealthCheckInterval, func() { p.checkDegradedStall(g, seq) })
	}
}

func (p *pool) checkDegradedStall(g *generation, seq uint64) {
	now := p.clock.Now()
	var startProbe bool
	g.healthMu.Lock()
	if seq != g.stallSeq {
		g.healthMu.Unlock()
		return
	}
	g.stallTimer = nil
	if g.sealed.Load() || g.degraded.Load() || g.heavy.Load() == 0 || !g.sampling ||
		p.degradedProbeUnsupported.Load() {
		g.healthMu.Unlock()
		return
	}
	if now.Sub(g.lastAt) > 2*config.HealthCheckInterval {
		g.low = 0
		g.suspect = true
	}
	if g.suspect && !g.probeInFlight && !now.Before(g.probeHoldUntil) &&
		now.Sub(g.lastProbeAt) >= degradedProbeCooldown(g.probeBackoff) {
		g.probeInFlight = true
		g.lastProbeAt = now
		startProbe = true
	}
	g.stallSeq++
	nextSeq := g.stallSeq
	g.stallTimer = p.clock.AfterFunc(config.HealthCheckInterval, func() { p.checkDegradedStall(g, nextSeq) })
	g.healthMu.Unlock()
	if startProbe {
		p.startDegradedProbe(g)
	}
}

func (p *pool) startDegradedProbe(g *generation) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		p.clearDegradedProbe(g)
		return
	}
	p.probeWG.Add(1)
	p.mu.Unlock()
	go func() {
		defer p.probeWG.Done()
		p.runDegradedProbe(g)
	}()
}

func (p *pool) runDegradedProbe(g *generation) {
	if p.degradedProbe == nil {
		p.applyDegradedProbe(g, degradedProbeResult{verdict: degradedProbeUnsupported})
		return
	}
	lease, ok := p.acquireProbeOn(g)
	if !ok {
		p.clearDegradedProbe(g)
		return
	}
	defer lease.Release()
	ctx, cancel := context.WithTimeout(context.Background(), config.ProbeTimeout)
	defer cancel()
	p.applyDegradedProbe(g, p.degradedProbe(ctx, lease))
}

func (p *pool) clearDegradedProbe(g *generation) {
	g.healthMu.Lock()
	g.probeInFlight = false
	g.low = 0
	g.suspect = false
	g.probeSlow = 0
	g.slowLow = 0
	g.slowNotified = false
	g.slowHealthySeen = false
	g.healthMu.Unlock()
}

func (p *pool) acquireProbeOn(g *generation) (*Lease, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || g == nil || g.state != genActive || g.probeOnly ||
		g.sealed.Load() || g.degraded.Load() || g.heavy.Load() == 0 ||
		p.degradedProbeUnsupported.Load() {
		return nil, false
	}
	p.takeLeaseLocked(g, true, "")
	return &Lease{pool: p, gen: g, probe: true}, true
}

func (p *pool) applyDegradedProbe(g *generation, result degradedProbeResult) {
	now := p.clock.Now()
	var event string
	var confirmations int
	var firstUnsupported bool

	g.healthMu.Lock()
	g.probeInFlight = false
	if g.sealed.Load() || g.degraded.Load() {
		g.stopStallTimerLocked()
		g.low = 0
		g.suspect = false
		g.probeSlow = 0
		g.healthMu.Unlock()
		return
	}
	if p.degradedProbeUnsupported.Load() && result.verdict != degradedProbeUnsupported {
		g.stopStallTimerLocked()
		g.sampling = false
		g.low = 0
		g.suspect = false
		g.probeSlow = 0
		g.slowLow = 0
		g.slowNotified = false
		g.slowHealthySeen = false
		g.healthMu.Unlock()
		return
	}
	switch result.verdict {
	case degradedProbeFast:
		g.low = 0
		g.suspect = false
		g.probeSlow = 0
		g.probeBackoff = 0
		g.slowLow = 0
		g.slowNotified = false
		g.slowHealthySeen = false
		g.lastProbeAt = now
		g.probeHoldUntil = now.Add(config.DegradedProbeHoldWindow)
		g.sampling = false
		g.stopStallTimerLocked()
		event = "fast"
	case degradedProbeSlow:
		g.lastProbeAt = now
		g.probeBackoff = 0
		if g.heavy.Load() == 0 || !g.suspect {
			g.probeSlow = 0
			event = "slow-ignored"
			break
		}
		g.probeSlow++
		confirmations = g.probeSlow
		if g.probeSlow >= config.DegradedProbeConfirmCycles {
			g.probeSlow = 0
			g.suspect = false
			g.low = 0
			g.degraded.Store(true)
			g.sampling = false
			g.stopStallTimerLocked()
			event = "degraded"
		} else {
			event = "slow"
		}
	case degradedProbeUnsupported:
		g.low = 0
		g.suspect = false
		g.probeSlow = 0
		g.probeBackoff = 0
		g.slowLow = 0
		g.slowNotified = false
		g.slowHealthySeen = false
		g.lastProbeAt = now
		g.sampling = false
		g.stopStallTimerLocked()
		firstUnsupported = p.degradedProbeUnsupported.CompareAndSwap(false, true)
		event = "unsupported"
	default:
		g.lastProbeAt = now
		g.probeSlow = 0
		if g.heavy.Load() == 0 {
			g.suspect = false
		}
		g.probeBackoff++
		event = "inconclusive"
	}
	if event == "slow" || event == "slow-ignored" || event == "inconclusive" {
		p.ensureStallTimerLocked(g)
	}
	g.healthMu.Unlock()

	switch event {
	case "fast":
		log.Debug("[TRANSPORT] degraded probe fast", "gen", g.id, "probe_kb_s", int64(result.speedBPS)/1024)
	case "slow":
		log.Info("[TRANSPORT] degraded probe slow", "gen", g.id, "probe_kb_s", int64(result.speedBPS)/1024, "confirmations", confirmations)
	case "slow-ignored":
		log.Debug("[TRANSPORT] degraded probe slow ignored", "gen", g.id)
	case "degraded":
		stats.RecordSlotDegraded()
		log.Info("[TRANSPORT] slot degraded", "gen", g.id, "probe_kb_s", int64(result.speedBPS)/1024)
		p.retireDegraded(g)
	case "unsupported":
		if firstUnsupported {
			log.Warn("[TRANSPORT] degraded probe unsupported; automatic degraded disabled", "gen", g.id)
		}
	case "inconclusive":
		log.Debug("[TRANSPORT] degraded probe inconclusive", "gen", g.id)
	}
	// 只在状态迁移与锁释放之后通知；回调在探针 goroutine 中同步执行，不能持锁调用。
	if event == "degraded" {
		p.notifySlowEvidence(transport.SlowEvidenceDegraded)
	}
}

// probeDegraded 用同代连接上的 /v3/probe 载荷测量 goodput。它只回答“这条连接还能不能
// 达到吞吐阈值”，不访问源站；错误与取消均返回无结论，不触发路径探针。
func (t *Transport) probeDegraded(ctx context.Context, lease *Lease) degradedProbeResult {
	if t.probeToken == "" || lease == nil || lease.gen == nil {
		return degradedProbeResult{verdict: degradedProbeUnsupported}
	}
	if t.path == nil || !t.path.isHealthy() {
		return degradedProbeResult{verdict: degradedProbeInconclusive}
	}
	if lease.gen.sealed.Load() {
		return degradedProbeResult{verdict: degradedProbeInconclusive}
	}
	req, err := probeutil.HTTPRequest(ctx, http.MethodGet, t.serverURL, config.EndpointProbe, t.probeToken, t.userAgent)
	if err != nil {
		return degradedProbeResult{verdict: degradedProbeInconclusive}
	}
	stats.RecordSlotProbeGet()
	resp, err := lease.RoundTrip(req)
	if err != nil {
		return degradedProbeResult{verdict: degradedProbeInconclusive}
	}
	defer func() { _ = resp.Body.Close() }()
	if lease.gen.sealed.Load() {
		return degradedProbeResult{verdict: degradedProbeInconclusive}
	}

	switch probeutil.ClassifyResponse(resp) {
	case probeutil.ResponseUnsupported:
		stats.RecordSlotProbeUnsupported()
		return degradedProbeResult{verdict: degradedProbeUnsupported}
	case probeutil.ResponseInconclusive:
		return degradedProbeResult{verdict: degradedProbeInconclusive}
	}

	payload := probeutil.ReadPayload(ctx, resp.Body, nil)
	if payload.Err != nil && !errors.Is(payload.Err, io.EOF) && ctx.Err() == nil {
		return degradedProbeResult{verdict: degradedProbeInconclusive}
	}
	verdict, speed := classifyDegradedPayload(payload, resp.ContentLength, time.Now())
	if !t.path.isHealthy() || lease.gen.sealed.Load() {
		return degradedProbeResult{verdict: degradedProbeInconclusive}
	}
	switch verdict {
	case degradedProbeSlow:
		stats.RecordSlotProbeSlow()
		return degradedProbeResult{verdict: degradedProbeSlow, speedBPS: speed}
	case degradedProbeFast:
		return degradedProbeResult{verdict: degradedProbeFast, speedBPS: speed}
	default:
		return degradedProbeResult{verdict: degradedProbeInconclusive}
	}
}

func classifyDegradedPayload(payload probeutil.PayloadRead, contentLength int64, now time.Time) (degradedProbeVerdict, float64) {
	if payload.Total < contentLength {
		return degradedProbeSlow, 0
	}
	if !payload.Timed {
		return degradedProbeInconclusive, 0
	}
	speed := payload.Goodput(now)
	if speed < float64(config.DegradedThroughputThreshold) {
		return degradedProbeSlow, speed
	}
	return degradedProbeFast, speed
}
