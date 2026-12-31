package failover

import (
	"context"
	"fmt"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

// autoRunner 是生产任务执行器：封装真实传输与探针函数，只执行 I/O 并返回结果。
type autoRunner struct {
	t          *Transport
	c          *controller
	probeFn    func(context.Context, transport.Transport) probeOutcome
	probeSpeed func() (uploadBPS, downloadBPS int64)
}

// probeRoundMaxRequests 是一轮质量探针最坏的单请求次数：h2 预热+测量、边界确认（h2 单次
// 512KiB）、失败或慢时追加 h3 预热+测量。整轮预算必须按最多次数计算，否则父 ctx 会提前
// 截断最后一个请求，把原本有效的样本变成 probeFailed。
const probeRoundMaxRequests = 5

func (r *autoRunner) IdleBlock() string { return r.probeIdleBlock() }

func (r *autoRunner) RunProbe(ctx context.Context, task probeTask) probeResult {
	mode := probeRoundPeriodic
	if r.c.currentPhase() == upgradeTrial {
		mode = probeRoundTrial
	}
	// 一次质量探针最坏 5 次单请求（见 probeRoundMaxRequests），总预算按最多次数计；Close 会取消 ctx。
	ctx, cancel := context.WithTimeout(ctx, probeRoundMaxRequests*config.H3UpgradeProbeTimeout+time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, probeRoundModeKey{}, mode)
	skipIdleChecks := func() bool {
		return task.bypassIdle || r.c.currentPhase() == upgradeTrial
	}
	closed := func() bool { return r.c.ctx.Err() != nil }
	var h3Err error
	gatedProbeCtx := func(probeCtx context.Context, tr transport.Transport) (probeOutcome, bool) {
		if closed() || (!skipIdleChecks() && !r.probeIdle()) {
			return probeOutcome{}, false
		}
		out := r.probeFn(probeCtx, tr)
		if closed() || (!skipIdleChecks() && !r.probeIdle()) {
			return probeOutcome{}, false
		}
		return out, true
	}
	gatedProbe := func(tr transport.Transport) (probeOutcome, bool) {
		return gatedProbeCtx(ctx, tr)
	}
	probeH2 := func() (probeOutcome, bool) {
		return gatedProbe(r.t.cfg.Primary)
	}
	probeH3 := func() (probeOutcome, bool) {
		if closed() || (!skipIdleChecks() && !r.probeIdle()) {
			return probeOutcome{}, false
		}
		secondary, err := r.t.secondaryTransport()
		if err != nil {
			h3Err = err
			return probeOutcome{status: probeFailed}, true
		}
		return gatedProbe(secondary)
	}
	// confirmH2Slow 在 h2 单轮结果落在 256KiB/s 门槛附近的抖动带时补测一轮单次 512KiB
	// 质量探针（不预热）：两轮都低于门槛才保留慢样本，任一轮达到门槛取较高 goodput 的样本；
	// 带外结果不补测。确认轮出错时以确认轮结果为准，交给既有错误分类处理。
	confirmH2Slow := func(h2 probeOutcome) (probeOutcome, bool) {
		if r.c.currentPhase() != upgradeOff || !h2SlowConfirmNeeded(h2) {
			return h2, true
		}
		confirmCtx := context.WithValue(ctx, probeRoundModeKey{}, probeRoundConfirm)
		out, ok := gatedProbeCtx(confirmCtx, r.t.cfg.Primary)
		if !ok {
			return probeOutcome{}, false
		}
		if out.status != probeOK {
			return out, true
		}
		if out.bps > h2.bps {
			return out, true
		}
		return h2, true
	}

	if task.mode == probeH2First {
		h2, ok := probeH2()
		if closed() {
			return probeResult{aborted: true}
		}
		if !ok {
			return probeResult{skipped: true, h3Err: h3Err}
		}
		h2, ok = confirmH2Slow(h2)
		if closed() {
			return probeResult{aborted: true}
		}
		if !ok {
			return probeResult{skipped: true, h3Err: h3Err}
		}
		if !task.h3Allowed || !h2NeedsH3(h2) {
			return probeResult{h2: h2, h3Skipped: true}
		}
		h3, ok := probeH3()
		if closed() {
			return probeResult{aborted: true}
		}
		if !ok {
			return probeResult{skipped: true, h3Err: h3Err}
		}
		return probeResult{h2: h2, h3: h3, h3Err: h3Err}
	}

	var h2, h3 probeOutcome
	var ok bool
	if task.round%2 == 0 {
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
	if ok {
		h2, ok = confirmH2Slow(h2)
	}
	if closed() {
		return probeResult{aborted: true}
	}
	if !ok {
		return probeResult{skipped: true, h3Err: h3Err}
	}
	return probeResult{h2: h2, h3: h3, h3Err: h3Err}
}

// h2SlowConfirmNeeded 报告 h2 单轮质量探针结果是否落在 256KiB/s 门槛附近的抖动确认带
// [H2SlowConfirmFloorBPS, H3UpgradeH2SlowThreshold)：只有这段区间的结果才补测一轮，远离门槛的
// 结果（<180KiB/s 明确慢、>=256KiB/s 明确快）维持原判，不增加流量。
func h2SlowConfirmNeeded(o probeOutcome) bool {
	return o.status == probeOK && o.bps >= float64(config.H2SlowConfirmFloorBPS) &&
		o.bps < config.H3UpgradeH2SlowThreshold
}

// h2NeedsH3 是 off 相位条件探测的追加条件：h2 探针失败，或 h2 goodput 低于 256KiB/s。
// h3 当前不可用时调用方会把结果标成 h3Skipped，不能把未探测当成一次成功或失败样本。
func h2NeedsH3(o probeOutcome) bool {
	return o.status == probeFailed || (o.status == probeOK && o.bps < config.H3UpgradeH2SlowThreshold)
}

func (r *autoRunner) RunLiveness(ctx context.Context, task livenessTask) livenessResult {
	switch task.kind {
	case livenessH2:
		return livenessResult{ok: r.probeLiveness(ctx, r.t.cfg.Primary)}
	case livenessH3:
		secondary, err := r.t.secondaryTransport()
		if err != nil {
			return livenessResult{h3Err: err}
		}
		return livenessResult{ok: r.probeLiveness(ctx, secondary)}
	case livenessPath:
		h2OK := r.probeLiveness(ctx, r.t.cfg.Primary)
		res := livenessResult{h2OK: h2OK}
		if !h2OK && !r.c.h3UnsupportedNow() {
			secondary, err := r.t.secondaryTransport()
			if err != nil {
				res.h3Err = err
			} else if r.probeLiveness(ctx, secondary) {
				res.h3OK = true
			}
		}
		return res
	}
	return livenessResult{}
}

func (r *autoRunner) CloseIdle(ctx context.Context, scope idleScope) {
	if ctx.Err() != nil {
		return
	}
	if scope.primary {
		r.t.cfg.Primary.CloseIdle()
	}
	if scope.secondary {
		if secondary := r.t.loadSecondary(); secondary != nil {
			secondary.CloseIdle()
		}
	}
}

// probeIdleBlock 返回空闲门控拒绝质量探针的具体原因；空串表示 h2/h3 都相对空闲，可以发起探针。
// 速度只含真实代理流；调用点都在探针流的生命周期之外，不会把探针自身算成活跃流。
func (r *autoRunner) probeIdleBlock() string {
	up, down := r.probeSpeed()
	primary := r.t.cfg.Primary.Stats()
	secondary := r.t.loadSecondary()
	var h3 transport.TransportStats
	if secondary != nil {
		h3 = secondary.Stats()
	}
	return r.idleBlockForStats(up, down, primary, h3, secondary != nil)
}

// idleBlockForStats 用已采集的传输统计判断空闲门控，供 Stats 等路径复用同一份快照。
func (r *autoRunner) idleBlockForStats(up, down int64, primary, secondary transport.TransportStats, hasSecondary bool) string {
	if up > config.H3UpgradeIdleMaxUploadBPS {
		return fmt.Sprintf("%supload above %d KiB/s", probeIdleBusyPrefix, config.H3UpgradeIdleMaxUploadBPS>>10)
	}
	if down > config.H3UpgradeIdleMaxDownloadBPS {
		return fmt.Sprintf("%sdownload above %d KiB/s", probeIdleBusyPrefix, config.H3UpgradeIdleMaxDownloadBPS>>10)
	}
	if primary.ActiveStreams > config.H3UpgradeIdleMaxStreams {
		return fmt.Sprintf("%sh2 active streams above %d", probeIdleBusyPrefix, config.H3UpgradeIdleMaxStreams)
	}
	if hasSecondary && secondary.ActiveStreams > config.H3UpgradeIdleMaxStreams {
		return fmt.Sprintf("%sh3 active streams above %d", probeIdleBusyPrefix, config.H3UpgradeIdleMaxStreams)
	}
	return ""
}

func (r *autoRunner) probeIdle() bool {
	return r.probeIdleBlock() == ""
}

func (r *autoRunner) probeLiveness(ctx context.Context, tr transport.Transport) bool {
	if confirmer, ok := tr.(transport.PathConfirmer); ok && !confirmer.ConfirmPath(ctx) {
		return false
	}
	timeout := r.t.cfg.RescueTimeout
	if timeout <= 0 {
		timeout = config.HTTP3RescueTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stream, err := tr.Open(ctx, transport.OpenRequest{
		Endpoint:     r.t.cfg.ProbeEndpoint,
		Salt:         r.t.cfg.ProbeToken,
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
