package failover

import (
	"time"

	"github.com/nange/easyss/v3/config"
)

// qualitySample 是单条路径一次成功探针的摘要；goodput 与 RTT 都来自 /v3/probe。
type qualitySample struct {
	at         time.Time
	goodputBPS float64
	rtt        time.Duration
	round      uint64
	valid      bool
}

// qualityTracker 分别跟踪 h2/h3 的最近探针结果；升级判据只使用探针，不采样真实流量。
type qualityTracker struct {
	h2 pathState
	h3 pathState
}

// pathState 保存一条传输的探针状态；同一轮的样本只应被消费一次，已消费轮次由升级状态机维护。
type pathState struct {
	probe             qualitySample
	probeFailed       bool
	probeFailedAt     time.Time
	probeInconclusive bool
}

func (p *pathState) recordProbeSuccess(now time.Time, round uint64, rtt time.Duration, bps float64) {
	p.probe = qualitySample{
		at:         now,
		goodputBPS: bps,
		rtt:        rtt,
		round:      round,
		valid:      bps > 0 && rtt > 0,
	}
	p.probeFailed = false
	p.probeFailedAt = time.Time{}
	p.probeInconclusive = false
}

func (p *pathState) recordProbeFailure(now time.Time, round uint64) {
	p.probe = qualitySample{at: now, round: round}
	p.probeFailed = true
	p.probeFailedAt = now
	p.probeInconclusive = false
}

// recordProbeInconclusive 标记这一轮没有得到可用结论：不把异常记成失败，也不清掉上一轮
// 的成功/失败证据，但禁止旧样本继续参与成对比较和确认。
func (p *pathState) recordProbeInconclusive() {
	p.probeInconclusive = true
}

func probeFresh(s qualitySample, now time.Time) bool {
	return s.valid && !s.at.IsZero() && now.Sub(s.at) <= config.H3UpgradeProbeTTL
}

// probeState 返回路径最近一次探针对外可读的状态：ok/failed/inconclusive/stale/never。
// stale 表示最后一次成功或失败已过 TTL，或尚无可用的成功样本。
func (p *pathState) probeState(now time.Time) string {
	switch {
	case p.probeInconclusive:
		return "inconclusive"
	case p.probeFailed:
		if !p.probeFailedAt.IsZero() && now.Sub(p.probeFailedAt) <= config.H3UpgradeProbeTTL {
			return "failed"
		}
		return "stale"
	case probeFresh(p.probe, now):
		return "ok"
	case p.probe.round != 0 || !p.probe.at.IsZero():
		return "stale"
	default:
		return "never"
	}
}

// probePairFresh 返回同一轮次、双方都成功的探针样本；失败、无结论或轮次不一致都不算可比。
func probePairFresh(h2, h3 pathState, now time.Time) (qualitySample, qualitySample, bool) {
	if h2.probeFailed || h3.probeFailed || h2.probeInconclusive || h3.probeInconclusive {
		return qualitySample{}, qualitySample{}, false
	}
	if !probeFresh(h2.probe, now) || !probeFresh(h3.probe, now) {
		return qualitySample{}, qualitySample{}, false
	}
	if h2.probe.round == 0 || h2.probe.round != h3.probe.round {
		return qualitySample{}, qualitySample{}, false
	}
	return h2.probe, h3.probe, true
}

// h2ProbeDegraded 报告 h2 探针是否确认劣化（新鲜失败或低吞吐）。
func h2ProbeDegraded(p *pathState, now time.Time) bool {
	if p.probeFailed && !p.probeFailedAt.IsZero() && now.Sub(p.probeFailedAt) <= config.H3UpgradeProbeTTL {
		return true
	}
	return probeFresh(p.probe, now) && p.probe.goodputBPS < config.DegradedThroughputThreshold
}

// h2ProbeHealthy 报告是否拿到新鲜的 h2 成功探针且吞吐达到健康线；过期或无结论不能当恢复证据。
func h2ProbeHealthy(p *pathState, now time.Time) bool {
	return !p.probeFailed && !p.probeInconclusive && probeFresh(p.probe, now) &&
		p.probe.goodputBPS >= config.DegradedThroughputThreshold
}

// probeAboveFloor 报告探针 goodput 是否达到质量切换的测速下限。
func probeAboveFloor(s qualitySample) bool {
	return s.goodputBPS >= config.H3UpgradeMinGoodput
}

// h3ProbeReady 报告 h3 是否有可用于修复升级的新鲜、无失败且达到测速下限的探针结果。
func h3ProbeReady(p *pathState, now time.Time) bool {
	if p.probeFailed || p.probeInconclusive {
		return false
	}
	return probeFresh(p.probe, now) && probeAboveFloor(p.probe) && p.probe.rtt > 0
}

// betterQuality 是机会型/已升级复核的判据：h3 必须在吞吐和 RTT 两端都不劣于 h2。
// 吞吐优势达到 1.15× 时允许 h3 RTT 略高（1.2× + 20ms）；或 RTT 降到 0.85× 且吞吐不损失。
func betterQuality(h2, h3 qualitySample) bool {
	if !h2.valid || !h3.valid || h2.goodputBPS <= 0 || h3.goodputBPS <= 0 || h2.rtt <= 0 || h3.rtt <= 0 {
		return false
	}
	if h3.goodputBPS >= h2.goodputBPS*config.H3UpgradeSpeedupFactor {
		return h3.rtt <= time.Duration(float64(h2.rtt)*config.H3UpgradeRTTFactor)+config.H3UpgradeRTTMargin
	}
	return h3.rtt <= time.Duration(float64(h2.rtt)*config.H3UpgradeLatencyFactor) &&
		h3.goodputBPS >= h2.goodputBPS*config.H3UpgradeLatencyGoodputFactor
}

// repairBetter 是修复型试用的判据：只要求 h3 明显快于已劣化的 h2 基线；RTT 只做合理范围
// 校验（h2 劣化时 TCP 重传本身会抬高 RTT，不能用健康期的 RTT 比例卡 h3）。
func repairBetter(h3, baseline qualitySample) bool {
	if !h3.valid || h3.goodputBPS <= 0 {
		return false
	}
	if h3.goodputBPS < baseline.goodputBPS*config.H3UpgradeSpeedupFactor {
		return false
	}
	if h3.rtt > 0 {
		limit := config.H3UpgradeRepairRTTFloor
		if baseline.rtt > 0 {
			limit = max(time.Duration(float64(baseline.rtt)*config.H3UpgradeRepairRTTFactor), limit)
		}
		if h3.rtt > limit {
			return false
		}
	}
	return true
}
