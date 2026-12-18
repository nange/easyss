package failover

import (
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
)

func sampleOf(bps float64, rtt time.Duration) qualitySample {
	return qualitySample{at: time.Now(), goodputBPS: bps, rtt: rtt, valid: true}
}

func TestH2ProbeDegradedUsesOnlyProbeEvidence(t *testing.T) {
	now := time.Now()
	low := sampleOf(20<<10, 60*time.Millisecond)
	fast := sampleOf(1<<20, 60*time.Millisecond)
	low.at, fast.at = now, now

	var p pathState
	if h2ProbeDegraded(&p, now) {
		t.Fatal("no probe evidence must not degrade h2")
	}

	p.probe = fast
	if h2ProbeDegraded(&p, now) || !h2ProbeHealthy(&p, now) {
		t.Fatal("a healthy fresh h2 probe must be healthy and not degraded")
	}

	p.probe = low
	if !h2ProbeDegraded(&p, now) || h2ProbeHealthy(&p, now) {
		t.Fatal("a slow h2 probe is degradation evidence")
	}

	p.recordProbeFailure(now, 2)
	if !h2ProbeDegraded(&p, now) || h2ProbeHealthy(&p, now) {
		t.Fatal("a failed h2 probe is degradation evidence")
	}
	p.probeFailedAt = now.Add(-config.H3UpgradeProbeTTL - time.Second)
	if h2ProbeDegraded(&p, now) {
		t.Fatal("an expired probe failure must not degrade h2 forever")
	}
}

// 过期或缺失成功证据都不是 h2 恢复：修复型 trial 必须等到新鲜成功探针达到健康线才结束。
func TestH2ProbeHealthyRequiresFreshSuccess(t *testing.T) {
	now := time.Now()
	var p pathState
	p.recordProbeSuccess(now, 1, 60*time.Millisecond, 1<<20)
	if !h2ProbeHealthy(&p, now) {
		t.Fatal("fresh healthy probe must count as recovered")
	}
	if h2ProbeHealthy(&p, now.Add(config.H3UpgradeProbeTTL+time.Second)) {
		t.Fatal("stale probe success must not count as recovered")
	}
	p.recordProbeInconclusive()
	if h2ProbeHealthy(&p, now) {
		t.Fatal("inconclusive probe round must not clear degradation evidence")
	}
}

// 好网络浏览器场景的回归守卫：h2 RTT 60ms、h3 RTT 100ms 时，即使 h3 探针吞吐略高也不能
// 判定 h3 更好；浏览器内层 HTTP/2 窗口会被 RTT 放大成吞吐回退。
func TestBetterQualityRejectsHigherRTTOnHealthyH2(t *testing.T) {
	h2 := sampleOf(20<<20, 60*time.Millisecond)
	h2.at = time.Now()
	cases := []struct {
		name string
		bps  float64
		rtt  time.Duration
		want bool
	}{
		{"higher throughput but much higher RTT", 26 << 20, 100 * time.Millisecond, false},
		{"1.1x throughput and much higher RTT", 22 << 20, 100 * time.Millisecond, false},
		{"clearly faster and RTT within margin", 26 << 20, 85 * time.Millisecond, true},
		{"same throughput but lower RTT", 19 << 20, 45 * time.Millisecond, true},
		{"lower throughput despite lower RTT", 15 << 20, 45 * time.Millisecond, false},
		{"at the 1.15x speedup gate", 23 << 20, 85 * time.Millisecond, true},
		{"just below the 1.15x speedup gate", (23 << 20) - 1, 85 * time.Millisecond, false},
		{"1.2x throughput inside the 1.2x + 20ms RTT margin", 24 << 20, 91 * time.Millisecond, true},
		{"1.2x throughput outside the 1.2x + 20ms RTT margin", 24 << 20, 95 * time.Millisecond, false},
		{"0.85x RTT with enough goodput", 22 << 20, 50 * time.Millisecond, true},
		{"0.85x RTT but not enough goodput", 18 << 20, 50 * time.Millisecond, false},
		{"just outside the 0.85x RTT gate", 22 << 20, 53 * time.Millisecond, false},
	}
	for _, tc := range cases {
		h3 := sampleOf(tc.bps, tc.rtt)
		h3.at = h2.at
		if got := betterQuality(h2, h3); got != tc.want {
			t.Errorf("%s: betterQuality = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestRepairBetterIgnoresHealthyRTTGate(t *testing.T) {
	baseline := sampleOf(20<<10, 60*time.Millisecond)
	baseline.at = time.Now()
	cases := []struct {
		name  string
		h3bps float64
		h3rtt time.Duration
		want  bool
	}{
		{"faster with higher but bounded RTT", 100 << 10, 200 * time.Millisecond, true},
		{"same as degraded baseline", 20 << 10, 80 * time.Millisecond, false},
		{"below the 1.15x speedup factor", 22 << 10, 80 * time.Millisecond, false},
		{"at the 1.15x speedup gate", 23 << 10, 80 * time.Millisecond, true},
		{"just below the 1.15x speedup gate", (23 << 10) - 1, 80 * time.Millisecond, false},
		{"at the widened 600ms RTT floor", 400 << 10, 600 * time.Millisecond, true},
		{"absurd RTT", 100 << 10, 650 * time.Millisecond, false},
	}
	for _, tc := range cases {
		h3 := sampleOf(tc.h3bps, tc.h3rtt)
		h3.at = baseline.at
		if got := repairBetter(h3, baseline); got != tc.want {
			t.Errorf("%s: repairBetter = %v, want %v", tc.name, got, tc.want)
		}
	}

	// h2 探针失败没有基线时，RTT 仍受固定上限约束。
	zero := qualitySample{}
	h3 := sampleOf(400<<10, 80*time.Millisecond)
	h3.at = baseline.at
	if !repairBetter(h3, zero) {
		t.Fatal("h3 above the floor with bounded RTT must pass without an h2 baseline")
	}
	slowH3 := sampleOf(400<<10, 600*time.Millisecond)
	slowH3.at = baseline.at
	if !repairBetter(slowH3, zero) {
		t.Fatal("h3 at the 600ms repair RTT floor must pass without an h2 baseline")
	}
	slowH3 = sampleOf(400<<10, 650*time.Millisecond)
	slowH3.at = baseline.at
	if repairBetter(slowH3, zero) {
		t.Fatal("h3 with absurd RTT must be rejected without an h2 baseline")
	}

	// h2 劣化时 RTT 本身很高：修复模式的 RTT 上限随基线放大。
	slowBase := sampleOf(20<<10, 400*time.Millisecond)
	slowBase.at = baseline.at
	h3 = sampleOf(100<<10, 700*time.Millisecond)
	h3.at = baseline.at
	if !repairBetter(h3, slowBase) {
		t.Fatal("repair mode should allow h3 RTT up to 2x a degraded baseline")
	}
	overBaseline := sampleOf(100<<10, 850*time.Millisecond)
	overBaseline.at = baseline.at
	if repairBetter(overBaseline, slowBase) {
		t.Fatal("repair mode must reject h3 RTT above 2x a degraded baseline")
	}
}

func TestProbePairFreshness(t *testing.T) {
	now := time.Now()
	var h2, h3 pathState
	h2.recordProbeSuccess(now, 1, 60*time.Millisecond, 1<<20)
	h3.recordProbeSuccess(now, 1, 60*time.Millisecond, 1<<20)
	if _, _, ok := probePairFresh(h2, h3, now); !ok {
		t.Fatal("same-round fresh probes must form a pair")
	}
	h3.recordProbeSuccess(now, 2, 60*time.Millisecond, 1<<20)
	if _, _, ok := probePairFresh(h2, h3, now); ok {
		t.Fatal("different probe rounds must not be compared")
	}
	h2.recordProbeSuccess(now, 2, 60*time.Millisecond, 1<<20)
	h3.recordProbeFailure(now, 3)
	if _, _, ok := probePairFresh(h2, h3, now); ok {
		t.Fatal("a failed h3 probe must not form a pair")
	}
	later := now.Add(config.H3UpgradeProbeTTL + time.Second)
	h3.recordProbeSuccess(later, 4, 60*time.Millisecond, 1<<20)
	h2.recordProbeSuccess(later, 4, 60*time.Millisecond, 1<<20)
	if _, _, ok := probePairFresh(h2, h3, later.Add(config.H3UpgradeProbeTTL+time.Second)); ok {
		t.Fatal("expired probes must not form a pair")
	}
}

// 无结论的一轮不能抹掉此前失败/低吞吐的劣化证据，但旧样本也不能再组成新的成对比较。
func TestInconclusiveProbePreservesVerdictButNotPairing(t *testing.T) {
	now := time.Now()
	var p pathState
	p.recordProbeSuccess(now, 1, 80*time.Millisecond, 20<<10)
	if !h2ProbeDegraded(&p, now) {
		t.Fatal("slow probe must start as degradation evidence")
	}
	p.recordProbeInconclusive()
	if !p.probeInconclusive || !h2ProbeDegraded(&p, now) {
		t.Fatal("inconclusive probe must neither clear nor become healthy evidence")
	}
	p.recordProbeSuccess(now, 2, 80*time.Millisecond, 1<<20)
	if p.probeInconclusive || h2ProbeDegraded(&p, now) || !h2ProbeHealthy(&p, now) {
		t.Fatal("a new conclusive success must clear inconclusive and degradation state")
	}

	var h2, h3 pathState
	h2.recordProbeSuccess(now, 3, 60*time.Millisecond, 1<<20)
	h3.recordProbeSuccess(now, 3, 60*time.Millisecond, 2<<20)
	if _, _, ok := probePairFresh(h2, h3, now); !ok {
		t.Fatal("fresh equal-round probes must pair")
	}
	h3.recordProbeInconclusive()
	if _, _, ok := probePairFresh(h2, h3, now); ok {
		t.Fatal("an inconclusive round must not leave the old pair usable")
	}
}

// 探针状态标签区分未探测、成功、失败、无结论与过期，供 /stats 判断当前展示样本是否可用。
func TestProbeStateLabels(t *testing.T) {
	now := time.Now()
	var p pathState
	if got := p.probeState(now); got != "never" {
		t.Fatalf("empty probeState = %q, want never", got)
	}
	p.recordProbeSuccess(now, 1, 60*time.Millisecond, 1<<20)
	if got := p.probeState(now); got != "ok" {
		t.Fatalf("success probeState = %q, want ok", got)
	}
	p.recordProbeInconclusive()
	if got := p.probeState(now); got != "inconclusive" {
		t.Fatalf("inconclusive probeState = %q, want inconclusive", got)
	}
	p.recordProbeFailure(now, 2)
	if got := p.probeState(now); got != "failed" {
		t.Fatalf("failed probeState = %q, want failed", got)
	}
	if got := p.probeState(now.Add(config.H3UpgradeProbeTTL + time.Second)); got != "stale" {
		t.Fatalf("expired failure probeState = %q, want stale", got)
	}

	var stale pathState
	stale.recordProbeSuccess(now, 1, 60*time.Millisecond, 1<<20)
	if got := stale.probeState(now.Add(config.H3UpgradeProbeTTL + time.Second)); got != "stale" {
		t.Fatalf("expired success probeState = %q, want stale", got)
	}
}
