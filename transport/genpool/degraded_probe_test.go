package genpool

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

func addLowThroughputSample(clock *fakeClock, lease *Lease) {
	clock.Advance(config.HealthCheckInterval)
	lease.AddReadBytes(300 * 1024)
}

func addHealthyThroughputSample(clock *fakeClock, lease *Lease) {
	clock.Advance(config.HealthCheckInterval)
	lease.AddReadBytes(2 << 20)
}

func startSustainedLowThroughput(clock *fakeClock, lease *Lease) {
	lease.gen.heavy.Add(1)
	lease.AddReadBytes(1)
	addHealthyThroughputSample(clock, lease)
	for range config.DegradedPersistCycles {
		addLowThroughputSample(clock, lease)
	}
}

func waitDegradedProbeIdle(t *testing.T, g *generation) {
	t.Helper()
	require.Eventually(t, func() bool {
		g.healthMu.Lock()
		defer g.healthMu.Unlock()
		return !g.probeInFlight
	}, time.Second, time.Millisecond)
}

func advanceToNextSlowProbe(clock *fakeClock, lease *Lease) {
	clock.Advance(10 * time.Second)
	lease.AddReadBytes(300 * 1024)
	clock.Advance(5 * time.Second)
	lease.AddReadBytes(300 * 1024)
}

func degradedProbeState(g *generation) (suspect bool, slow, backoff int, inFlight bool, holdUntil time.Time) {
	g.healthMu.Lock()
	defer g.healthMu.Unlock()
	return g.suspect, g.probeSlow, g.probeBackoff, g.probeInFlight, g.probeHoldUntil
}

func TestDegradedFastProbePreventsDegradation(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	var calls atomic.Int32
	p.degradedProbe = func(context.Context, *Lease) degradedProbeResult {
		calls.Add(1)
		return degradedProbeResult{verdict: degradedProbeFast, speedBPS: 1 << 20}
	}
	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	startSustainedLowThroughput(clock, lease)
	waitDegradedProbeIdle(t, lease.gen)

	require.False(t, lease.gen.degraded.Load(), "a fast active probe must attribute the low throughput to the origin")
	require.EqualValues(t, 1, calls.Load())
	suspect, slow, backoff, inFlight, holdUntil := degradedProbeState(lease.gen)
	require.False(t, suspect)
	require.Zero(t, slow)
	require.Zero(t, backoff)
	require.False(t, inFlight)
	require.False(t, holdUntil.IsZero(), "a fast probe must set a hold window")
	require.True(t, holdUntil.After(clock.Now()))

	for range 2 {
		addLowThroughputSample(clock, lease)
	}
	require.EqualValues(t, 1, calls.Load(), "the hold window must suppress repeated probes")
	lease.Release()
}

func TestFastProbeStopsStallProbingWhileIdle(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	var calls atomic.Int32
	p.degradedProbe = func(context.Context, *Lease) degradedProbeResult {
		calls.Add(1)
		return degradedProbeResult{verdict: degradedProbeFast, speedBPS: 1 << 20}
	}
	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	lease.gen.heavy.Add(1)
	lease.AddReadBytes(1)

	clock.Advance(3 * config.HealthCheckInterval)
	require.Eventually(t, func() bool { return calls.Load() == 1 }, time.Second, time.Millisecond)
	waitDegradedProbeIdle(t, lease.gen)
	lease.gen.healthMu.Lock()
	sampling := lease.gen.sampling
	hasStallTimer := lease.gen.stallTimer != nil
	lease.gen.healthMu.Unlock()
	require.False(t, sampling, "a fast probe must stop stall sampling until new reads arrive")
	require.False(t, hasStallTimer, "a fast probe must stop the stall timer while the stream is idle")

	clock.Advance(10 * time.Minute)
	require.EqualValues(t, 1, calls.Load(), "a long-idle heavy stream must not trigger periodic 128KB probes")
	lease.Release()
}

func TestDegradedProbeInconclusiveBacksOff(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	var calls atomic.Int32
	p.degradedProbe = func(context.Context, *Lease) degradedProbeResult {
		calls.Add(1)
		return degradedProbeResult{verdict: degradedProbeInconclusive}
	}
	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	startSustainedLowThroughput(clock, lease)
	waitDegradedProbeIdle(t, lease.gen)

	require.False(t, lease.gen.degraded.Load(), "an inconclusive probe must not mark degraded")
	suspect, slow, backoff, _, _ := degradedProbeState(lease.gen)
	require.True(t, suspect)
	require.Zero(t, slow)
	require.Equal(t, 1, backoff)
	require.EqualValues(t, 1, calls.Load())

	advanceToNextSlowProbe(clock, lease)
	require.EqualValues(t, 1, calls.Load(), "the first inconclusive probe must extend the cooldown")
	advanceToNextSlowProbe(clock, lease)
	require.Eventually(t, func() bool { return calls.Load() == 2 }, time.Second, time.Millisecond)
	waitDegradedProbeIdle(t, lease.gen)
	_, _, backoff, _, _ = degradedProbeState(lease.gen)
	require.Equal(t, 2, backoff)
	require.False(t, lease.gen.degraded.Load())
	lease.Release()
}

func TestDegradedProbeSlowConfirmationResetsOnInconclusive(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	var calls atomic.Int32
	p.degradedProbe = func(context.Context, *Lease) degradedProbeResult {
		switch calls.Add(1) {
		case 1:
			return degradedProbeResult{verdict: degradedProbeSlow, speedBPS: 1}
		case 2:
			return degradedProbeResult{verdict: degradedProbeInconclusive}
		default:
			return degradedProbeResult{verdict: degradedProbeSlow, speedBPS: 1}
		}
	}
	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	startSustainedLowThroughput(clock, lease)
	waitDegradedProbeIdle(t, lease.gen)
	require.EqualValues(t, 1, calls.Load())

	advanceToNextSlowProbe(clock, lease)
	waitDegradedProbeIdle(t, lease.gen)
	require.EqualValues(t, 2, calls.Load())
	require.False(t, lease.gen.degraded.Load(), "an inconclusive probe must not complete a slow confirmation")
	suspect, slow, backoff, _, _ := degradedProbeState(lease.gen)
	require.True(t, suspect)
	require.Zero(t, slow)
	require.Equal(t, 1, backoff)

	advanceToNextSlowProbe(clock, lease)
	advanceToNextSlowProbe(clock, lease)
	require.Eventually(t, func() bool { return calls.Load() == 3 }, time.Second, time.Millisecond)
	waitDegradedProbeIdle(t, lease.gen)
	require.False(t, lease.gen.degraded.Load())
	_, slow, _, _, _ = degradedProbeState(lease.gen)
	require.Equal(t, 1, slow)
	lease.Release()
}

func TestDegradedProbeUnsupportedDisablesAutomaticDegradation(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	var calls atomic.Int32
	p.degradedProbe = func(context.Context, *Lease) degradedProbeResult {
		calls.Add(1)
		return degradedProbeResult{verdict: degradedProbeUnsupported}
	}
	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	startSustainedLowThroughput(clock, lease)
	waitDegradedProbeIdle(t, lease.gen)

	require.True(t, p.degradedProbeUnsupported.Load())
	require.False(t, lease.gen.degraded.Load(), "unsupported active probing must not degrade by passive throughput")
	require.EqualValues(t, 1, calls.Load())
	for range config.DegradedPersistCycles {
		addLowThroughputSample(clock, lease)
	}
	require.EqualValues(t, 1, calls.Load(), "unsupported probing must disable further automatic probes")
	lease.Release()
}

func TestDegradedProbeSlowIgnoredAfterPoolUnsupported(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	p.degradedProbe = func(context.Context, *Lease) degradedProbeResult {
		return degradedProbeResult{verdict: degradedProbeSlow, speedBPS: 1}
	}
	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	startSustainedLowThroughput(clock, lease)
	waitDegradedProbeIdle(t, lease.gen)
	_, slow, _, _, _ := degradedProbeState(lease.gen)
	require.Equal(t, 1, slow)

	p.degradedProbeUnsupported.Store(true)
	p.applyDegradedProbe(lease.gen, degradedProbeResult{verdict: degradedProbeSlow, speedBPS: 1})
	require.False(t, lease.gen.degraded.Load(), "an in-flight slow result must not degrade after the pool disabled degraded")
	suspect, slow, _, inFlight, _ := degradedProbeState(lease.gen)
	require.False(t, suspect)
	require.Zero(t, slow)
	require.False(t, inFlight)
	lease.Release()
}

func TestDegradedGenerationIsNotReusedWhileSealing(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 2, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	first, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	first.gen.degraded.Store(true)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	waiting := make(chan *Lease, 1)
	go func() {
		lease, _, err := p.Acquire(ctx, false)
		if err != nil {
			waiting <- nil
			return
		}
		waiting <- lease
	}()
	select {
	case <-waiting:
		require.FailNow(t, "Acquire reused a degraded generation before it was sealed")
	case <-time.After(20 * time.Millisecond):
	}

	p.retireDegraded(first.gen)
	select {
	case lease := <-waiting:
		require.NotNil(t, lease)
		require.NotSame(t, first.gen, lease.gen)
		lease.Release()
	case <-time.After(time.Second):
		require.FailNow(t, "Acquire did not wake after the degraded generation was sealed")
	}
	first.Release()
}

func TestDegradedStallConfirmsWithoutReads(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	var calls atomic.Int32
	p.degradedProbe = func(context.Context, *Lease) degradedProbeResult {
		calls.Add(1)
		return degradedProbeResult{verdict: degradedProbeSlow, speedBPS: 1}
	}
	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	lease.gen.heavy.Add(1)
	lease.AddReadBytes(1)

	clock.Advance(3 * config.HealthCheckInterval)
	require.Eventually(t, func() bool { return calls.Load() == 1 }, time.Second, time.Millisecond)
	waitDegradedProbeIdle(t, lease.gen)
	require.False(t, lease.gen.degraded.Load())

	clock.Advance(config.DegradedProbeCooldown)
	require.Eventually(t, func() bool { return calls.Load() == 2 }, time.Second, time.Millisecond)
	waitDegradedProbeIdle(t, lease.gen)
	require.True(t, lease.gen.degraded.Load(), "a completely stalled connection must still be confirmed by the stall timer")
	require.Eventually(t, lease.gen.sealed.Load, time.Second, time.Millisecond)
	lease.Release()
}

func TestWriteMarkedHeavyStartsStallTimer(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	var calls atomic.Int32
	p.degradedProbe = func(context.Context, *Lease) degradedProbeResult {
		calls.Add(1)
		return degradedProbeResult{verdict: degradedProbeSlow, speedBPS: 1}
	}
	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	s := &stream{lease: lease, startedAt: clock.Now()}
	s.trackTransferred(config.HeavyStreamThresholdBytes)
	require.Equal(t, int32(1), lease.gen.heavy.Load())
	lease.gen.healthMu.Lock()
	sampling := lease.gen.sampling
	hasStallTimer := lease.gen.stallTimer != nil
	lease.gen.healthMu.Unlock()
	require.True(t, sampling, "write-marked heavy must start sampling")
	require.True(t, hasStallTimer, "write-marked heavy must start the stall timer")

	clock.Advance(3 * config.HealthCheckInterval)
	require.Eventually(t, func() bool { return calls.Load() == 1 }, time.Second, time.Millisecond)
	waitDegradedProbeIdle(t, lease.gen)
	s.releaseHeavy()
	lease.Release()
}

func TestDegradedProbeUsesSameGenerationProbeLease(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	var gotGen *generation
	var gotProbe bool
	p.degradedProbe = func(_ context.Context, lease *Lease) degradedProbeResult {
		gotGen, gotProbe = lease.gen, lease.probe
		return degradedProbeResult{verdict: degradedProbeFast, speedBPS: 1 << 20}
	}
	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	startSustainedLowThroughput(clock, lease)
	waitDegradedProbeIdle(t, lease.gen)
	require.Same(t, lease.gen, gotGen)
	require.True(t, gotProbe)
	lease.Release()
}

func TestDegradedProbeMissingCallbackDisablesAutomaticDegradation(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	startSustainedLowThroughput(clock, lease)
	require.Eventually(t, p.degradedProbeUnsupported.Load, time.Second, time.Millisecond)
	require.False(t, lease.gen.degraded.Load())
	lease.Release()
}

func TestCloseWaitsForDegradedProbe(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})

	started := make(chan struct{})
	release := make(chan struct{})
	p.degradedProbe = func(context.Context, *Lease) degradedProbeResult {
		close(started)
		<-release
		return degradedProbeResult{verdict: degradedProbeFast, speedBPS: 1 << 20}
	}
	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	startSustainedLowThroughput(clock, lease)
	<-started

	closeDone := make(chan error, 1)
	go func() { closeDone <- p.Close(context.Background()) }()
	select {
	case err := <-closeDone:
		require.FailNow(t, "Close returned while a degraded probe was still running", "err=%v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-closeDone:
		require.NoError(t, err)
	case <-time.After(time.Second):
		require.FailNow(t, "Close did not finish after the degraded probe returned")
	}
	lease.Release()
}

// 降级必须由同代主动探针确认两次后才通知 degraded；第一次慢确认不能通知 degraded。
// 连续低吞吐的被动采样（<256KiB/s）在第二周期先上报一次 suspect。
func TestDegradedConfirmationNotifiesOnce(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 2, MaxLiveGenerations: 2, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	var suspect, degraded atomic.Int32
	p.onSlowEvidence = func(kind transport.SlowEvidenceKind) {
		switch kind {
		case transport.SlowEvidenceSuspect:
			suspect.Add(1)
		case transport.SlowEvidenceDegraded:
			degraded.Add(1)
		}
	}
	p.degradedProbe = func(context.Context, *Lease) degradedProbeResult {
		return degradedProbeResult{verdict: degradedProbeSlow, speedBPS: 1}
	}
	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	startSustainedLowThroughput(clock, lease)
	waitDegradedProbeIdle(t, lease.gen)
	require.Eventually(t, func() bool { return suspect.Load() == 1 }, time.Second, time.Millisecond,
		"passive low throughput must report one suspect evidence")
	require.Zero(t, degraded.Load(), "passive sampling alone must not report degraded")

	advanceToNextSlowProbe(clock, lease)
	waitDegradedProbeIdle(t, lease.gen)
	require.Eventually(t, func() bool { return degraded.Load() == 1 }, time.Second, time.Millisecond,
		"confirmed degraded generation must notify once")
	require.EqualValues(t, 1, suspect.Load(), "degraded confirmation must not duplicate the suspect evidence")
	require.True(t, lease.gen.degraded.Load())
	lease.Release()
}

// 探针判 fast（路径没问题、是源站慢）时不得发出降级通知；被动采样仍可能先上报 suspect。
func TestFastDegradedProbeDoesNotNotify(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	var suspect, degraded atomic.Int32
	p.onSlowEvidence = func(kind transport.SlowEvidenceKind) {
		switch kind {
		case transport.SlowEvidenceSuspect:
			suspect.Add(1)
		case transport.SlowEvidenceDegraded:
			degraded.Add(1)
		}
	}
	p.degradedProbe = func(context.Context, *Lease) degradedProbeResult {
		return degradedProbeResult{verdict: degradedProbeFast, speedBPS: 1 << 20}
	}
	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	startSustainedLowThroughput(clock, lease)
	waitDegradedProbeIdle(t, lease.gen)
	require.Zero(t, degraded.Load(), "a fast probe must not notify degraded")
	lease.Release()
}

// 被动采样连续 2 个周期低于 256KiB/s（但高于 80KiB/s）时通过 suspect 证据通知 failover；
// 这属于上层复测通道，不能触发 genpool 自身的 degraded 主动探针或封存。
func TestPassiveSlowSuspectReportsAtSlowThreshold(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	var suspect, degraded, probes atomic.Int32
	p.onSlowEvidence = func(kind transport.SlowEvidenceKind) {
		switch kind {
		case transport.SlowEvidenceSuspect:
			suspect.Add(1)
		case transport.SlowEvidenceDegraded:
			degraded.Add(1)
		}
	}
	p.degradedProbe = func(context.Context, *Lease) degradedProbeResult {
		probes.Add(1)
		return degradedProbeResult{verdict: degradedProbeFast, speedBPS: 1 << 20}
	}
	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	lease.gen.heavy.Add(1)
	lease.AddReadBytes(1) // 采样基线
	addHealthyThroughputSample(clock, lease)

	// 先建立健康基线，再进入 160KiB/s：低于 suspect 门槛，高于 degraded 门槛。
	clock.Advance(config.HealthCheckInterval)
	lease.AddReadBytes(800 * 1024)
	require.Zero(t, suspect.Load(), "one low sample must not report suspect")
	clock.Advance(config.HealthCheckInterval)
	lease.AddReadBytes(800 * 1024)
	require.Eventually(t, func() bool { return suspect.Load() == 1 }, time.Second, time.Millisecond,
		"two consecutive samples below 256KiB/s must report suspect")
	require.Zero(t, degraded.Load(), "suspect evidence must not be reported as degraded")
	require.Zero(t, probes.Load(), "suspect evidence must not start the genpool degraded probe")
	require.False(t, lease.gen.degraded.Load(), "suspect evidence must not seal the generation")

	// 同一次低吞吐期间不再重复上报。
	clock.Advance(config.HealthCheckInterval)
	lease.AddReadBytes(800 * 1024)
	require.EqualValues(t, 1, suspect.Load(), "the same low-throughput spell must report suspect once")
	lease.Release()
}

// 本轮采样从未达到健康吞吐时，持续低速不能作为路径变慢的 suspect 证据。
func TestPassiveSlowSuspectRequiresHealthySample(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	var suspect atomic.Int32
	p.onSlowEvidence = func(kind transport.SlowEvidenceKind) {
		if kind == transport.SlowEvidenceSuspect {
			suspect.Add(1)
		}
	}
	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	lease.gen.heavy.Add(1)
	lease.AddReadBytes(1)

	for range config.H2SlowSuspectPersistCycles {
		clock.Advance(config.HealthCheckInterval)
		lease.AddReadBytes(800 * 1024)
	}
	require.Zero(t, suspect.Load(), "low throughput from the start must not report suspect")

	addHealthyThroughputSample(clock, lease)
	for range config.H2SlowSuspectPersistCycles {
		clock.Advance(config.HealthCheckInterval)
		lease.AddReadBytes(800 * 1024)
	}
	require.Eventually(t, func() bool { return suspect.Load() == 1 }, time.Second, time.Millisecond,
		"a healthy sample must arm the following slow samples")
	lease.Release()
}

// 吞吐恢复到 256KiB/s 以上后 suspect 重新武装，再次低于门槛时还能上报。
func TestPassiveSlowSuspectRearmsAfterRecovery(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	var suspect atomic.Int32
	p.onSlowEvidence = func(kind transport.SlowEvidenceKind) {
		if kind == transport.SlowEvidenceSuspect {
			suspect.Add(1)
		}
	}
	p.degradedProbe = func(context.Context, *Lease) degradedProbeResult {
		return degradedProbeResult{verdict: degradedProbeFast, speedBPS: 1 << 20}
	}
	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	lease.gen.heavy.Add(1)
	lease.AddReadBytes(1)
	addHealthyThroughputSample(clock, lease)

	clock.Advance(config.HealthCheckInterval)
	lease.AddReadBytes(800 * 1024)
	clock.Advance(config.HealthCheckInterval)
	lease.AddReadBytes(800 * 1024)
	require.Eventually(t, func() bool { return suspect.Load() == 1 }, time.Second, time.Millisecond)

	// 恢复到 400KiB/s 以上，重新武装。
	addHealthyThroughputSample(clock, lease)
	clock.Advance(config.HealthCheckInterval)
	lease.AddReadBytes(800 * 1024)
	clock.Advance(config.HealthCheckInterval)
	lease.AddReadBytes(800 * 1024)
	require.Eventually(t, func() bool { return suspect.Load() == 2 }, time.Second, time.Millisecond,
		"recovered throughput must re-arm the passive slow-suspect report")
	lease.Release()
}

// fast 主动探针会停止采样并丢弃锁存；采样重新启动后仍须先见到健康样本才能再次上报 suspect。
func TestPassiveSlowSuspectNeedsHealthyAfterFastProbeRestart(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	var suspect, probeCalls atomic.Int32
	p.onSlowEvidence = func(kind transport.SlowEvidenceKind) {
		if kind == transport.SlowEvidenceSuspect {
			suspect.Add(1)
		}
	}
	p.degradedProbe = func(context.Context, *Lease) degradedProbeResult {
		probeCalls.Add(1)
		return degradedProbeResult{verdict: degradedProbeFast, speedBPS: 1 << 20}
	}
	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	lease.gen.heavy.Add(1)
	lease.AddReadBytes(1)
	addHealthyThroughputSample(clock, lease)
	for range config.DegradedPersistCycles {
		clock.Advance(config.HealthCheckInterval)
		lease.AddReadBytes(300 * 1024)
	}
	waitDegradedProbeIdle(t, lease.gen)
	require.Eventually(t, func() bool { return probeCalls.Load() == 1 }, time.Second, time.Millisecond,
		"low passive samples must trigger one degraded probe")
	require.Eventually(t, func() bool { return suspect.Load() == 1 }, time.Second, time.Millisecond)

	clock.Advance(config.DegradedProbeHoldWindow + time.Second)
	lease.AddReadBytes(1) // 采样重启基线
	for range config.H2SlowSuspectPersistCycles {
		clock.Advance(config.HealthCheckInterval)
		lease.AddReadBytes(800 * 1024) // 160KiB/s
	}
	require.EqualValues(t, 1, suspect.Load(), "sampling restart alone must not arm suspect without a healthy sample")
	addHealthyThroughputSample(clock, lease)
	for range config.H2SlowSuspectPersistCycles {
		clock.Advance(config.HealthCheckInterval)
		lease.AddReadBytes(800 * 1024)
	}
	require.Eventually(t, func() bool { return suspect.Load() == 2 }, time.Second, time.Millisecond,
		"a healthy sample after sampling restart must re-arm the suspect report")
	lease.Release()
}

// 超过两个健康周期的读取长间隔会重置基线；之后仍须先见到健康样本才能再次上报 suspect。
func TestPassiveSlowSuspectNeedsHealthyAfterReadGap(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	var suspect atomic.Int32
	p.onSlowEvidence = func(kind transport.SlowEvidenceKind) {
		if kind == transport.SlowEvidenceSuspect {
			suspect.Add(1)
		}
	}
	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	lease.gen.heavy.Add(1)
	lease.AddReadBytes(1)
	addHealthyThroughputSample(clock, lease)
	for range config.H2SlowSuspectPersistCycles {
		clock.Advance(config.HealthCheckInterval)
		lease.AddReadBytes(800 * 1024)
	}
	require.Eventually(t, func() bool { return suspect.Load() == 1 }, time.Second, time.Millisecond)

	clock.Advance(2*config.HealthCheckInterval + time.Second)
	lease.AddReadBytes(1) // 长读间隔重置基线
	for range config.H2SlowSuspectPersistCycles {
		clock.Advance(config.HealthCheckInterval)
		lease.AddReadBytes(800 * 1024)
	}
	require.EqualValues(t, 1, suspect.Load(), "a long read gap alone must not arm suspect without a healthy sample")
	addHealthyThroughputSample(clock, lease)
	for range config.H2SlowSuspectPersistCycles {
		clock.Advance(config.HealthCheckInterval)
		lease.AddReadBytes(800 * 1024)
	}
	require.Eventually(t, func() bool { return suspect.Load() == 2 }, time.Second, time.Millisecond,
		"a healthy sample after the read gap must re-arm the suspect report")
	lease.Release()
}
