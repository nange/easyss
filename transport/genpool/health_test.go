package genpool

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
)

func TestHeavyGenerationAvoidedByNewStreams(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 2, MaxLiveGenerations: 2, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	first, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	first.gen.heavy.Add(1)

	probe, created, err := p.Acquire(context.Background(), true)
	require.NoError(t, err)
	require.False(t, created, "a probe must not grow a generation merely to avoid a heavy one")
	require.Same(t, first.gen, probe.gen)
	probe.Release()

	second, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, created, "a heavy generation must yield to a new generation while capacity remains")
	require.NotSame(t, first.gen, second.gen)
	first.Release()
	second.Release()
}

func TestHeavyGenerationIsSoftFallbackAtCapacity(t *testing.T) {
	t.Parallel()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 10,
		Clock: newFakeClock(), EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	first, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	first.gen.heavy.Add(1)

	second, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.False(t, created)
	require.Same(t, first.gen, second.gen, "heavy is a soft preference and must not block at capacity")
	first.Release()
	second.Release()
}

func TestDegradedGenerationIsSealedAndNewStreamUsesSuccessor(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 2, MaxLiveGenerations: 2, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	var calls atomic.Int32
	p.degradedProbe = func(context.Context, *Lease) degradedProbeResult {
		calls.Add(1)
		return degradedProbeResult{verdict: degradedProbeSlow, speedBPS: 1}
	}
	first, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	first.gen.heavy.Add(1)
	first.AddReadBytes(1)
	for range config.DegradedPersistCycles {
		addLowThroughputSample(clock, first)
	}
	waitDegradedProbeIdle(t, first.gen)
	require.False(t, first.gen.degraded.Load(), "passive low throughput alone must not degrade")
	require.EqualValues(t, 1, calls.Load())
	advanceToNextSlowProbe(clock, first)
	waitDegradedProbeIdle(t, first.gen)
	require.Eventually(t, first.Draining, time.Second, time.Millisecond, "a degraded generation must stop taking new leases immediately")
	require.True(t, first.gen.degraded.Load())
	require.EqualValues(t, 2, calls.Load())

	second, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, created, "new streams must go to a successor generation")
	require.NotSame(t, first.gen, second.gen)
	require.Zero(t, first.gen.rt.(*fakeGeneration).closes.Load(), "the old heavy stream still owns its lease")
	first.Release()
	second.Release()
	waitDone(t, first.gen)
	require.Equal(t, int32(1), first.gen.rt.(*fakeGeneration).closes.Load())
}

func TestDegradedNeedsActiveProbeConfirmation(t *testing.T) {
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
	gen := lease.gen
	startSustainedLowThroughput(clock, lease)
	require.False(t, gen.degraded.Load(), "three low passive intervals alone must not mark degraded")
	waitDegradedProbeIdle(t, gen)
	require.False(t, gen.degraded.Load(), "one slow active probe is not enough")
	require.EqualValues(t, 1, calls.Load())
	advanceToNextSlowProbe(clock, lease)
	waitDegradedProbeIdle(t, gen)
	require.True(t, gen.degraded.Load(), "two consecutive slow active probes must confirm degraded")
	require.Eventually(t, gen.sealed.Load, time.Second, time.Millisecond)
	lease.Release()
	waitDone(t, gen)
	require.Equal(t, int32(1), gen.rt.(*fakeGeneration).closes.Load())
}

func TestLongReadGapResetsPassiveLowCount(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 10,
		Clock: clock, EnableHeavy: true, EnableDegraded: true,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	p.degradedProbe = func(context.Context, *Lease) degradedProbeResult {
		return degradedProbeResult{verdict: degradedProbeFast, speedBPS: 1 << 20}
	}
	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	gen := lease.gen
	gen.heavy.Add(1)
	lease.AddReadBytes(1)
	for range 2 {
		clock.Advance(config.HealthCheckInterval)
		lease.AddReadBytes(300 * 1024)
	}
	gen.healthMu.Lock()
	require.Equal(t, 2, gen.low)
	gen.healthMu.Unlock()

	clock.Advance(3 * config.HealthCheckInterval)
	lease.AddReadBytes(100 * 1024)
	waitDegradedProbeIdle(t, gen)

	gen.healthMu.Lock()
	require.Zero(t, gen.low, "a long read gap must reset the baseline instead of counting as slow")
	gen.healthMu.Unlock()
	lease.Release()
}

func TestDegradedSamplingRequiresHeavyStream(t *testing.T) {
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
	lease.AddReadBytes(1)
	for range config.DegradedPersistCycles + 1 {
		clock.Advance(config.HealthCheckInterval)
		lease.AddReadBytes(1)
	}
	require.False(t, lease.gen.degraded.Load(), "small streams must not be judged as degraded connections")
	lease.Release()
}
