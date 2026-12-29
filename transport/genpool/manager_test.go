package genpool

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	clock   *fakeClock
	at      time.Time
	fn      func()
	stopped bool
	fired   bool
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Unix(1_700_000_000, 0)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) AfterFunc(d time.Duration, fn func()) Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{clock: c, at: c.now.Add(d), fn: fn}
	c.timers = append(c.timers, t)
	return t
}

func (t *fakeTimer) Stop() bool {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()
	if t.stopped || t.fired {
		return false
	}
	t.stopped = true
	return true
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	target := c.now.Add(d)
	for {
		var next *fakeTimer
		for _, t := range c.timers {
			if t.stopped || t.fired || t.at.After(target) {
				continue
			}
			if next == nil || t.at.Before(next.at) {
				next = t
			}
		}
		if next == nil {
			c.now = target
			c.mu.Unlock()
			return
		}
		c.now = next.at
		next.fired = true
		fn := next.fn
		c.mu.Unlock()
		fn()
		c.mu.Lock()
	}
}

type fakeGeneration struct {
	closes    atomic.Int32
	block     <-chan struct{}
	closeErr  error
	available func() bool
}

func (g *fakeGeneration) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/octet-stream"}},
		Body:       io.NopCloser(strings.NewReader("ok")),
	}, nil
}

func (g *fakeGeneration) Close() error {
	g.closes.Add(1)
	if g.block != nil {
		<-g.block
	}
	return g.closeErr
}

func (g *fakeGeneration) Available() bool {
	return g.available == nil || g.available()
}

type fakeFactory struct {
	mu        sync.Mutex
	gens      []*fakeGeneration
	block     <-chan struct{}
	available func() bool
}

func (f *fakeFactory) New() Generation {
	g := &fakeGeneration{block: f.block, available: f.available}
	f.mu.Lock()
	f.gens = append(f.gens, g)
	f.mu.Unlock()
	return g
}

func (f *fakeFactory) snapshot() []*fakeGeneration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*fakeGeneration(nil), f.gens...)
}

func waitDone(t *testing.T, g *generation) {
	t.Helper()
	select {
	case <-g.done:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "generation Close did not finish")
	}
}

func TestSealDoesNotCloseLeasedGeneration(t *testing.T) {
	t.Parallel()
	f := &fakeFactory{}
	p := newPool(PoolConfig{NewGeneration: f.New, MaxGenerations: 1})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	first, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, created)
	second, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.False(t, created)
	require.Same(t, first.gen, second.gen)

	require.True(t, first.Retire(false))
	require.True(t, first.Draining())
	require.Zero(t, first.gen.rt.(*fakeGeneration).closes.Load(), "Retire must not close an attached lease")

	successor, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, created)
	require.NotSame(t, first.gen, successor.gen)

	first.Release()
	require.Zero(t, first.gen.rt.(*fakeGeneration).closes.Load())
	second.Release()
	waitDone(t, first.gen)
	require.Equal(t, int32(1), first.gen.rt.(*fakeGeneration).closes.Load())
	require.Zero(t, successor.gen.rt.(*fakeGeneration).closes.Load())

	successor.Release()
}

func TestForceRetireClosesWithLease(t *testing.T) {
	t.Parallel()
	f := &fakeFactory{}
	p := newPool(PoolConfig{NewGeneration: f.New, MaxGenerations: 1})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	old, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, old.Retire(true))
	waitDone(t, old.gen)
	require.Equal(t, int32(1), old.gen.rt.(*fakeGeneration).closes.Load())

	next, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, created)
	require.NotSame(t, old.gen, next.gen)

	old.Release()
	next.Release()
	require.Equal(t, int32(1), old.gen.rt.(*fakeGeneration).closes.Load())
	require.Zero(t, next.gen.rt.(*fakeGeneration).closes.Load())
}

func TestIdleExpiryUsesInjectedClock(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, IdleTimeout: 10 * time.Second, Clock: clock,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	lease, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	gen := lease.gen
	lease.Release()
	clock.Advance(9 * time.Second)
	require.Zero(t, gen.rt.(*fakeGeneration).closes.Load())

	again, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.False(t, created)
	clock.Advance(20 * time.Second)
	require.Zero(t, gen.rt.(*fakeGeneration).closes.Load(), "an attached lease must cancel idle expiry")

	again.Release()
	clock.Advance(9 * time.Second)
	require.Zero(t, gen.rt.(*fakeGeneration).closes.Load())
	clock.Advance(time.Second)
	waitDone(t, gen)
	require.Equal(t, int32(1), gen.rt.(*fakeGeneration).closes.Load())
}

func TestLifetimeExpirySealsOnlyThenDrains(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 1, MaxLifetime: 10 * time.Second, Clock: clock,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	old, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	clock.Advance(10 * time.Second)
	require.True(t, old.Draining(), "expiry must seal the generation")
	require.Zero(t, old.gen.rt.(*fakeGeneration).closes.Load(), "attached leases keep draining")

	next, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, created)
	require.NotSame(t, old.gen, next.gen)

	old.Release()
	waitDone(t, old.gen)
	require.Equal(t, int32(1), old.gen.rt.(*fakeGeneration).closes.Load())
	require.Zero(t, next.gen.rt.(*fakeGeneration).closes.Load())
	next.Release()
}

func TestByteBudgetRetiresAfterLeaseRelease(t *testing.T) {
	t.Parallel()
	f := &fakeFactory{}
	p := newPool(PoolConfig{NewGeneration: f.New, MaxGenerations: 1, MaxBytes: 100})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	old, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	old.AddBytes(101)
	old.Release()
	waitDone(t, old.gen)
	require.Equal(t, int32(1), old.gen.rt.(*fakeGeneration).closes.Load())

	next, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, created)
	require.NotSame(t, old.gen, next.gen)
	next.Release()
}

func TestLifetimeRotationKeepsLastActiveGenerationAtLiveLimit(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 2, MaxLiveGenerations: 4,
		MaxLifetime: 10 * time.Second, Clock: clock,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	leases := make([]*Lease, 0, 4)
	for i := range 4 {
		lease, created, err := p.Acquire(context.Background(), false)
		require.NoError(t, err)
		require.True(t, created, "generation %d must be created", i)
		leases = append(leases, lease)
		clock.Advance(10 * time.Second)
		if i < 3 {
			require.True(t, lease.Draining(), "generation %d must seal once its lifetime expires", i)
		} else {
			require.False(t, lease.Draining(), "the last active generation must be kept when the live limit blocks a successor")
		}
	}
	require.Len(t, f.snapshot(), 4)

	extra, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.False(t, created, "new streams must reuse the kept active generation")
	require.Same(t, leases[3].gen, extra.gen)
	require.Len(t, f.snapshot(), 4, "deferred rotation must not add a generation")

	leases[0].Release()
	waitDone(t, leases[0].gen)
	require.Len(t, p.Snapshot().Generations, 3, "the drained generation must leave the live set")

	successor, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, created, "a freed live slot must let the kept generation rotate")
	require.NotSame(t, leases[3].gen, successor.gen)
	require.True(t, leases[3].Draining())

	for _, lease := range leases[1:] {
		lease.Release()
	}
	extra.Release()
	waitDone(t, leases[3].gen)
	successor.Release()
}

func TestByteRotationKeepsLastActiveGenerationAtLiveLimit(t *testing.T) {
	t.Parallel()
	f := &fakeFactory{}
	p := newPool(PoolConfig{NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 2, MaxBytes: 100})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	pinned, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	pinned2, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.False(t, created)
	require.Same(t, pinned.gen, pinned2.gen)

	pinned.AddBytes(101)
	pinned.Release()
	require.True(t, pinned2.Draining(), "byte budget seals the generation while another lease keeps it draining")

	active, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, created)
	active2, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.False(t, created)
	require.Same(t, active.gen, active2.gen)

	active.AddBytes(101)
	active.Release()
	require.False(t, active2.Draining(), "byte rotation must wait when the live limit blocks a successor")
	require.Len(t, f.snapshot(), 2)

	extra, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.False(t, created, "new streams must reuse the kept active generation")
	require.Same(t, active2.gen, extra.gen)

	active2.Release()
	extra.Release()
	waitDone(t, active.gen)

	pinned2.Release()
	waitDone(t, pinned.gen)
}

func TestUnavailableLastActiveGenerationStillSealsAtLiveLimit(t *testing.T) {
	t.Parallel()
	f := &fakeFactory{}
	p := newPool(PoolConfig{NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 2})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	pinned, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, pinned.Retire(false))
	active, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, created)
	require.Len(t, f.snapshot(), 2)

	active.gen.rt.(*fakeGeneration).available = func() bool { return false }
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, _, err = p.Acquire(ctx, false)
	require.ErrorIs(t, err, context.DeadlineExceeded, "an unavailable last active generation must seal instead of being kept")
	require.True(t, active.Draining())
	require.Len(t, f.snapshot(), 2)

	pinned.Release()
	waitDone(t, pinned.gen)
	next, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, created)
	require.NotSame(t, active.gen, next.gen)
	active.Release()
	next.Release()
}

func TestProbeDoesNotGrowOrConsumeByteBudget(t *testing.T) {
	t.Parallel()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 2, GrowAt: 1, MaxBytes: 100,
	})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	probe, created, err := p.Acquire(context.Background(), true)
	require.NoError(t, err)
	require.True(t, created)
	probe.AddBytes(1000)
	require.Zero(t, probe.gen.bytes.Load(), "probe bytes must not consume a business rotation budget")

	business, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.False(t, created, "an active probe alone must not trigger capacity growth")
	require.Same(t, probe.gen, business.gen)
	probe.Release()
	require.False(t, business.Draining(), "probe release must not seal a generation with business leases")
	business.Release()
	require.True(t, business.Retire(true))
	waitDone(t, business.gen)
}

func TestCloseClosesLeasedGenerationsAndWaits(t *testing.T) {
	t.Parallel()
	unblock := make(chan struct{})
	f := &fakeFactory{block: unblock}
	p := newPool(PoolConfig{NewGeneration: f.New, MaxGenerations: 2, GrowAt: 1})

	first, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, created)
	second, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, created)
	require.NotSame(t, first.gen, second.gen)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, p.Close(ctx), context.DeadlineExceeded)
	close(unblock)
	waitDone(t, first.gen)
	waitDone(t, second.gen)
	require.Equal(t, int32(1), first.gen.rt.(*fakeGeneration).closes.Load())
	require.Equal(t, int32(1), second.gen.rt.(*fakeGeneration).closes.Load())
	require.NoError(t, p.Close(context.Background()))

	first.Release()
	second.Release()
	_, _, err = p.Acquire(context.Background(), false)
	require.ErrorIs(t, err, errPoolClosed)
}

func TestConcurrentLeaseRetireAndClose(t *testing.T) {
	t.Parallel()
	f := &fakeFactory{}
	p := newPool(PoolConfig{
		NewGeneration: f.New, MaxGenerations: 4, GrowAt: 2,
		IdleTimeout: time.Millisecond, MaxLifetime: 5 * time.Millisecond,
	})

	const workers = 8
	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			<-start
			for range 300 {
				lease, _, err := p.Acquire(context.Background(), false)
				if err != nil {
					errs <- err
					return
				}
				_, err = lease.RoundTrip(&http.Request{})
				if err != nil {
					errs <- err
					lease.Release()
					return
				}
				if lease.GenerationIndex()%3 == 0 {
					lease.Retire(false)
				}
				lease.Release()
			}
		})
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.NoError(t, p.Close(context.Background()))
	gens := f.snapshot()
	require.NotEmpty(t, gens)
	for _, g := range gens {
		require.Equal(t, int32(1), g.closes.Load(), "each logical generation closes exactly once")
	}
}

func TestUnavailableGenerationIsSealedBeforeReuse(t *testing.T) {
	t.Parallel()
	f := &fakeFactory{}
	p := newPool(PoolConfig{NewGeneration: f.New, MaxGenerations: 1})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	first, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	first.gen.rt.(*fakeGeneration).available = func() bool { return false }

	second, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, created)
	require.NotSame(t, first.gen, second.gen, "an unavailable physical generation must not receive new leases")
	require.True(t, first.Draining())

	first.Release()
	waitDone(t, first.gen)
	second.Release()
}

func TestMaxLiveGenerationsWaitsForClosingGeneration(t *testing.T) {
	t.Parallel()
	block := make(chan struct{})
	f := &fakeFactory{block: block}
	p := newPool(PoolConfig{NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	first, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, first.Retire(false))
	first.Release()
	require.Eventually(t, func() bool { return f.snapshot()[0].closes.Load() == 1 }, time.Second, time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, _, err = p.Acquire(ctx, false)
	require.ErrorIs(t, err, context.DeadlineExceeded, "a closing generation still consumes the live-generation budget")
	require.Len(t, f.snapshot(), 1)

	close(block)
	next, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, created)
	require.Len(t, f.snapshot(), 2)
	next.Release()
}

func TestStopAdmissionUnblocksCapacityWaiter(t *testing.T) {
	t.Parallel()
	block := make(chan struct{})
	f := &fakeFactory{block: block}
	p := newPool(PoolConfig{NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	first, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, first.Retire(false))
	first.Release()
	require.Eventually(t, func() bool { return f.snapshot()[0].closes.Load() == 1 }, time.Second, time.Millisecond)

	waiting := make(chan error, 1)
	go func() {
		_, _, err := p.Acquire(context.Background(), false)
		waiting <- err
	}()
	select {
	case err := <-waiting:
		require.FailNow(t, "Acquire did not wait for capacity", "err=%v", err)
	case <-time.After(20 * time.Millisecond):
	}
	p.stopAdmission()
	select {
	case err := <-waiting:
		require.ErrorIs(t, err, errPoolClosed)
	case <-time.After(time.Second):
		require.FailNow(t, "stopAdmission did not wake the capacity waiter")
	}
	close(block)
}

func TestFreshProbeBeyondLiveLimitMustBeRetiredBeforeAnother(t *testing.T) {
	t.Parallel()
	f := &fakeFactory{}
	p := newPool(PoolConfig{NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	normal, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	probe1, err := p.acquireFreshProbe(context.Background())
	require.NoError(t, err)
	require.True(t, p.overLiveLimit(), "a probe may transiently exceed the ordinary limit")
	_, err = p.acquireFreshProbe(context.Background())
	require.ErrorIs(t, err, errPoolClosed, "the extra probe connection must not accumulate")

	require.True(t, probe1.Retire(false))
	probe1.Release()
	waitDone(t, probe1.gen)
	probe2, err := p.acquireFreshProbe(context.Background())
	require.NoError(t, err)
	require.NotSame(t, probe1.gen, probe2.gen)
	probe2.Release()
	normal.Release()
}

func TestProbeDoesNotGrowBusyPool(t *testing.T) {
	t.Parallel()
	f := &fakeFactory{}
	p := newPool(PoolConfig{NewGeneration: f.New, MaxGenerations: 2, MaxLiveGenerations: 2, GrowAt: 1})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	business, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.True(t, created)

	probe, created, err := p.Acquire(context.Background(), true)
	require.NoError(t, err)
	require.False(t, created, "a quality probe must reuse an existing generation instead of growing the pool")
	require.Same(t, business.gen, probe.gen)
	require.Len(t, f.snapshot(), 1)
	business.Release()
	probe.Release()
}

func TestFreshProbeIsHiddenFromBusinessUntilPromoted(t *testing.T) {
	t.Parallel()
	f := &fakeFactory{}
	p := newPool(PoolConfig{NewGeneration: f.New, MaxGenerations: 2, MaxLiveGenerations: 2, GrowAt: 1})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	normal, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	probe, err := p.acquireFreshProbe(context.Background())
	require.NoError(t, err)

	business, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.False(t, created)
	require.Same(t, normal.gen, business.gen, "an unconfirmed path-probe generation must not receive business traffic")
	require.NotSame(t, probe.gen, business.gen)

	require.True(t, p.promoteProbe(probe.gen))
	require.False(t, probe.gen.probeOnly)
	next, created, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	require.False(t, created)
	require.Same(t, probe.gen, next.gen, "a promoted generation may take business traffic")

	normal.Release()
	probe.Release()
	business.Release()
	next.Release()
}

func TestProbePromotionRespectsActiveLimit(t *testing.T) {
	t.Parallel()
	f := &fakeFactory{}
	p := newPool(PoolConfig{NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 2, GrowAt: 1})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	normal, _, err := p.Acquire(context.Background(), false)
	require.NoError(t, err)
	probe, err := p.acquireFreshProbe(context.Background())
	require.NoError(t, err)

	require.False(t, p.promoteProbe(probe.gen), "promoting the probe generation must not exceed MaxGenerations")
	require.True(t, probe.gen.probeOnly)
	normal.Release()
	probe.Release()
}

func TestProbePromotionWakesBusinessWaiter(t *testing.T) {
	t.Parallel()
	f := &fakeFactory{}
	p := newPool(PoolConfig{NewGeneration: f.New, MaxGenerations: 1, MaxLiveGenerations: 1, GrowAt: 1})
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	probe, err := p.acquireFreshProbe(context.Background())
	require.NoError(t, err)
	waiting := make(chan *Lease, 1)
	go func() {
		lease, _, err := p.Acquire(context.Background(), false)
		if err != nil {
			waiting <- nil
			return
		}
		waiting <- lease
	}()
	select {
	case <-waiting:
		require.FailNow(t, "business Acquire did not wait for an unconfirmed probe generation")
	case <-time.After(20 * time.Millisecond):
	}

	require.True(t, p.promoteProbe(probe.gen))
	select {
	case lease := <-waiting:
		require.NotNil(t, lease)
		require.Same(t, probe.gen, lease.gen)
		lease.Release()
	case <-time.After(time.Second):
		require.FailNow(t, "promoting a probe generation did not wake the business waiter")
	}
	probe.Release()
}
