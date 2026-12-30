package genpool

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/diag"
)

type scriptedGeneration struct {
	closes   atomic.Int32
	closed   chan struct{}
	closeOne sync.Once
	rt       func(*http.Request) (*http.Response, error)
}

func newScriptedGeneration(rt func(*http.Request) (*http.Response, error)) *scriptedGeneration {
	return &scriptedGeneration{closed: make(chan struct{}), rt: rt}
}

func (g *scriptedGeneration) RoundTrip(req *http.Request) (*http.Response, error) {
	return g.rt(req)
}

func (g *scriptedGeneration) Close() error {
	g.closes.Add(1)
	g.closeOne.Do(func() { close(g.closed) })
	return nil
}

type scriptedFactory struct {
	mu    sync.Mutex
	gens  []*scriptedGeneration
	newFn func(int) *scriptedGeneration
}

func (f *scriptedFactory) New() Generation {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := len(f.gens)
	g := f.newFn(i)
	f.gens = append(f.gens, g)
	return g
}

func (f *scriptedFactory) gen(i int) *scriptedGeneration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gens[i]
}

func (f *scriptedFactory) snapshot() []*scriptedGeneration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*scriptedGeneration(nil), f.gens...)
}

func okResponse(body io.ReadCloser) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/octet-stream"}},
		Body:       body,
	}
}

func TestStreamHoldsLeaseUntilBodyRead(t *testing.T) {
	t.Parallel()
	block := make(chan struct{})
	f := &scriptedFactory{newFn: func(int) *scriptedGeneration {
		return newScriptedGeneration(func(*http.Request) (*http.Response, error) {
			body := io.NopCloser(io.MultiReader(strings.NewReader("ok"), blockingReader{block}))
			return okResponse(body), nil
		})
	}}
	trAny, err := NewH2(H2Config{
		Priority:  PoolConfig{NewGeneration: f.New, MaxGenerations: 1},
		ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	attempt, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	require.NoError(t, attempt.AwaitResponse(context.Background()))
	require.Equal(t, 1, tr.pools[0].pool.Snapshot().Leases)

	buf := make([]byte, 2)
	_, err = io.ReadFull(attempt, buf)
	require.NoError(t, err)
	require.Equal(t, "ok", string(buf))
	require.Equal(t, 1, tr.pools[0].pool.Snapshot().Leases, "EOF is not observed yet")

	close(block)
	_, err = attempt.Read(buf)
	require.ErrorIs(t, err, io.EOF)
	require.Eventually(t, func() bool { return tr.pools[0].pool.Snapshot().Leases == 0 },
		time.Second, time.Millisecond)
	require.Zero(t, f.gen(0).closes.Load(), "a normal stream end must not retire the generation")
}

type blockingReader struct{ done <-chan struct{} }

func (r blockingReader) Read([]byte) (int, error) {
	<-r.done
	return 0, io.EOF
}

func TestStreamPipesRequestAndResponse(t *testing.T) {
	t.Parallel()
	f := &scriptedFactory{newFn: func(int) *scriptedGeneration {
		return newScriptedGeneration(func(req *http.Request) (*http.Response, error) {
			data, err := io.ReadAll(req.Body)
			if err != nil {
				return nil, err
			}
			return okResponse(io.NopCloser(strings.NewReader("echo:" + string(data)))), nil
		})
	}}
	trAny, err := NewH2(H2Config{
		Priority:  PoolConfig{NewGeneration: f.New, MaxGenerations: 1},
		ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	attempt, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	_, err = attempt.Write([]byte("ping"))
	require.NoError(t, err)
	require.NoError(t, attempt.CloseWrite())
	require.NoError(t, attempt.AwaitResponse(context.Background()))
	got, err := io.ReadAll(attempt)
	require.NoError(t, err)
	require.Equal(t, "echo:ping", string(got))
	require.NoError(t, attempt.Close())
	require.Eventually(t, func() bool { return tr.pools[0].pool.Snapshot().Leases == 0 },
		time.Second, time.Millisecond)
}

func TestCloseStreamCancelsRoundTripAndReleasesLease(t *testing.T) {
	t.Parallel()
	entered := make(chan struct{})
	var enteredOnce sync.Once
	f := &scriptedFactory{newFn: func(int) *scriptedGeneration {
		return newScriptedGeneration(func(req *http.Request) (*http.Response, error) {
			enteredOnce.Do(func() { close(entered) })
			<-req.Context().Done()
			return nil, req.Context().Err()
		})
	}}
	trAny, err := NewH2(H2Config{
		Priority:  PoolConfig{NewGeneration: f.New, MaxGenerations: 1},
		ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	attempt, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	<-entered
	require.NoError(t, attempt.Close())
	require.Eventually(t, func() bool { return tr.pools[0].pool.Snapshot().Leases == 0 },
		time.Second, time.Millisecond)
	require.Zero(t, f.gen(0).closes.Load())

	again, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	require.Same(t, f.gen(0), again.(*stream).lease.gen.rt, "normal cancellation must not retire or replace a generation")
	require.NoError(t, again.Close())
}

func TestAbortSealsOnlyAndKeepsOtherStreamsAlive(t *testing.T) {
	t.Parallel()
	block := make(chan struct{})
	f := &scriptedFactory{newFn: func(i int) *scriptedGeneration {
		return newScriptedGeneration(func(*http.Request) (*http.Response, error) {
			if i == 0 {
				return okResponse(io.NopCloser(io.MultiReader(strings.NewReader("tail"), blockingReader{block}))), nil
			}
			return okResponse(io.NopCloser(strings.NewReader("next"))), nil
		})
	}}
	trAny, err := NewH2(H2Config{
		Priority:  PoolConfig{NewGeneration: f.New, MaxGenerations: 1},
		ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	tr.path = newPathGuard(pathConfig{Probe: func(context.Context) pathProbeOutcome { return pathProbeReachable }})
	t.Cleanup(func() { _ = tr.Close() })

	first, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	second, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	require.NoError(t, first.AwaitResponse(context.Background()))
	require.NoError(t, second.AwaitResponse(context.Background()))
	require.False(t, first.Abort(transport.AbortDead), "a single Abort is not a probe-confirmed path failure")
	require.Zero(t, f.gen(0).closes.Load(), "Abort seals the generation without closing attached leases")

	third, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	require.NotSame(t, f.gen(0), third.(*stream).lease.gen.rt)
	got := make([]byte, 4)
	_, err = io.ReadFull(second, got)
	require.NoError(t, err)
	require.Equal(t, "tail", string(got))

	close(block)
	require.NoError(t, first.Close())
	require.NoError(t, second.Close())
	require.Eventually(t, func() bool { return f.gen(0).closes.Load() == 1 },
		time.Second, time.Millisecond)
	require.NoError(t, third.Close())
}

func TestGenerationFailureStartsOneProbeAndBlocksReplacementOpen(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	calls, probe := newControlledProbe()
	f := &scriptedFactory{newFn: func(i int) *scriptedGeneration {
		return newScriptedGeneration(func(*http.Request) (*http.Response, error) {
			if i == 0 {
				return nil, &transport.ConnectionFailureError{Cause: errors.New("connection reset")}
			}
			return okResponse(io.NopCloser(strings.NewReader("next"))), nil
		})
	}}
	trAny, err := NewH2(H2Config{
		Priority:  PoolConfig{NewGeneration: f.New, MaxGenerations: 1},
		ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	tr.path = newPathGuard(pathConfig{
		Clock: clock, Probe: probe, Timeout: time.Hour,
		BackoffMin: 10 * time.Second, BackoffMax: 40 * time.Second, StableAfter: 30 * time.Second,
	})
	t.Cleanup(func() { _ = tr.Close() })

	first, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	require.ErrorContains(t, first.AwaitResponse(context.Background()), "connection reset")
	reply := <-calls

	secondDone := make(chan error, 1)
	go func() {
		_, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
		secondDone <- err
	}()
	select {
	case err := <-secondDone:
		require.FailNow(t, "Open did not wait for the confirmation probe", "err=%v", err)
	case <-time.After(20 * time.Millisecond):
	}
	require.Len(t, f.snapshot(), 1, "a suspect path must not create a replacement generation before confirmation")

	reply <- pathProbeReachable
	select {
	case err := <-secondDone:
		require.NoError(t, err)
	case <-time.After(time.Second):
		require.FailNow(t, "Open did not resume after a reachable probe")
	}
	require.Len(t, f.snapshot(), 2)
	require.NoError(t, first.Close())
}

func TestAbortUnresponsiveDoesNotStartPathProbe(t *testing.T) {
	t.Parallel()
	calls, probe := newControlledProbe()
	f := &scriptedFactory{newFn: func(int) *scriptedGeneration {
		return newScriptedGeneration(func(*http.Request) (*http.Response, error) {
			return okResponse(io.NopCloser(strings.NewReader("ok"))), nil
		})
	}}
	trAny, err := NewH2(H2Config{
		Priority:  PoolConfig{NewGeneration: f.New, MaxGenerations: 1},
		ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	tr.path = newPathGuard(pathConfig{Probe: probe, Timeout: time.Hour})
	t.Cleanup(func() { _ = tr.Close() })

	first, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	require.NoError(t, first.AwaitResponse(context.Background()))
	require.False(t, first.Abort(transport.AbortUnresponsive))
	select {
	case <-calls:
		require.FailNow(t, "AbortUnresponsive is not connection-level evidence and must not probe the path")
	case <-time.After(20 * time.Millisecond):
	}
	require.True(t, first.Draining())
	require.NoError(t, first.Close())
}

func TestProbeConfirmedFailureRejectsOpenUntilRecoveryProbe(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	calls, probe := newControlledProbe()
	f := &scriptedFactory{newFn: func(i int) *scriptedGeneration {
		return newScriptedGeneration(func(*http.Request) (*http.Response, error) {
			if i == 0 {
				return nil, &transport.ConnectionFailureError{Cause: errors.New("connection reset")}
			}
			return okResponse(io.NopCloser(strings.NewReader("ok"))), nil
		})
	}}
	trAny, err := NewH2(H2Config{
		Priority:  PoolConfig{NewGeneration: f.New, MaxGenerations: 1},
		ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	tr.path = newPathGuard(pathConfig{
		Clock: clock, Probe: probe, Timeout: time.Hour,
		BackoffMin: 10 * time.Second, BackoffMax: 40 * time.Second, StableAfter: 30 * time.Second,
	})
	t.Cleanup(func() { _ = tr.Close() })

	first, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	require.Error(t, first.AwaitResponse(context.Background()))
	(<-calls) <- pathProbeUnreachable
	require.Eventually(t, tr.path.isDown, time.Second, time.Millisecond)

	_, err = tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.ErrorIs(t, err, transport.ErrPathUnavailable)
	require.Len(t, f.snapshot(), 1, "a confirmed-down path must not create ordinary generations")

	clock.Advance(10 * time.Second)
	(<-calls) <- pathProbeReachable
	next, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	require.Len(t, f.snapshot(), 2)
	require.NoError(t, next.Close())
	require.NoError(t, first.Close())
}

func TestBuiltInProbePathUsesFreshGeneration(t *testing.T) {
	t.Parallel()
	var probes atomic.Int32
	f := &scriptedFactory{newFn: func(i int) *scriptedGeneration {
		return newScriptedGeneration(func(req *http.Request) (*http.Response, error) {
			if i == 0 {
				return nil, &transport.ConnectionFailureError{Cause: errors.New("connection reset")}
			}
			if req.Method == http.MethodHead && req.URL.Path == config.EndpointProbe {
				probes.Add(1)
			}
			return okResponse(io.NopCloser(strings.NewReader("probe"))), nil
		})
	}}
	trAny, err := NewH2(H2Config{
		Priority:  PoolConfig{NewGeneration: f.New, MaxGenerations: 1},
		ServerURL: "https://example.test", ProbeToken: "token", UserAgent: "test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	first, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	require.Error(t, first.AwaitResponse(context.Background()))

	next, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	require.Len(t, f.snapshot(), 2, "the confirmation probe must create exactly one fresh generation")
	require.EqualValues(t, 1, probes.Load())
	require.NoError(t, next.AwaitResponse(context.Background()))
	require.NoError(t, next.Close())
	require.NoError(t, first.Close())
}

func TestStreamMarksHeavyGenerationAndReleasesIt(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		advance time.Duration
		bytes   int
	}{
		{name: "fast threshold", bytes: config.HeavyStreamThresholdBytes},
		{name: "slow threshold", advance: config.HeavyStreamMinAge, bytes: config.HeavyStreamSlowThresholdBytes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := newFakeClock()
			f := &scriptedFactory{newFn: func(int) *scriptedGeneration {
				return newScriptedGeneration(func(req *http.Request) (*http.Response, error) {
					go func() { _, _ = io.Copy(io.Discard, req.Body) }()
					return okResponse(io.NopCloser(strings.NewReader(""))), nil
				})
			}}
			trAny, err := NewH2(H2Config{
				Priority: PoolConfig{
					NewGeneration: f.New, MaxGenerations: 2, MaxLiveGenerations: 2, GrowAt: 10,
					Clock: clock, EnableHeavy: true, EnableDegraded: true,
				},
				ServerURL: "https://example.test",
			})
			require.NoError(t, err)
			tr := trAny.(*Transport)
			t.Cleanup(func() { _ = tr.Close() })

			attempt, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
			require.NoError(t, err)
			stream := attempt.(*stream)
			clock.Advance(tc.advance)
			_, err = attempt.Write(bytes.Repeat([]byte{'x'}, tc.bytes))
			require.NoError(t, err)
			require.Equal(t, int32(1), stream.lease.gen.heavy.Load())

			require.NoError(t, attempt.Close())
			require.Eventually(t, func() bool { return stream.lease.gen.heavy.Load() == 0 },
				time.Second, time.Millisecond, "heavy count must be released exactly once")
		})
	}
}

func TestReadMarksHeavyBeforeStartingHealthSamplingAndReleaseResetsIt(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	payload := bytes.Repeat([]byte{'r'}, config.HeavyStreamSlowThresholdBytes)
	f := &scriptedFactory{newFn: func(int) *scriptedGeneration {
		return newScriptedGeneration(func(*http.Request) (*http.Response, error) {
			return okResponse(io.NopCloser(bytes.NewReader(payload))), nil
		})
	}}
	trAny, err := NewH2(H2Config{
		Priority: PoolConfig{
			NewGeneration: f.New, MaxGenerations: 2, MaxLiveGenerations: 2, GrowAt: 10,
			Clock: clock, EnableHeavy: true, EnableDegraded: true,
		},
		ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	attempt, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	require.NoError(t, attempt.AwaitResponse(context.Background()))
	stream := attempt.(*stream)
	gen := stream.lease.gen
	clock.Advance(config.HeavyStreamMinAge)

	got := make([]byte, len(payload))
	_, err = io.ReadFull(attempt, got)
	require.NoError(t, err)
	require.Equal(t, int32(1), gen.heavy.Load(), "Read must mark heavy before AddReadBytes starts sampling")
	gen.healthMu.Lock()
	require.True(t, gen.sampling, "the first heavy read must establish a health baseline")
	require.Zero(t, gen.low)
	gen.healthMu.Unlock()

	_, err = attempt.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
	require.Eventually(t, func() bool { return gen.heavy.Load() == 0 }, time.Second, time.Millisecond)
	gen.healthMu.Lock()
	require.False(t, gen.sampling, "releasing the last heavy stream must reset sampling state")
	require.Zero(t, gen.low)
	gen.healthMu.Unlock()
}

func TestH3DoesNotEnableHeavyOrDegraded(t *testing.T) {
	t.Parallel()
	f := &scriptedFactory{newFn: func(int) *scriptedGeneration {
		return newScriptedGeneration(func(*http.Request) (*http.Response, error) {
			return okResponse(io.NopCloser(strings.NewReader("ok"))), nil
		})
	}}
	trAny, err := NewH3(Config{
		Pool: PoolConfig{NewGeneration: f.New, MaxGenerations: 2, GrowAt: 10}, ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })
	require.Nil(t, tr.pools[0].pool.degradedProbe, "h3 must not wire the h2 degraded confirmation probe")
	require.False(t, tr.pools[0].pool.cfg.EnableHeavy)
	require.False(t, tr.pools[0].pool.cfg.EnableDegraded)
}

func TestFormatStatusIncludesHeavyAndDegraded(t *testing.T) {
	t.Parallel()
	snap := Snapshot{Generations: []GenSnapshot{
		{Index: 0, Active: 1, Heavy: 1},
		{Index: 1, Active: 1, Degraded: true},
		{Index: 2, Active: 0, Heavy: 1, Sealed: true},
		{Index: 3, Active: 0, Degraded: true, Sealed: true},
		{Index: 4, Active: 0, Heavy: 1, Degraded: true, Sealed: true},
	}}
	require.Equal(t, "[0:1:heavy, 1:1:degraded, 2:0:heavy+expiring, 3:0:degraded+expiring, 4:0:heavy+degraded+expiring]", formatStatus(snap))
}

func TestFormatExpiringTargetsListsOnlySealedGenerations(t *testing.T) {
	t.Parallel()
	snap := Snapshot{Generations: []GenSnapshot{
		{Index: 2, Active: 2, Targets: []string{"active.example:443"}},
		{Index: 1, Active: 3, Sealed: true, Targets: []string{"a.example:443", "a.example:443", "b.example:443"}},
		{Index: 3, Active: 0, Sealed: true},
		{Index: 4, Active: 1, Sealed: true, Targets: []string{"[2001:db8::2]:443"}},
	}}
	require.Equal(t, "[1:a.example:443, 1:a.example:443, 1:b.example:443, 4:[2001:db8::2]:443]", formatExpiringTargets(snap))
	require.Empty(t, formatExpiringTargets(Snapshot{Generations: []GenSnapshot{
		{Index: 0, Active: 1, Targets: []string{"active.example:443"}},
	}}))
}

func TestFormatH2ExpiringTargetsLabelsPoolsAndKeepsStreamMultiplicity(t *testing.T) {
	t.Parallel()
	priority := Snapshot{Generations: []GenSnapshot{
		{Index: 1, Active: 1, Targets: []string{"active.example:443"}},
		{Index: 0, Active: 2, Sealed: true, Targets: []string{"a.example:443", "a.example:443"}},
	}}
	bulk := Snapshot{Generations: []GenSnapshot{
		{Index: 0, Active: 2, Sealed: true, Targets: []string{"b.example:443", "c.example:443"}},
		{Index: 1, Active: 1, Sealed: true},
	}}
	require.Equal(t, "[priority:0:a.example:443, priority:0:a.example:443, bulk:0:b.example:443, bulk:0:c.example:443]",
		formatH2ExpiringTargets(priority, &bulk))
	require.Equal(t, "[priority:0:a.example:443, priority:0:a.example:443]", formatH2ExpiringTargets(priority, nil))
	require.Empty(t, formatH2ExpiringTargets(Snapshot{Generations: []GenSnapshot{
		{Index: 0, Active: 1, Targets: []string{"active.example:443"}},
	}}, nil))
}

func TestPoolTracksTargetsForSealedGenerations(t *testing.T) {
	t.Parallel()
	f := &scriptedFactory{newFn: func(int) *scriptedGeneration {
		return newScriptedGeneration(func(*http.Request) (*http.Response, error) {
			return okResponse(io.NopCloser(strings.NewReader("ok"))), nil
		})
	}}
	trAny, err := NewH3(Config{
		Pool: PoolConfig{NewGeneration: f.New, MaxGenerations: 1}, ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })
	p := tr.pools[0].pool

	first, _, err := p.acquire(context.Background(), false, "b.example:443")
	require.NoError(t, err)
	second, _, err := p.acquire(context.Background(), false, "a.example:443")
	require.NoError(t, err)
	third, _, err := p.acquire(context.Background(), false, "a.example:443")
	require.NoError(t, err)
	probe, _, err := p.acquire(context.Background(), true, "probe.example:443")
	require.NoError(t, err)

	require.Empty(t, formatExpiringTargets(p.Snapshot()), "active generations must not report expiring targets")
	first.Retire(false)
	require.Equal(t, "[0:a.example:443, 0:a.example:443, 0:b.example:443]", formatExpiringTargets(p.Snapshot()))

	second.Release()
	require.Equal(t, "[0:a.example:443, 0:b.example:443]", formatExpiringTargets(p.Snapshot()),
		"release must drop only that stream's target")
	third.Release()
	probe.Release()
	require.Equal(t, "[0:b.example:443]", formatExpiringTargets(p.Snapshot()), "probe streams are not business targets")
	first.Release()
	require.Empty(t, formatExpiringTargets(p.Snapshot()))
}

func TestH2StatsReportExpiringTargetsAcrossPools(t *testing.T) {
	t.Parallel()
	f := &scriptedFactory{newFn: func(int) *scriptedGeneration {
		return newScriptedGeneration(func(*http.Request) (*http.Response, error) {
			return okResponse(io.NopCloser(strings.NewReader("ok"))), nil
		})
	}}
	trAny, err := NewH2(H2Config{
		Priority:  PoolConfig{NewGeneration: f.New, MaxGenerations: 1},
		Bulk:      PoolConfig{NewGeneration: f.New, MaxGenerations: 1},
		ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	priority, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint: config.EndpointTCP, HighPriority: true, Target: "prio.example:443",
	})
	require.NoError(t, err)
	bulk, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint: config.EndpointTCP, Target: "bulk.example:443",
	})
	require.NoError(t, err)

	require.Empty(t, tr.Stats().H2ExpiringTargets, "active generations must not report expiring targets")
	require.Empty(t, tr.Stats().H3ExpiringTargets, "h2 transport must not report h3 targets")

	priority.(*stream).lease.Retire(false)
	bulk.(*stream).lease.Retire(false)
	got := tr.Stats()
	require.Equal(t, "[priority:0:prio.example:443, bulk:0:bulk.example:443]", got.H2ExpiringTargets)
	require.Equal(t, "[0:1:expiring]", got.PriorityConnsStatus)
	require.Equal(t, "[0:1:expiring]", got.BulkConnsStatus)

	require.NoError(t, priority.Close())
	require.Eventually(t, func() bool {
		return tr.Stats().H2ExpiringTargets == "[bulk:0:bulk.example:443]"
	}, time.Second, time.Millisecond, "closing a stream must drop only its target entry")
	require.NoError(t, bulk.Close())
	require.Eventually(t, func() bool { return tr.Stats().H2ExpiringTargets == "" },
		time.Second, time.Millisecond, "the drained generation must clear expiring targets")
}

func TestOpenRejectsAfterTransportClose(t *testing.T) {
	t.Parallel()
	f := &scriptedFactory{newFn: func(int) *scriptedGeneration {
		return newScriptedGeneration(func(req *http.Request) (*http.Response, error) {
			<-req.Context().Done()
			return nil, req.Context().Err()
		})
	}}
	trAny, err := NewH2(H2Config{
		Priority:  PoolConfig{NewGeneration: f.New, MaxGenerations: 1},
		ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	attempt, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	require.NoError(t, tr.Close())
	require.Equal(t, int32(1), f.gen(0).closes.Load())
	require.NoError(t, attempt.Close())
	_, err = tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.ErrorIs(t, err, context.Canceled)
}

func TestProbeDoesNotCountAsActiveBusinessStream(t *testing.T) {
	t.Parallel()
	f := &scriptedFactory{newFn: func(int) *scriptedGeneration {
		return newScriptedGeneration(func(*http.Request) (*http.Response, error) {
			return okResponse(io.NopCloser(strings.NewReader("ok"))), nil
		})
	}}
	trAny, err := NewH3(Config{
		Pool: PoolConfig{NewGeneration: f.New, MaxGenerations: 1}, ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	business, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	probe, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointProbe, Probe: true})
	require.NoError(t, err)
	snap := tr.pools[0].pool.Snapshot()
	require.Equal(t, 1, snap.Active)
	require.Equal(t, 2, snap.Leases)
	_, err = io.ReadAll(business)
	require.NoError(t, err)
	_, err = io.ReadAll(probe)
	require.NoError(t, err)
	require.Equal(t, 0, tr.pools[0].pool.Snapshot().Active)
}

func TestRoundTripErrorFlowsToWriterAndReader(t *testing.T) {
	t.Parallel()
	boom := errors.New("accept gone")
	f := &scriptedFactory{newFn: func(int) *scriptedGeneration {
		return newScriptedGeneration(func(req *http.Request) (*http.Response, error) {
			_, _ = req.Body.Read(make([]byte, 1))
			return nil, boom
		})
	}}
	trAny, err := NewH2(H2Config{
		Priority:  PoolConfig{NewGeneration: f.New, MaxGenerations: 1},
		ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })
	require.NotNil(t, tr.pools[0].pool.degradedProbe, "h2 must wire same-generation degraded confirmation")

	attempt, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	_, err = attempt.Write([]byte("payload"))
	if err == nil {
		_, err = attempt.Read(make([]byte, 1))
	}
	require.ErrorIs(t, err, boom)
	require.NoError(t, attempt.Close())
}

func TestConnAliveProbesSameLogicalGeneration(t *testing.T) {
	t.Parallel()
	var heads atomic.Int32
	f := &scriptedFactory{newFn: func(int) *scriptedGeneration {
		return newScriptedGeneration(func(req *http.Request) (*http.Response, error) {
			if req.Method == http.MethodHead && req.URL.Path == config.EndpointProbe {
				heads.Add(1)
				return okResponse(io.NopCloser(strings.NewReader(""))), nil
			}
			return okResponse(io.NopCloser(strings.NewReader("ok"))), nil
		})
	}}
	trAny, err := NewH2(H2Config{
		Priority:   PoolConfig{NewGeneration: f.New, MaxGenerations: 1},
		ServerURL:  "https://example.test",
		ProbeToken: "token",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	attempt, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	require.NoError(t, attempt.AwaitResponse(context.Background()))
	alive, known := attempt.ConnAlive(context.Background())
	require.True(t, alive)
	require.True(t, known)
	require.EqualValues(t, 1, heads.Load())
	require.NoError(t, attempt.Close())

	noProbe, err := NewH2(H2Config{
		Priority:  PoolConfig{NewGeneration: f.New, MaxGenerations: 1},
		ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = noProbe.Close() })
	other, err := noProbe.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	_, known = other.ConnAlive(context.Background())
	require.False(t, known)
	require.NoError(t, other.Close())
}

type congestionGeneration struct {
	id     uint64
	sealed atomic.Bool
}

func (g *congestionGeneration) RoundTrip(*http.Request) (*http.Response, error) {
	return okResponse(io.NopCloser(strings.NewReader("ok"))), nil
}

func (g *congestionGeneration) Close() error {
	g.sealed.Store(true)
	return nil
}

func (g *congestionGeneration) CongestionStats() (diag.CongestionStats, bool) {
	return diag.CongestionStats{TargetBPS: g.id}, true
}

func TestQualityProbeOpenDoesNotRecordGrowEvent(t *testing.T) {
	t.Parallel()
	f := &scriptedFactory{newFn: func(int) *scriptedGeneration {
		return newScriptedGeneration(func(*http.Request) (*http.Response, error) {
			return okResponse(io.NopCloser(strings.NewReader("ok"))), nil
		})
	}}
	trAny, err := NewH2(H2Config{
		Priority: PoolConfig{
			NewGeneration: f.New, MaxGenerations: 2, MaxLiveGenerations: 2, GrowAt: 1,
		},
		ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	attempt, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint: config.EndpointTCP, Probe: true,
	})
	require.NoError(t, err)
	require.NoError(t, attempt.Close())
	require.Empty(t, tr.Stats().GrowEvents, "a quality probe must not emit a growth event")
}

func TestH3CongestionPrefersActiveGeneration(t *testing.T) {
	t.Parallel()
	var next atomic.Uint64
	trAny, err := NewH3(Config{
		Pool: PoolConfig{
			NewGeneration:  func() Generation { return &congestionGeneration{id: next.Add(1)} },
			MaxGenerations: 2, MaxLiveGenerations: 2,
		},
		ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	old, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	old.(*stream).lease.Retire(false)
	current, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)

	cc := tr.Stats().H3Congestion
	require.NotNil(t, cc)
	require.Equal(t, uint64(2), cc.TargetBPS, "H3Congestion must prefer the active generation over a draining one")
	_ = old.Close()
	_ = current.Close()
}

func TestPathProbePromotesGenerationWhenCapacityAvailable(t *testing.T) {
	t.Parallel()
	var next atomic.Uint64
	trAny, err := NewH3(Config{
		Pool: PoolConfig{
			NewGeneration:  func() Generation { return &congestionGeneration{id: next.Add(1)} },
			MaxGenerations: 2, MaxLiveGenerations: 2,
		},
		ServerURL: "https://example.test", ProbeToken: "token",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	attempt, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	require.Equal(t, pathProbeReachable, tr.probePath(context.Background()))

	pool := tr.pools[0].pool
	pool.mu.Lock()
	require.Len(t, pool.gens, 2)
	probeGen := pool.gens[1]
	pool.mu.Unlock()
	require.False(t, probeGen.probeOnly, "a successful probe may become a normal generation when capacity allows")
	require.False(t, probeGen.sealed.Load())
	_ = attempt.Close()
}

func TestPathProbeRetiresGenerationWhenActiveLimitReached(t *testing.T) {
	t.Parallel()
	var next atomic.Uint64
	var mu sync.Mutex
	var gens []*congestionGeneration
	trAny, err := NewH3(Config{
		Pool: PoolConfig{
			NewGeneration: func() Generation {
				g := &congestionGeneration{id: next.Add(1)}
				mu.Lock()
				gens = append(gens, g)
				mu.Unlock()
				return g
			},
			MaxGenerations: 1, MaxLiveGenerations: 3,
		},
		ServerURL: "https://example.test", ProbeToken: "token",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	old, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	old.(*stream).lease.Retire(false)
	current, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	require.Equal(t, pathProbeReachable, tr.probePath(context.Background()))

	mu.Lock()
	require.Len(t, gens, 3)
	probeGen := gens[2]
	mu.Unlock()
	require.Eventually(t, probeGen.sealed.Load, time.Second, time.Millisecond,
		"a successful probe must retire when normal active capacity is already full")
	_ = old.Close()
	_ = current.Close()
}

func TestPathProbeRequestErrorRetiresGeneration(t *testing.T) {
	t.Parallel()
	var next atomic.Uint64
	var mu sync.Mutex
	var gens []*congestionGeneration
	trAny, err := NewH3(Config{
		Pool: PoolConfig{
			NewGeneration: func() Generation {
				g := &congestionGeneration{id: next.Add(1)}
				mu.Lock()
				gens = append(gens, g)
				mu.Unlock()
				return g
			},
			MaxGenerations: 1, MaxLiveGenerations: 2,
		},
		ServerURL: "://bad", ProbeToken: "token",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	require.Equal(t, pathProbeInconclusive, tr.probePath(context.Background()))
	mu.Lock()
	require.Len(t, gens, 1)
	probeGen := gens[0]
	mu.Unlock()
	require.Eventually(t, probeGen.sealed.Load, time.Second, time.Millisecond,
		"a probe generation must be retired even when building the probe request fails")
}

func TestInternalDialTimeoutTriggersPathProbe(t *testing.T) {
	t.Parallel()
	f := &scriptedFactory{newFn: func(int) *scriptedGeneration {
		return newScriptedGeneration(func(*http.Request) (*http.Response, error) {
			return okResponse(io.NopCloser(strings.NewReader("ok"))), nil
		})
	}}
	trAny, err := NewH2(H2Config{
		Priority:  PoolConfig{NewGeneration: f.New, MaxGenerations: 1},
		ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	lease, _, err := tr.pools[0].pool.Acquire(context.Background(), false)
	require.NoError(t, err)
	err = tr.observeStreamError(lease, transport.ErrInternalDialTimeout)
	require.ErrorIs(t, err, transport.ErrInternalDialTimeout)
	require.True(t, lease.gen.sealed.Load(), "an internal dial timeout is connection-level evidence and must retire the generation")
	tr.path.mu.Lock()
	state := tr.path.state
	tr.path.mu.Unlock()
	require.Equal(t, pathCooldown, state, "without a probe token the path must enter bounded cooldown")
	lease.Release()
}

func TestRetiredSentinelTakesPrecedenceOverConnectionFailureWrapper(t *testing.T) {
	t.Parallel()
	f := &scriptedFactory{newFn: func(int) *scriptedGeneration {
		return newScriptedGeneration(func(*http.Request) (*http.Response, error) {
			return okResponse(io.NopCloser(strings.NewReader("ok"))), nil
		})
	}}
	trAny, err := NewH2(H2Config{
		Priority:  PoolConfig{NewGeneration: f.New, MaxGenerations: 1},
		ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	lease, _, err := tr.pools[0].pool.Acquire(context.Background(), false)
	require.NoError(t, err)
	err = tr.observeStreamError(lease, &transport.ConnectionFailureError{Cause: transport.ErrPoolRetired})
	require.ErrorIs(t, err, transport.ErrPoolRetired)
	require.True(t, lease.gen.sealed.Load())
	tr.path.mu.Lock()
	state := tr.path.state
	tr.path.mu.Unlock()
	require.Equal(t, pathHealthy, state, "pool retirement is not connection-level evidence")
	lease.Release()
}

func TestHandshakeTimeoutRetiresGenerationAndReturnsError(t *testing.T) {
	t.Parallel()
	f := &scriptedFactory{newFn: func(i int) *scriptedGeneration {
		return newScriptedGeneration(func(*http.Request) (*http.Response, error) {
			if i == 0 {
				return &http.Response{
					StatusCode: http.StatusRequestTimeout,
					Status:     "408 Request Timeout",
					Body:       io.NopCloser(strings.NewReader("")),
				}, nil
			}
			return okResponse(io.NopCloser(strings.NewReader("ok"))), nil
		})
	}}
	trAny, err := NewH2(H2Config{
		Priority:  PoolConfig{NewGeneration: f.New, MaxGenerations: 1},
		ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	first, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	err = first.AwaitResponse(context.Background())
	var rejected *transport.HandshakeRejectedError
	require.ErrorAs(t, err, &rejected)
	require.Equal(t, http.StatusRequestTimeout, rejected.StatusCode)
	require.NoError(t, first.Close())
	require.Eventually(t, func() bool { return f.gen(0).closes.Load() == 1 }, time.Second, time.Millisecond,
		"a 408 must retire the generation after its lease is released")

	second, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	require.NoError(t, second.AwaitResponse(context.Background()))
	require.Len(t, f.snapshot(), 2, "the next request must open a fresh generation")
	require.NoError(t, second.Close())
}

func TestNonTimeoutHandshakeRejectionKeepsGeneration(t *testing.T) {
	t.Parallel()
	f := &scriptedFactory{newFn: func(int) *scriptedGeneration {
		return newScriptedGeneration(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Status:     "404 Not Found",
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		})
	}}
	trAny, err := NewH2(H2Config{
		Priority:  PoolConfig{NewGeneration: f.New, MaxGenerations: 1},
		ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	first, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	require.NoError(t, first.AwaitResponse(context.Background()), "non-timeout handshake rejections stay deferred to first read")
	_, err = first.Read(make([]byte, 1))
	var rejected *transport.HandshakeRejectedError
	require.ErrorAs(t, err, &rejected)
	require.Equal(t, http.StatusNotFound, rejected.StatusCode)
	require.NoError(t, first.Close())

	second, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	require.NoError(t, second.AwaitResponse(context.Background()))
	require.Len(t, f.snapshot(), 1, "a configuration rejection must not retire the generation")
	require.NoError(t, second.Close())
}

func TestReadConnectionFailurePreservesMarkerAndRetiresGeneration(t *testing.T) {
	t.Parallel()
	cause := errors.New("connection lost")
	f := &scriptedFactory{newFn: func(int) *scriptedGeneration {
		return newScriptedGeneration(func(*http.Request) (*http.Response, error) {
			return okResponse(io.NopCloser(failureReader{err: &transport.ConnectionFailureError{Cause: cause}})), nil
		})
	}}
	trAny, err := NewH2(H2Config{
		Priority:  PoolConfig{NewGeneration: f.New, MaxGenerations: 1},
		ServerURL: "https://example.test",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	attempt, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
	require.NoError(t, err)
	require.NoError(t, attempt.AwaitResponse(context.Background()))
	_, err = attempt.Read(make([]byte, 1))
	require.Error(t, err)
	require.True(t, transport.IsConnectionFailure(err), "read error must keep its connection-failure marker")
	require.ErrorIs(t, err, cause)
	require.True(t, tr.pools[0].pool.Snapshot().Generations[0].Sealed,
		"a confirmed connection failure must seal the generation")
	require.NoError(t, attempt.Close())
}

type failureReader struct{ err error }

func (r failureReader) Read([]byte) (int, error) { return 0, r.err }
