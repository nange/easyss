package genpool

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/internal/probeutil"
)

type degradedResponseGeneration struct {
	resp *http.Response
	err  error
}

func (g *degradedResponseGeneration) RoundTrip(*http.Request) (*http.Response, error) {
	return g.resp, g.err
}

func (g *degradedResponseGeneration) Close() error { return nil }

func degradedProbeTransport() *Transport {
	return &Transport{
		serverURL: "https://example.test", probeToken: "token", userAgent: "test",
		path: newPathGuard(pathConfig{}),
	}
}

func degradedProbeLease(gen Generation) *Lease {
	return &Lease{gen: &generation{rt: gen}}
}

func payloadResponse(body io.ReadCloser, length int64) *http.Response {
	return &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{"application/octet-stream"}},
		ContentLength: length,
		Body:          body,
	}
}

type slowProbeBody struct {
	ctx  context.Context
	step int
}

var slowProbeChunk = bytes.Repeat([]byte{'x'}, 32*1024)

func (b *slowProbeBody) Read(p []byte) (int, error) {
	switch b.step {
	case 0:
		b.step = 1
		return copy(p, slowProbeChunk), nil
	case 1:
		b.step = 2
		// 固定延迟模拟慢 peer：首块 32KB 后 700ms 再给第二块，使 64KB 载荷的 goodput 低于阈值。
		timer := time.NewTimer(700 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
			return copy(p, slowProbeChunk), nil
		case <-b.ctx.Done():
			return 0, b.ctx.Err()
		}
	default:
		<-b.ctx.Done()
		return 0, b.ctx.Err()
	}
}

func (b *slowProbeBody) Close() error { return nil }

type oneByteProbeBody struct {
	ctx   context.Context
	first bool
}

func (b *oneByteProbeBody) Read(p []byte) (int, error) {
	if !b.first {
		b.first = true
		p[0] = 'x'
		return 1, nil
	}
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (b *oneByteProbeBody) Close() error { return nil }

func TestProbeDegradedClassifiesPayload(t *testing.T) {
	t.Parallel()

	t.Run("fast", func(t *testing.T) {
		t.Parallel()
		payload := bytes.Repeat([]byte{'a'}, 128*1024)
		tr := degradedProbeTransport()
		gen := &degradedResponseGeneration{resp: payloadResponse(io.NopCloser(bytes.NewReader(payload)), int64(len(payload)))}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		result := tr.probeDegraded(ctx, degradedProbeLease(gen))
		require.Equal(t, degradedProbeFast, result.verdict)
		require.Positive(t, result.speedBPS)
	})

	t.Run("slow", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
		defer cancel()
		tr := degradedProbeTransport()
		gen := &degradedResponseGeneration{resp: payloadResponse(&slowProbeBody{ctx: ctx}, 128*1024)}
		result := tr.probeDegraded(ctx, degradedProbeLease(gen))
		require.Equal(t, degradedProbeSlow, result.verdict)
	})

	t.Run("unsupported", func(t *testing.T) {
		t.Parallel()
		tr := degradedProbeTransport()
		gen := &degradedResponseGeneration{resp: &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/html"}},
			Body:       io.NopCloser(bytes.NewReader([]byte("fallback"))),
		}}
		result := tr.probeDegraded(context.Background(), degradedProbeLease(gen))
		require.Equal(t, degradedProbeUnsupported, result.verdict)
	})

	t.Run("missing endpoint", func(t *testing.T) {
		t.Parallel()
		tr := degradedProbeTransport()
		gen := &degradedResponseGeneration{resp: &http.Response{
			StatusCode: http.StatusNotFound,
			Body:       io.NopCloser(bytes.NewReader(nil)),
		}}
		result := tr.probeDegraded(context.Background(), degradedProbeLease(gen))
		require.Equal(t, degradedProbeUnsupported, result.verdict)
	})

	t.Run("short partial timeout is slow", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		tr := degradedProbeTransport()
		gen := &degradedResponseGeneration{resp: payloadResponse(&oneByteProbeBody{ctx: ctx}, 128*1024)}
		result := tr.probeDegraded(ctx, degradedProbeLease(gen))
		require.Equal(t, degradedProbeSlow, result.verdict)
	})

	t.Run("inconclusive", func(t *testing.T) {
		t.Parallel()
		tr := degradedProbeTransport()
		gen := &degradedResponseGeneration{err: transport.ErrPoolRetired}
		result := tr.probeDegraded(context.Background(), degradedProbeLease(gen))
		require.Equal(t, degradedProbeInconclusive, result.verdict)
	})
}

func TestNewH2WiresDegradedProbe(t *testing.T) {
	t.Parallel()
	trAny, err := NewH2(H2Config{
		Priority: PoolConfig{
			NewGeneration:  func() Generation { return &degradedResponseGeneration{} },
			MaxGenerations: 1,
		},
		ServerURL: "https://example.test", ProbeToken: "token",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	payload := bytes.Repeat([]byte{'a'}, 128*1024)
	lease := degradedProbeLease(&degradedResponseGeneration{
		resp: payloadResponse(io.NopCloser(bytes.NewReader(payload)), int64(len(payload))),
	})
	result := tr.pools[0].pool.degradedProbe(context.Background(), lease)
	require.Equal(t, degradedProbeFast, result.verdict)
}

func TestClassifyDegradedPayload(t *testing.T) {
	t.Parallel()
	now := time.Now()
	const (
		chunk = 32 * 1024
		full  = 128 * 1024
	)
	for _, tc := range []struct {
		name    string
		payload probeutil.PayloadRead
		length  int64
		want    degradedProbeVerdict
	}{
		{
			name:    "full fast",
			payload: probeutil.PayloadRead{Total: full, First: chunk, FirstAt: now.Add(-100 * time.Millisecond), Timed: true},
			length:  full,
			want:    degradedProbeFast,
		},
		{
			name:    "complete slow",
			payload: probeutil.PayloadRead{Total: full, First: chunk, FirstAt: now.Add(-2 * time.Second), Timed: true},
			length:  full,
			want:    degradedProbeSlow,
		},
		{
			name:    "incomplete high rate is slow",
			payload: probeutil.PayloadRead{Total: 64 * 1024, First: chunk, FirstAt: now.Add(-100 * time.Millisecond), Timed: true},
			length:  full,
			want:    degradedProbeSlow,
		},
		{
			name:    "slow",
			payload: probeutil.PayloadRead{Total: 64 * 1024, First: chunk, FirstAt: now.Add(-time.Second), Timed: true},
			length:  full,
			want:    degradedProbeSlow,
		},
		{
			name:    "short partial",
			payload: probeutil.PayloadRead{Total: 1, First: 1, FirstAt: now.Add(-time.Second), Timed: true},
			length:  full,
			want:    degradedProbeSlow,
		},
		{
			name:    "no timed window",
			payload: probeutil.PayloadRead{Total: full, First: chunk},
			length:  full,
			want:    degradedProbeInconclusive,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, _ := classifyDegradedPayload(tc.payload, tc.length, now)
			require.Equal(t, tc.want, got)
		})
	}
}

// h2 Transport 暴露 OnSlowEvidence 可选通知接口：回调带证据类别，stop 幂等解除注册，
// 解除后不再收到通知。
func TestOnSlowEvidenceNotifiesAndUnregisters(t *testing.T) {
	t.Parallel()
	trAny, err := NewH2(H2Config{
		Priority: PoolConfig{
			NewGeneration:  func() Generation { return &degradedResponseGeneration{} },
			MaxGenerations: 1,
		},
		ServerURL: "https://example.test", ProbeToken: "token",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })

	var notified atomic.Int32
	var lastKind atomic.Int32
	stop := tr.OnSlowEvidence(func(kind transport.SlowEvidenceKind) {
		notified.Add(1)
		lastKind.Store(int32(kind))
	})
	require.NotNil(t, tr.pools[0].pool.onSlowEvidence, "NewH2 must wire pool slow evidence to the transport observer")
	tr.pools[0].pool.onSlowEvidence(transport.SlowEvidenceSuspect)
	require.EqualValues(t, 1, notified.Load(), "registered observer must receive the notification")
	require.Equal(t, transport.SlowEvidenceSuspect, transport.SlowEvidenceKind(lastKind.Load()), "observer must receive the evidence kind")
	stop()
	stop() // 幂等
	tr.notifySlowEvidence(transport.SlowEvidenceDegraded)
	require.EqualValues(t, 1, notified.Load(), "unregistered observer must not receive further notifications")

	var _ transport.SlowEvidenceNotifier = tr
}

// OnSlowEvidence(nil) 是空操作，不 panic。
func TestOnSlowEvidenceNilObserverIsNoop(t *testing.T) {
	t.Parallel()
	trAny, err := NewH2(H2Config{
		Priority: PoolConfig{
			NewGeneration:  func() Generation { return &degradedResponseGeneration{} },
			MaxGenerations: 1,
		},
		ServerURL: "https://example.test", ProbeToken: "token",
	})
	require.NoError(t, err)
	tr := trAny.(*Transport)
	t.Cleanup(func() { _ = tr.Close() })
	stop := tr.OnSlowEvidence(nil)
	stop()
	tr.notifySlowEvidence(transport.SlowEvidenceDegraded)
}
