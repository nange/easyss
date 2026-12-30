package genpool

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport"
)

// stream owns one request body pipe and one generation lease. It deliberately
// does not mirror any physical connection or HTTP/2 stream evidence state.
type stream struct {
	t      *Transport
	lease  *Lease
	req    *http.Request
	pw     *io.PipeWriter
	cancel context.CancelFunc
	probe  bool

	respReady chan struct{}
	readyOnce sync.Once

	mu            sync.Mutex
	body          io.ReadCloser
	respErr       error
	rtErr         error
	closed        bool
	roundTripDone bool
	bodyDone      bool
	releaseOnce   sync.Once

	bootstrapSentAt atomic.Int64
	startedAt       time.Time
	transferred     atomic.Int64
	heavyMu         sync.Mutex
	heavyMarked     bool
	heavyReleased   bool
}

func (s *stream) run() {
	resp, err := s.t.runRoundTrip(s.req, s.lease, s.probe)
	if err == nil && resp != nil && s.t.onResponse != nil {
		s.t.onResponse(resp)
	}
	var body io.ReadCloser
	if resp != nil {
		body = resp.Body
	}
	var closeLate io.Closer
	s.mu.Lock()
	s.roundTripDone = true
	s.rtErr = err
	s.respErr = err
	if body != nil && !s.closed {
		s.body = body
	} else if body != nil {
		closeLate = body
		s.bodyDone = true
		if s.respErr == nil {
			s.respErr = io.ErrClosedPipe
			s.rtErr = s.respErr
		}
	} else {
		s.bodyDone = true
	}
	s.readyOnce.Do(func() { close(s.respReady) })
	s.mu.Unlock()

	if closeLate != nil {
		_ = closeLate.Close()
	}
	if err != nil {
		_ = s.pw.CloseWithError(err)
	}
	if err == nil && resp != nil && !s.probe {
		if t0 := s.bootstrapSentAt.Load(); t0 > 0 {
			stats.RecordRTT(time.Since(time.Unix(0, t0)))
		}
	}
	s.maybeRelease()
}

func (s *stream) maybeRelease() {
	s.mu.Lock()
	release := s.roundTripDone && (s.bodyDone || s.closed)
	s.mu.Unlock()
	if !release {
		return
	}
	s.releaseOnce.Do(func() {
		s.releaseHeavy()
		s.lease.Release()
		if !s.probe {
			stats.RecordStreamClosed()
		}
	})
}

func (s *stream) Read(p []byte) (int, error) {
	<-s.respReady
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.maybeRelease()
		return 0, io.ErrClosedPipe
	}
	r := s.body
	respErr := s.respErr
	s.mu.Unlock()
	if r == nil {
		s.mu.Lock()
		s.bodyDone = true
		s.mu.Unlock()
		s.maybeRelease()
		if respErr != nil {
			return 0, respErr
		}
		return 0, io.EOF
	}
	n, err := r.Read(p)
	if n > 0 {
		s.trackTransferred(n)
		s.lease.AddReadBytes(int64(n))
	}
	if err != nil {
		err = s.t.observeStreamError(s.lease, err)
		s.mu.Lock()
		s.bodyDone = true
		s.body = nil
		s.mu.Unlock()
		_ = r.Close()
		s.maybeRelease()
	}
	return n, err
}

func (s *stream) Write(p []byte) (int, error) {
	n, err := s.pw.Write(p)
	if n > 0 {
		s.trackTransferred(n)
		s.lease.AddBytes(int64(n))
	}
	if err != nil {
		if s.t.path.isDown() {
			err = fmt.Errorf("%w: %w", transport.ErrPathUnavailable, err)
		}
		if errors.Is(err, io.ErrClosedPipe) {
			if rtErr := s.roundTripErrorFor(100 * time.Millisecond); rtErr != nil {
				err = fmt.Errorf("%w: %w", io.ErrClosedPipe, rtErr)
			}
		}
		return n, err
	}
	return n, nil
}

func (s *stream) trackTransferred(n int) {
	if s.probe || n <= 0 || s.lease == nil || s.lease.pool == nil || !s.lease.pool.cfg.EnableHeavy {
		return
	}
	total := s.transferred.Add(int64(n))
	fast := total >= config.HeavyStreamThresholdBytes
	slow := total >= config.HeavyStreamSlowThresholdBytes &&
		s.lease.pool.clock.Now().Sub(s.startedAt) >= config.HeavyStreamMinAge
	if !fast && !slow {
		return
	}
	s.heavyMu.Lock()
	if s.heavyReleased || s.heavyMarked {
		s.heavyMu.Unlock()
		return
	}
	s.heavyMarked = true
	becameHeavy := s.lease.gen.heavy.Add(1) == 1
	gen := s.lease.gen
	pool := s.lease.pool
	s.heavyMu.Unlock()
	if becameHeavy && pool != nil {
		pool.noteHeavy(gen)
	}
}

func (s *stream) releaseHeavy() {
	if s.lease == nil || s.lease.gen == nil {
		return
	}
	s.heavyMu.Lock()
	if s.heavyReleased {
		s.heavyMu.Unlock()
		return
	}
	s.heavyReleased = true
	marked := s.heavyMarked
	if marked {
		s.lease.gen.heavy.Add(-1)
	}
	gen := s.lease.gen
	pool := s.lease.pool
	s.heavyMu.Unlock()
	if marked && gen.heavy.Load() == 0 && pool != nil {
		pool.noteNoHeavy(gen)
	}
}

func (s *stream) roundTripError() error {
	<-s.respReady
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rtErr
}

func (s *stream) roundTripErrorFor(wait time.Duration) error {
	select {
	case <-s.respReady:
		return s.roundTripError()
	case <-time.After(wait):
		return nil
	}
}

func (s *stream) CloseWrite() error {
	return s.pw.Close()
}

func (s *stream) Close() error {
	s.cancel()
	_ = s.pw.Close()
	s.mu.Lock()
	s.closed = true
	s.bodyDone = true
	r := s.body
	s.body = nil
	s.mu.Unlock()
	var err error
	if r != nil {
		err = r.Close()
	}
	s.maybeRelease()
	return err
}

func (s *stream) AwaitResponse(ctx context.Context) error {
	select {
	case <-s.respReady:
		err := s.roundTripError()
		if err != nil && (!transport.IsHandshakeRejected(err) || transport.IsHandshakeTimeout(err)) {
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *stream) ConnAlive(ctx context.Context) (alive, ok bool) {
	return s.t.connAlive(ctx, s.lease)
}

func (s *stream) Draining() bool {
	return s.lease.Draining()
}

func (s *stream) MarkBootstrapSent() {
	s.bootstrapSentAt.Store(time.Now().UnixNano())
}

func (s *stream) Abort(disposition transport.AbortDisposition) bool {
	switch disposition {
	case transport.AbortUnresponsive:
		_ = s.lease.Retire(false)
		return s.t.path.isDown()
	case transport.AbortDead:
		// Abort 只封存逻辑代；是否构成路径故障由独立探针确认。
		s.t.path.noteFailure()
		_ = s.lease.Retire(false)
		return s.t.path.isDown()
	default:
		return false
	}
}

var _ transport.Attempt = (*stream)(nil)
