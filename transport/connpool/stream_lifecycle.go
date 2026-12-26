package connpool

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport"
)

// lifecycleOutcome 由 stateMu 内的转换产生，离开锁后统一投递通知与停止外部监听。
type lifecycleOutcome struct {
	local             bool
	failure           bool
	cause             error
	newly             bool
	localEndCallbacks []func()
}

func (s *poolStream) applyLifecycleOutcome(o lifecycleOutcome) {
	for _, fn := range o.localEndCallbacks {
		fn()
	}
	if !o.newly {
		return
	}
	if o.failure {
		s.finishFailureSignal(o.cause)
		s.stopExternalWatches()
	} else if o.local {
		s.finishFailureSignal(nil)
		s.stopExternalWatches()
	}
}

func (s *poolStream) cancelForTeardown() {
	s.cancel()
}

func (s *poolStream) stopExternalWatches() {
	if s.external != nil {
		s.external.stopAll()
	}
}

func (s *poolStream) stopRetentionTimerLocked() {
	if s.retainTimer != nil {
		s.retainTimer.Stop()
		s.retainTimer = nil
	}
}

func (s *poolStream) snapshot() streamSnapshot {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return streamSnapshot{
		verdict:         s.verdict,
		awaitingOwner:   s.awaitingOwner,
		attemptInFlight: s.attemptInFlight,
		hasWatch:        s.watch != nil,
		failureCause:    s.failureCause,
	}
}

// setLocalLocked 发布本地结论并返回待流状态锁外调用的通知。
// 调用方已在锁内完成退订或确认过令牌未failed。
func (s *poolStream) setLocalLocked() (bool, []func()) {
	if s.verdict != verdictPending {
		return false, nil
	}
	s.verdict = verdictLocalEnded
	s.awaitingOwner = false
	s.stopRetentionTimerLocked()
	s.watch = nil
	var callbacks []func()
	if s.evidence != nil {
		callbacks = s.evidence.markLocalEnded()
	}
	return true, callbacks
}

// setFailedLocked 发布连接所有者故障；调用方已清空 watch（退订成功或回调已消费）。
func (s *poolStream) setFailedLocked(cause error) bool {
	if s.verdict != verdictPending {
		return false
	}
	s.verdict = verdictFailed
	s.awaitingOwner = false
	s.failureCause = cause
	s.stopRetentionTimerLocked()
	s.watch = nil
	return true
}

// committedTokenFailureLocked 检查当前令牌是否已有确认故障；若有，失败先到。
func (s *poolStream) committedTokenFailureLocked() (error, bool) {
	if s.verdict == verdictFailed {
		return s.failureCause, true
	}
	if s.verdict == verdictLocalEnded {
		return nil, false
	}
	tok := s.conn.Load()
	if tok == nil {
		return nil, false
	}
	cause := tok.Failure()
	if cause == nil {
		return nil, false
	}
	s.watch = nil
	return cause, true
}

// tryLocalEndLocked 尝试建立本地结论：有 watch 时以退订为线性化点；没有 watch 时
// 以令牌是否已有确认故障为线性化点。故障先到则转为 Failed。
func (s *poolStream) tryLocalEndLocked() lifecycleOutcome {
	switch s.verdict {
	case verdictLocalEnded:
		return lifecycleOutcome{local: true}
	case verdictFailed:
		return lifecycleOutcome{failure: true, cause: s.failureCause}
	}
	if w := s.watch; w != nil {
		cause, failed := w.Cancel()
		s.watch = nil
		if failed {
			newly := s.setFailedLocked(cause)
			return lifecycleOutcome{failure: true, cause: cause, newly: newly}
		}
	} else if cause, ok := s.committedTokenFailureLocked(); ok {
		newly := s.setFailedLocked(cause)
		return lifecycleOutcome{failure: true, cause: cause, newly: newly}
	}
	newly, callbacks := s.setLocalLocked()
	return lifecycleOutcome{local: true, newly: newly, localEndCallbacks: callbacks}
}

func (s *poolStream) endLocally() {
	s.stateMu.Lock()
	o := s.tryLocalEndLocked()
	s.stateMu.Unlock()
	s.applyLifecycleOutcome(o)
}

func (s *poolStream) cancelFromExternal() {
	s.endLocally()
	s.cancel()
}

func (s *poolStream) finishFailureSignal(cause error) {
	if cause != nil && !transport.IsConnectionFailure(cause) {
		cause = &transport.ConnectionFailureError{Cause: cause}
	}
	s.failureObsMu.Lock()
	if s.failureDone {
		s.failureObsMu.Unlock()
		return
	}
	s.failureDone = true
	s.failureResult = cause
	observers := s.failureObservers
	s.failureObservers = nil
	s.failureObsMu.Unlock()
	if cause != nil {
		for observer := range observers {
			observer.fn(cause)
		}
	}
}

// OnConnectionFailure 供 failover 注册故障回调；确认故障时同步调用，正常收尾只释放订阅。
func (s *poolStream) OnConnectionFailure(fn func(error)) (stop func()) {
	if fn == nil {
		return func() {}
	}
	observer := &poolFailureObserver{fn: fn}
	s.failureObsMu.Lock()
	if s.failureDone {
		cause := s.failureResult
		s.failureObsMu.Unlock()
		if cause != nil {
			fn(cause)
		}
		return func() {}
	}
	if s.failureObservers == nil {
		s.failureObservers = make(map[*poolFailureObserver]struct{})
	}
	s.failureObservers[observer] = struct{}{}
	s.failureObsMu.Unlock()
	return func() {
		s.failureObsMu.Lock()
		delete(s.failureObservers, observer)
		s.failureObsMu.Unlock()
	}
}

func (s *poolStream) responseDeliveredOK() bool {
	if s.respReady == nil {
		return false
	}
	select {
	case <-s.respReady:
	default:
		return false
	}
	return s.roundTripErr() == nil
}

func (s *poolStream) shouldRetainForErrorLocked(err error) bool {
	if err == nil || transport.IsConnectionFailure(err) || s.streamResultEndsEvidence(err) {
		return false
	}
	tok := s.conn.Load()
	if tok != nil {
		if tok.Failure() != nil {
			return false
		}
		// 在途尝试仍可能绑定替代令牌；旧令牌正常结束不能否决后续 owner 的裁决。
		if tok.Ended() && !s.attemptInFlight {
			return false
		}
	} else if !s.attemptInFlight {
		return false
	}
	if err == io.ErrClosedPipe && s.responseDeliveredOK() &&
		!s.evidence.protocolActive(tok) {
		return false
	}
	return true
}

func (s *poolStream) streamResultEndsEvidence(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, transport.ErrPoolRetired) || errors.Is(err, transport.ErrDialRetired) ||
		errors.Is(err, transport.ErrInternalDialTimeout) ||
		transport.IsHandshakeRejected(err) || transport.IsServerAnsweredWithPage(err) ||
		transport.IsProbeContentTypeMismatch(err) {
		return true
	}
	gen := s.gen.Load()
	if gen == nil || gen.pool == nil {
		return false
	}
	classifier, ok := gen.pool.(interface{ IsStreamResult(error) bool })
	return ok && classifier.IsStreamResult(err)
}

func isContextCancel(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// finishError 在状态锁内完成归属判定：故障已确认则包装；本地结论先确立则原样返回；
// 未归因错误在连接仍可能确认故障时等待所有者结论。
func (s *poolStream) finishError(err error) error {
	if err == nil {
		return nil
	}
	if transport.IsConnectionFailure(err) {
		return err
	}
	streamResult := s.streamResultEndsEvidence(err)
	s.stateMu.Lock()
	switch s.verdict {
	case verdictFailed:
		s.stateMu.Unlock()
		return &transport.ConnectionFailureError{Cause: err}
	case verdictLocalEnded:
		s.stateMu.Unlock()
		return err
	}
	if cause, ok := s.committedTokenFailureLocked(); ok {
		newly := s.setFailedLocked(cause)
		s.stateMu.Unlock()
		s.applyLifecycleOutcome(lifecycleOutcome{failure: true, cause: cause, newly: newly})
		return &transport.ConnectionFailureError{Cause: err}
	}
	if streamResult {
		if s.awaitingOwner && isContextCancel(err) {
			s.stateMu.Unlock()
			return err
		}
		o := s.tryLocalEndLocked()
		s.stateMu.Unlock()
		s.applyLifecycleOutcome(o)
		if o.local {
			return err
		}
		return &transport.ConnectionFailureError{Cause: err}
	}
	if s.awaitingOwner {
		s.stateMu.Unlock()
		return err
	}
	if s.shouldRetainForErrorLocked(err) {
		s.awaitingOwner = true
		s.armRetentionTimeoutLocked()
		s.stateMu.Unlock()
		return err
	}
	var outcome lifecycleOutcome
	if !s.attemptInFlight && s.watch == nil {
		outcome = s.tryLocalEndLocked()
	}
	s.stateMu.Unlock()
	s.applyLifecycleOutcome(outcome)
	if outcome.local {
		return err
	}
	if outcome.failure {
		return &transport.ConnectionFailureError{Cause: err}
	}
	return err
}

// observeRoundTripError 在 RoundTrip 结果落定时保留尚未归因错误的连接监听。
func (s *poolStream) observeRoundTripError(err error) {
	if err == nil {
		return
	}
	s.stateMu.Lock()
	if s.verdict != verdictPending {
		s.stateMu.Unlock()
		return
	}
	if cause, ok := s.committedTokenFailureLocked(); ok {
		newly := s.setFailedLocked(cause)
		s.stateMu.Unlock()
		s.applyLifecycleOutcome(lifecycleOutcome{failure: true, cause: cause, newly: newly})
		return
	}
	if !s.awaitingOwner && s.shouldRetainForErrorLocked(err) {
		s.awaitingOwner = true
		s.armRetentionTimeoutLocked()
	}
	s.stateMu.Unlock()
}

func (s *poolStream) retentionExpired() {
	s.stateMu.Lock()
	if s.verdict != verdictPending || !s.awaitingOwner {
		s.stateMu.Unlock()
		return
	}
	s.retainTimer = nil
	o := s.tryLocalEndLocked()
	s.stateMu.Unlock()
	s.applyLifecycleOutcome(o)
	if o.local {
		stats.RecordStreamVerdictTimeout()
	}
}

// watchConn 绑定连接身份并订阅终态；回调/退订与本地结论都在 stateMu 下线性化。
func (s *poolStream) watchConn(tok *Conn) {
	if tok == nil {
		return
	}
	s.stateMu.Lock()
	s.conn.Store(tok)
	if s.verdict != verdictPending {
		s.stateMu.Unlock()
		return
	}
	if old := s.watch; old != nil {
		if old.c == tok {
			s.stateMu.Unlock()
			return
		}
		cause, failed := old.Cancel()
		s.watch = nil
		if failed {
			newly := s.setFailedLocked(cause)
			s.stateMu.Unlock()
			s.applyLifecycleOutcome(lifecycleOutcome{failure: true, cause: cause, newly: newly})
			return
		}
	}
	w, cause, ended := tok.WatchEnded(func(w *endWatch, cause error) {
		s.onConnWatchEnded(w, cause)
	})
	if !ended {
		s.watch = w
		s.stateMu.Unlock()
		return
	}
	if cause != nil {
		newly := s.setFailedLocked(cause)
		s.stateMu.Unlock()
		s.applyLifecycleOutcome(lifecycleOutcome{failure: true, cause: cause, newly: newly})
		return
	}
	if !s.attemptInFlight {
		newly, callbacks := s.setLocalLocked()
		s.stateMu.Unlock()
		s.applyLifecycleOutcome(lifecycleOutcome{local: true, newly: newly, localEndCallbacks: callbacks})
		return
	}
	s.stateMu.Unlock()
}

func (s *poolStream) onConnWatchEnded(w *endWatch, cause error) {
	s.stateMu.Lock()
	if s.watch != w {
		s.stateMu.Unlock()
		return
	}
	s.watch = nil
	if cause != nil {
		newly := s.setFailedLocked(cause)
		s.stateMu.Unlock()
		s.applyLifecycleOutcome(lifecycleOutcome{failure: true, cause: cause, newly: newly})
		return
	}
	if !s.attemptInFlight {
		newly, callbacks := s.setLocalLocked()
		s.stateMu.Unlock()
		s.applyLifecycleOutcome(lifecycleOutcome{local: true, newly: newly, localEndCallbacks: callbacks})
		return
	}
	s.stateMu.Unlock()
}

func (s *poolStream) armRetentionTimeoutLocked() {
	if s.verdict != verdictPending || !s.awaitingOwner || s.retainTimer != nil {
		return
	}
	delay := s.retentionWindow
	if delay <= 0 {
		delay = connectionFailureRetention
	}
	s.retainTimer = time.AfterFunc(delay, s.retentionExpired)
}

func (s *poolStream) retainsVerdictWatch() bool {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return s.verdict == verdictPending && s.awaitingOwner
}
