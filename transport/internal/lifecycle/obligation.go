package lifecycle

import "slices"

type ObligationID uint64
type AttemptID uint64

// TargetID 是外层 owner 分配的全局唯一目标身份；本包不解释其结构。
type TargetID uint64

type Resolution uint8

const (
	ResolutionOpen Resolution = iota
	ResolutionClosed
	ResolutionAbandoned
)

type CompletionReason uint8

const (
	ReasonClosed CompletionReason = iota
	ReasonCloseFailed
	ReasonCancelledByPolicy
)

// Completion 只报告一次 Attempt 的终局，不携带连接故障裁决；裁决由连接 owner 按完整
// 连接身份单独发布。
type Completion struct {
	Obligation ObligationID
	Attempt    AttemptID
	Target     TargetID
	Closed     bool
	Reason     CompletionReason
}

type BeginStatus uint8

const (
	BeginAccepted BeginStatus = iota
	BeginAlreadyActive
	BeginRejected
)

type RejectReason uint8

const (
	RejectNone RejectReason = iota
	RejectResolved
	RejectActiveAttempt
	RejectAttemptIDReused
)

type BeginResult struct {
	Status BeginStatus
	Reason RejectReason
}

type AbandonResult uint8

const (
	AbandonAccepted AbandonResult = iota
	AbandonAlreadyResolved
	AbandonAttemptActive
)

// State 是不可变值；调用者必须串行化同一义务的迁移。
type State struct {
	obligation ObligationID
	target     TargetID
	sealed     bool
	resolution Resolution
	active     AttemptID
	hasActive  bool
	used       []AttemptID
}

func New(obligation ObligationID, target TargetID) State {
	return State{obligation: obligation, target: target}
}

func (s State) ObligationID() ObligationID { return s.obligation }
func (s State) TargetID() TargetID         { return s.target }
func (s State) Sealed() bool               { return s.sealed }
func (s State) Resolution() Resolution     { return s.resolution }

func (s State) ActiveAttempt() (AttemptID, bool) {
	return s.active, s.hasActive
}

// Begin 接受新的 Attempt 并永久封存目标。已有活动 Attempt 时：
// 同一 AttemptID 返回 AlreadyActive，另一个 AttemptID 返回 Rejected(ActiveAttempt)。
// 义务已解决时拒绝；同一 AttemptID 即使此前已结束也不得复用，防止迟到结果命中新尝试。
func (s State) Begin(attempt AttemptID) (State, BeginResult) {
	if s.resolution != ResolutionOpen {
		return s, BeginResult{Status: BeginRejected, Reason: RejectResolved}
	}
	if s.hasActive {
		if s.active == attempt {
			return s, BeginResult{Status: BeginAlreadyActive}
		}
		return s, BeginResult{Status: BeginRejected, Reason: RejectActiveAttempt}
	}
	if slices.Contains(s.used, attempt) {
		return s, BeginResult{Status: BeginRejected, Reason: RejectAttemptIDReused}
	}
	next := s
	next.sealed = true
	next.active = attempt
	next.hasActive = true
	next.used = append(slices.Clone(s.used), attempt)
	return next, BeginResult{Status: BeginAccepted}
}

// CompleteClosed 结束当前活动 Attempt 并解决义务。
func (s State) CompleteClosed(attempt AttemptID) (State, Completion, bool) {
	next, completion, ok := s.finish(attempt, ReasonClosed)
	if ok {
		next.resolution = ResolutionClosed
	}
	return next, completion, ok
}

// CompleteFailed 结束当前活动 Attempt，但义务仍未解决，策略可换新 AttemptID 重试或放弃。
func (s State) CompleteFailed(attempt AttemptID) (State, Completion, bool) {
	return s.finish(attempt, ReasonCloseFailed)
}

// CancelAttempt 是策略主动结束当前活动 Attempt；义务仍保持封存且未解决。
func (s State) CancelAttempt(attempt AttemptID) (State, Completion, bool) {
	return s.finish(attempt, ReasonCancelledByPolicy)
}

func (s State) finish(attempt AttemptID, reason CompletionReason) (State, Completion, bool) {
	if !s.hasActive || s.active != attempt {
		return s, Completion{}, false
	}
	next := s
	next.hasActive = false
	next.active = 0
	completion := Completion{
		Obligation: s.obligation,
		Attempt:    attempt,
		Target:     s.target,
		Closed:     reason == ReasonClosed,
		Reason:     reason,
	}
	return next, completion, true
}

// Abandon 在无活动 Attempt 时显式解决义务。活动 Attempt 必须先 CancelAttempt 结束并取得
// 它的 Completion；本方法不替策略结束活动尝试，也不生成 Attempt 完成。
func (s State) Abandon() (State, AbandonResult) {
	if s.resolution != ResolutionOpen {
		return s, AbandonAlreadyResolved
	}
	if s.hasActive {
		return s, AbandonAttemptActive
	}
	next := s
	next.resolution = ResolutionAbandoned
	return next, AbandonAccepted
}
