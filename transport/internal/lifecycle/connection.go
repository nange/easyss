package lifecycle

import "maps"

type EvidenceID uint64

type EvidenceState uint8

const (
	EvidenceActive EvidenceState = iota
	EvidenceUnresolved
)

type ConnPhase uint8

const (
	ConnOpen ConnPhase = iota
	ConnClosing
	ConnClosed
)

type ConnVerdict uint8

const (
	VerdictPending ConnVerdict = iota
	VerdictNoFault
	VerdictFault
	VerdictInconclusive
)

type CloseStatus uint8

const (
	CloseAccepted CloseStatus = iota
	CloseDeferredEvidence
	CloseAlreadyClosing
	CloseAlreadyClosed
)

// ConnState 是连接生命周期的无 I/O 状态。evidence 只保存协议活跃或已出现未归因真实错误
// 的记录；本地结束只能移除尚未出现未归因错误的活跃记录。调用者必须串行化同一连接的迁移。
type ConnState struct {
	phase    ConnPhase
	verdict  ConnVerdict
	evidence map[EvidenceID]EvidenceState
}

func NewConn() ConnState {
	return ConnState{}
}

func (s ConnState) Phase() ConnPhase     { return s.phase }
func (s ConnState) Verdict() ConnVerdict { return s.verdict }
func (s ConnState) PendingEvidence() int { return len(s.evidence) }

func (s ConnState) EvidenceState(id EvidenceID) (EvidenceState, bool) {
	state, ok := s.evidence[id]
	return state, ok
}

// OpenEvidence 登记一条仍需协议结论的证据。关闭开始或结束后拒绝新证据，保证关闭开始时
// 的账本封口，不会因迟到的流登记在关闭完成前悄悄变化。
func (s ConnState) OpenEvidence(id EvidenceID) (ConnState, bool) {
	if s.phase != ConnOpen {
		return s, false
	}
	if _, exists := s.evidence[id]; exists {
		return s, false
	}
	next := s
	next.evidence = cloneEvidence(s.evidence)
	if next.evidence == nil {
		next.evidence = make(map[EvidenceID]EvidenceState, 1)
	}
	next.evidence[id] = EvidenceActive
	return next, true
}

// MarkUnresolved 把活跃证据升级为必须取得真实结论的记录；后续 LocalEnded 不能删除它。
func (s ConnState) MarkUnresolved(id EvidenceID) (ConnState, bool) {
	if s.phase == ConnClosed {
		return s, false
	}
	state, exists := s.evidence[id]
	if !exists {
		return s, false
	}
	if state == EvidenceUnresolved {
		return s, true
	}
	next := s
	next.evidence = cloneEvidence(s.evidence)
	next.evidence[id] = EvidenceUnresolved
	return next, true
}

// PeerResolved 录入对端/协议层给出的结论，可结束任意状态下的未决证据。
func (s ConnState) PeerResolved(id EvidenceID) (ConnState, bool) {
	if s.phase == ConnClosed {
		return s, false
	}
	if _, exists := s.evidence[id]; !exists {
		return s, false
	}
	next := s
	next.evidence = cloneEvidence(s.evidence)
	delete(next.evidence, id)
	if len(next.evidence) == 0 {
		next.evidence = nil
	}
	return next, true
}

// LocalEnded 表示调用方/本地清理认为一条流已结束。它可以移除尚活跃的普通证据，但不能
// 移除已有未归因错误的记录，返回是否真的移除了证据。
func (s ConnState) LocalEnded(id EvidenceID) (ConnState, bool) {
	if s.phase == ConnClosed {
		return s, false
	}
	state, exists := s.evidence[id]
	if !exists || state == EvidenceUnresolved {
		return s, false
	}
	next := s
	next.evidence = cloneEvidence(s.evidence)
	delete(next.evidence, id)
	if len(next.evidence) == 0 {
		next.evidence = nil
	}
	return next, true
}

// RecordFault 记录独立于本地关闭中断的故障证据。Fault 一旦成立不可被后续关闭改写；
// Closed 是终态，迟到的故障观察被拒绝。
func (s ConnState) RecordFault() (ConnState, bool) {
	if s.phase == ConnClosed {
		return s, false
	}
	next := s
	next.verdict = VerdictFault
	return next, true
}

// BeginClose 请求开始物理关闭。Graceful 仅在无未决证据时接受；Force 可中断未决证据，
// 但之后到底算 Fault 还是 Inconclusive 仍由 ObserveClosed 按证据和关闭来源裁决。
func (s ConnState) BeginClose(force bool) (ConnState, CloseStatus) {
	switch s.phase {
	case ConnClosed:
		return s, CloseAlreadyClosed
	case ConnClosing:
		return s, CloseAlreadyClosing
	}
	if len(s.evidence) > 0 && !force {
		return s, CloseDeferredEvidence
	}
	next := s
	next.phase = ConnClosing
	return next, CloseAccepted
}

// ObserveClosed 录入物理连接已经终止这一事实并封存一次终局裁决。
//
// 本地已 BeginClose 后终止：已有 Fault 保持 Fault；还有未决证据只能是 Force 关闭，记为
// Inconclusive；否则 NoFault。尚未 BeginClose 的外部关闭：仍有活跃/未决证据说明关闭打断
// 了尚未归因的连接使用，记为 Fault；否则 NoFault。
func (s ConnState) ObserveClosed() (ConnState, bool) {
	if s.phase == ConnClosed {
		return s, false
	}
	external := s.phase == ConnOpen
	next := s
	next.phase = ConnClosed
	if next.verdict != VerdictFault {
		switch {
		case len(s.evidence) > 0 && external:
			next.verdict = VerdictFault
		case len(s.evidence) > 0:
			next.verdict = VerdictInconclusive
		default:
			next.verdict = VerdictNoFault
		}
	}
	return next, true
}

func cloneEvidence(src map[EvidenceID]EvidenceState) map[EvidenceID]EvidenceState {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[EvidenceID]EvidenceState, len(src))
	maps.Copy(dst, src)
	return dst
}
