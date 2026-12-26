package lifecycle

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConnInitialState(t *testing.T) {
	s := NewConn()
	require.Equal(t, ConnOpen, s.Phase())
	require.Equal(t, VerdictPending, s.Verdict())
	require.Zero(t, s.PendingEvidence())
}

func TestConnEvidenceLifecycle(t *testing.T) {
	initial := NewConn()
	withOne, ok := initial.OpenEvidence(1)
	require.True(t, ok)
	require.Equal(t, ConnOpen, withOne.Phase())
	state, exists := withOne.EvidenceState(1)
	require.True(t, exists)
	require.Equal(t, EvidenceActive, state)
	require.Equal(t, 1, withOne.PendingEvidence())
	require.Zero(t, initial.PendingEvidence())

	_, ok = withOne.OpenEvidence(1)
	require.False(t, ok)

	unresolved, ok := withOne.MarkUnresolved(1)
	require.True(t, ok)
	state, exists = unresolved.EvidenceState(1)
	require.True(t, exists)
	require.Equal(t, EvidenceUnresolved, state)

	// 本地清理不能删除已有未归因错误的证据。
	same, removed := unresolved.LocalEnded(1)
	require.False(t, removed)
	require.Equal(t, connStateKey(unresolved), connStateKey(same))
	require.Equal(t, 1, same.PendingEvidence())

	_, ok = unresolved.MarkUnresolved(999)
	require.False(t, ok)
	_, removed = unresolved.LocalEnded(999)
	require.False(t, removed)

	resolved, ok := unresolved.PeerResolved(1)
	require.True(t, ok)
	require.Zero(t, resolved.PendingEvidence())
	_, ok = resolved.PeerResolved(1)
	require.False(t, ok)

	// 没有未归因错误的活跃证据可以被本地结束移除。
	removedState, removed := withOne.LocalEnded(1)
	require.True(t, removed)
	require.Zero(t, removedState.PendingEvidence())
}

func TestConnGracefulCloseDefersForPendingEvidence(t *testing.T) {
	s, _ := NewConn().OpenEvidence(1)
	before := connStateKey(s)
	deferred, status := s.BeginClose(false)
	require.Equal(t, CloseDeferredEvidence, status)
	require.Equal(t, before, connStateKey(deferred))

	clean, _ := s.LocalEnded(1)
	closing, status := clean.BeginClose(false)
	require.Equal(t, CloseAccepted, status)
	require.Equal(t, ConnClosing, closing.Phase())
	require.Equal(t, VerdictPending, closing.Verdict())

	again, status := closing.BeginClose(false)
	require.Equal(t, CloseAlreadyClosing, status)
	require.Equal(t, connStateKey(closing), connStateKey(again))
	again, status = closing.BeginClose(true)
	require.Equal(t, CloseAlreadyClosing, status)
	require.Equal(t, connStateKey(closing), connStateKey(again))

	closed, sealed := closing.ObserveClosed()
	require.True(t, sealed)
	require.Equal(t, ConnClosed, closed.Phase())
	require.Equal(t, VerdictNoFault, closed.Verdict())

	// 旧状态不受关闭完成影响。
	require.Equal(t, ConnClosing, closing.Phase())
	require.Equal(t, VerdictPending, closing.Verdict())

	again, sealed = closed.ObserveClosed()
	require.False(t, sealed)
	require.Equal(t, connStateKey(closed), connStateKey(again))
}

func TestConnForceClosePendingIsInconclusiveAndFaultWins(t *testing.T) {
	open, _ := NewConn().OpenEvidence(1)
	closing, status := open.BeginClose(true)
	require.Equal(t, CloseAccepted, status)
	require.Equal(t, ConnClosing, closing.Phase())
	require.Equal(t, 1, closing.PendingEvidence())
	closed, sealed := closing.ObserveClosed()
	require.True(t, sealed)
	require.Equal(t, ConnClosed, closed.Phase())
	require.Equal(t, VerdictInconclusive, closed.Verdict())

	faulted, ok := open.RecordFault()
	require.True(t, ok)
	require.Equal(t, VerdictFault, faulted.Verdict())
	faultClosing, status := faulted.BeginClose(true)
	require.Equal(t, CloseAccepted, status)
	faultClosed, _ := faultClosing.ObserveClosed()
	require.Equal(t, VerdictFault, faultClosed.Verdict())
	require.Equal(t, 1, faultClosed.PendingEvidence())
}

func TestConnForceClosePendingCanResolveBeforeClosed(t *testing.T) {
	open, _ := NewConn().OpenEvidence(1)
	closing, status := open.BeginClose(true)
	require.Equal(t, CloseAccepted, status)
	resolved, ok := closing.PeerResolved(1)
	require.True(t, ok)
	closed, _ := resolved.ObserveClosed()
	require.Equal(t, VerdictNoFault, closed.Verdict())
}

func TestConnExternalCloseUsesEvidenceAtClose(t *testing.T) {
	open, _ := NewConn().OpenEvidence(1)
	closed, sealed := open.ObserveClosed()
	require.True(t, sealed)
	require.Equal(t, ConnClosed, closed.Phase())
	require.Equal(t, VerdictFault, closed.Verdict())

	cleanClosed, sealed := NewConn().ObserveClosed()
	require.True(t, sealed)
	require.Equal(t, VerdictNoFault, cleanClosed.Verdict())
}

func TestConnClosedRejectsLateChanges(t *testing.T) {
	open, _ := NewConn().OpenEvidence(1)
	closed, _ := open.ObserveClosed()
	before := connStateKey(closed)

	next, ok := closed.OpenEvidence(2)
	require.False(t, ok)
	require.Equal(t, before, connStateKey(next))

	next, ok = closed.MarkUnresolved(1)
	require.False(t, ok)
	require.Equal(t, before, connStateKey(next))

	next, ok = closed.PeerResolved(1)
	require.False(t, ok)
	require.Equal(t, before, connStateKey(next))

	next, removed := closed.LocalEnded(1)
	require.False(t, removed)
	require.Equal(t, before, connStateKey(next))

	next, ok = closed.RecordFault()
	require.False(t, ok)
	require.Equal(t, before, connStateKey(next))

	next, status := closed.BeginClose(false)
	require.Equal(t, CloseAlreadyClosed, status)
	require.Equal(t, before, connStateKey(next))

	next, sealed := closed.ObserveClosed()
	require.False(t, sealed)
	require.Equal(t, before, connStateKey(next))
}

func TestConnRecordFaultIsSticky(t *testing.T) {
	s, ok := NewConn().RecordFault()
	require.True(t, ok)
	require.Equal(t, VerdictFault, s.Verdict())
	state, ok := s.OpenEvidence(1)
	require.True(t, ok)
	require.Equal(t, VerdictFault, state.Verdict())
	next, ok := state.RecordFault()
	require.True(t, ok)
	require.Equal(t, connStateKey(state), connStateKey(next))
}

// TestConnReachableStateModel 穷举两个 EvidenceID 下的全部可达连接状态和全部外部观察/
// 策略动作。每个动作都验证被拒绝的输入不改状态、旧 State 不被改写、证据封存关闭后不再
// 变化、Fault 不被清除、Closed 后没有迟到观察能改裁决。
func TestConnReachableStateModel(t *testing.T) {
	ids := []EvidenceID{1, 2}
	start := NewConn()
	seen := map[string]struct{}{connStateKey(start): {}}
	queue := []ConnState{start}

	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		assertConnInvariants(t, s)
		before := connStateKey(s)

		for _, id := range ids {
			oldKey := connStateKey(s)
			next, ok := s.OpenEvidence(id)
			require.Equal(t, oldKey, connStateKey(s), "OpenEvidence mutated receiver")
			_, exists := s.EvidenceState(id)
			if s.Phase() == ConnOpen && !exists {
				require.True(t, ok)
				state, has := next.EvidenceState(id)
				require.True(t, has)
				require.Equal(t, EvidenceActive, state)
				assertConnTransition(t, s, next)
				queue = enqueueConn(queue, seen, next)
			} else {
				require.False(t, ok)
				require.Equal(t, oldKey, connStateKey(next))
			}

			oldKey = connStateKey(s)
			next, ok = s.MarkUnresolved(id)
			require.Equal(t, oldKey, connStateKey(s), "MarkUnresolved mutated receiver")
			evidenceState, exists := s.EvidenceState(id)
			if s.Phase() != ConnClosed && exists {
				require.True(t, ok)
				got, has := next.EvidenceState(id)
				require.True(t, has)
				require.Equal(t, EvidenceUnresolved, got)
				if evidenceState != EvidenceUnresolved {
					require.NotEqual(t, oldKey, connStateKey(next))
				}
				assertConnTransition(t, s, next)
				queue = enqueueConn(queue, seen, next)
			} else {
				require.False(t, ok)
				require.Equal(t, oldKey, connStateKey(next))
			}

			oldKey = connStateKey(s)
			next, ok = s.PeerResolved(id)
			require.Equal(t, oldKey, connStateKey(s), "PeerResolved mutated receiver")
			_, exists = s.EvidenceState(id)
			if s.Phase() != ConnClosed && exists {
				require.True(t, ok)
				_, still := next.EvidenceState(id)
				require.False(t, still)
				assertConnTransition(t, s, next)
				queue = enqueueConn(queue, seen, next)
			} else {
				require.False(t, ok)
				require.Equal(t, oldKey, connStateKey(next))
			}

			oldKey = connStateKey(s)
			next, removed := s.LocalEnded(id)
			require.Equal(t, oldKey, connStateKey(s), "LocalEnded mutated receiver")
			endState, exists := s.EvidenceState(id)
			if s.Phase() != ConnClosed && exists && endState == EvidenceActive {
				require.True(t, removed)
				_, still := next.EvidenceState(id)
				require.False(t, still)
				assertConnTransition(t, s, next)
				queue = enqueueConn(queue, seen, next)
			} else {
				require.False(t, removed)
				require.Equal(t, oldKey, connStateKey(next))
			}
		}

		oldKey := connStateKey(s)
		faulted, ok := s.RecordFault()
		require.Equal(t, oldKey, connStateKey(s), "RecordFault mutated receiver")
		if s.Phase() == ConnClosed {
			require.False(t, ok)
			require.Equal(t, oldKey, connStateKey(faulted))
		} else {
			require.True(t, ok)
			require.Equal(t, VerdictFault, faulted.Verdict())
			assertConnTransition(t, s, faulted)
			queue = enqueueConn(queue, seen, faulted)
		}

		for _, force := range []bool{false, true} {
			oldKey = connStateKey(s)
			next, status := s.BeginClose(force)
			require.Equal(t, oldKey, connStateKey(s), "BeginClose mutated receiver")
			switch s.Phase() {
			case ConnClosed:
				require.Equal(t, CloseAlreadyClosed, status)
				require.Equal(t, oldKey, connStateKey(next))
			case ConnClosing:
				require.Equal(t, CloseAlreadyClosing, status)
				require.Equal(t, oldKey, connStateKey(next))
			case ConnOpen:
				if s.PendingEvidence() > 0 && !force {
					require.Equal(t, CloseDeferredEvidence, status)
					require.Equal(t, oldKey, connStateKey(next))
				} else {
					require.Equal(t, CloseAccepted, status)
					require.Equal(t, ConnClosing, next.Phase())
					assertConnTransition(t, s, next)
					queue = enqueueConn(queue, seen, next)
				}
			}
		}

		oldKey = connStateKey(s)
		closed, sealed := s.ObserveClosed()
		require.Equal(t, oldKey, connStateKey(s), "ObserveClosed mutated receiver")
		if s.Phase() == ConnClosed {
			require.False(t, sealed)
			require.Equal(t, oldKey, connStateKey(closed))
		} else {
			require.True(t, sealed)
			require.Equal(t, ConnClosed, closed.Phase())
			want := VerdictNoFault
			switch {
			case s.Verdict() == VerdictFault:
				want = VerdictFault
			case s.Phase() == ConnOpen && s.PendingEvidence() > 0:
				want = VerdictFault
			case s.Phase() == ConnClosing && s.PendingEvidence() > 0:
				want = VerdictInconclusive
			}
			require.Equal(t, want, closed.Verdict())
			assertConnTransition(t, s, closed)
			queue = enqueueConn(queue, seen, closed)
		}

		require.Equal(t, before, connStateKey(s), "state changed during exploration")
	}

	require.Greater(t, len(seen), 20, "model did not explore enough states")
}

func assertConnInvariants(t *testing.T, s ConnState) {
	t.Helper()
	require.GreaterOrEqual(t, s.PendingEvidence(), 0)
	for id, state := range s.evidence {
		require.Contains(t, []EvidenceState{EvidenceActive, EvidenceUnresolved}, state, "id=%d", id)
	}

	switch s.Verdict() {
	case VerdictPending:
		require.NotEqual(t, ConnClosed, s.Phase())
	case VerdictNoFault:
		require.Equal(t, ConnClosed, s.Phase())
		require.Zero(t, s.PendingEvidence())
	case VerdictInconclusive:
		require.Equal(t, ConnClosed, s.Phase())
		require.Positive(t, s.PendingEvidence())
	case VerdictFault:
	default:
		require.FailNowf(t, "unknown conn verdict", "verdict=%d", s.Verdict())
	}
	if s.Phase() == ConnOpen {
		require.NotEqual(t, VerdictInconclusive, s.Verdict())
	}
}

func assertConnTransition(t *testing.T, before, after ConnState) {
	t.Helper()
	if before.Phase() == ConnClosed {
		require.Equal(t, connStateKey(before), connStateKey(after))
	}
	if before.Phase() == ConnClosing {
		require.NotEqual(t, ConnOpen, after.Phase())
	}
	if before.Verdict() == VerdictFault {
		require.Equal(t, VerdictFault, after.Verdict())
	}
}

func enqueueConn(queue []ConnState, seen map[string]struct{}, s ConnState) []ConnState {
	key := connStateKey(s)
	if _, ok := seen[key]; ok {
		return queue
	}
	seen[key] = struct{}{}
	return append(queue, s)
}

func connStateKey(s ConnState) string {
	ids := make([]int, 0, len(s.evidence))
	for id := range s.evidence {
		ids = append(ids, int(id))
	}
	sort.Ints(ids)
	var b strings.Builder
	fmt.Fprintf(&b, "%d|%d", s.phase, s.verdict)
	for _, id := range ids {
		fmt.Fprintf(&b, "|%d:%d", id, s.evidence[EvidenceID(id)])
	}
	return b.String()
}
