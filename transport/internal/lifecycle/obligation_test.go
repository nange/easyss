package lifecycle

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInitialState(t *testing.T) {
	s := New(11, 22)
	require.Equal(t, ObligationID(11), s.ObligationID())
	require.Equal(t, TargetID(22), s.TargetID())
	require.False(t, s.Sealed())
	require.Equal(t, ResolutionOpen, s.Resolution())
	active, ok := s.ActiveAttempt()
	require.False(t, ok)
	require.Zero(t, active)
}

func TestBeginSealsAndAllowsOnlyOneActiveAttempt(t *testing.T) {
	initial := New(1, 2)
	s1, res := initial.Begin(10)
	require.Equal(t, BeginAccepted, res.Status)
	require.True(t, s1.Sealed())
	active, ok := s1.ActiveAttempt()
	require.True(t, ok)
	require.Equal(t, AttemptID(10), active)

	// 旧状态是不可变值。
	require.False(t, initial.Sealed())
	_, ok = initial.ActiveAttempt()
	require.False(t, ok)

	s2, res := s1.Begin(10)
	require.Equal(t, BeginAlreadyActive, res.Status)
	require.Equal(t, s1, s2)

	s3, res := s1.Begin(11)
	require.Equal(t, BeginRejected, res.Status)
	require.Equal(t, RejectActiveAttempt, res.Reason)
	require.Equal(t, s1, s3)
}

func TestCompleteClosedResolvesOnce(t *testing.T) {
	s1, _ := New(1, 2).Begin(10)
	s2, completion, ok := s1.CompleteClosed(10)
	require.True(t, ok)
	require.Equal(t, Completion{
		Obligation: 1,
		Attempt:    10,
		Target:     2,
		Closed:     true,
		Reason:     ReasonClosed,
	}, completion)
	require.Equal(t, ResolutionClosed, s2.Resolution())
	require.True(t, s2.Sealed())
	_, hasActive := s2.ActiveAttempt()
	require.False(t, hasActive)

	// 旧状态仍然有活动尝试，完成不会反向修改调用者手里的值。
	active, activeOK := s1.ActiveAttempt()
	require.True(t, activeOK)
	require.Equal(t, AttemptID(10), active)

	for name, finish := range map[string]func(AttemptID) (State, Completion, bool){
		"closed":    s2.CompleteClosed,
		"failed":    s2.CompleteFailed,
		"cancelled": s2.CancelAttempt,
	} {
		got, completion, emitted := finish(10)
		require.False(t, emitted, name)
		require.Zero(t, completion, name)
		require.Equal(t, s2, got, name)
	}

	s3, res := s2.Begin(11)
	require.Equal(t, BeginRejected, res.Status)
	require.Equal(t, RejectResolved, res.Reason)
	require.Equal(t, s2, s3)

	s4, result := s2.Abandon()
	require.Equal(t, AbandonAlreadyResolved, result)
	require.Equal(t, s2, s4)
}

func TestFailureLeavesObligationOpenForSerialRetry(t *testing.T) {
	s1, _ := New(3, 4).Begin(10)
	s2, completion, ok := s1.CompleteFailed(10)
	require.True(t, ok)
	require.False(t, completion.Closed)
	require.Equal(t, ReasonCloseFailed, completion.Reason)
	require.Equal(t, ResolutionOpen, s2.Resolution())
	require.True(t, s2.Sealed())
	_, hasActive := s2.ActiveAttempt()
	require.False(t, hasActive)

	// 失败结束的活动 AttemptID 不能复用，避免旧结果命中新尝试。
	s3, res := s2.Begin(10)
	require.Equal(t, BeginRejected, res.Status)
	require.Equal(t, RejectAttemptIDReused, res.Reason)
	require.Equal(t, s2, s3)

	s4, res := s2.Begin(11)
	require.Equal(t, BeginAccepted, res.Status)
	active, activeOK := s4.ActiveAttempt()
	require.True(t, activeOK)
	require.Equal(t, AttemptID(11), active)

	// 旧 Attempt 的迟到完成不能作用到新尝试。
	for _, finish := range []func(AttemptID) (State, Completion, bool){
		s4.CompleteClosed,
		s4.CompleteFailed,
		s4.CancelAttempt,
	} {
		got, completion, emitted := finish(10)
		require.False(t, emitted)
		require.Zero(t, completion)
		require.Equal(t, s4, got)
	}

	s5, completion, ok := s4.CompleteClosed(11)
	require.True(t, ok)
	require.True(t, completion.Closed)
	require.Equal(t, ResolutionClosed, s5.Resolution())
}

func TestCancelEndsActiveAttemptAndRequiresExplicitAbandon(t *testing.T) {
	s1, _ := New(5, 6).Begin(7)
	s2, completion, ok := s1.CancelAttempt(7)
	require.True(t, ok)
	require.False(t, completion.Closed)
	require.Equal(t, ReasonCancelledByPolicy, completion.Reason)
	require.Equal(t, ResolutionOpen, s2.Resolution())
	require.True(t, s2.Sealed())
	_, active := s2.ActiveAttempt()
	require.False(t, active)

	s3, completion, ok := s2.CancelAttempt(7)
	require.False(t, ok)
	require.Zero(t, completion)
	require.Equal(t, s2, s3)

	s4, result := s2.Abandon()
	require.Equal(t, AbandonAccepted, result)
	require.Equal(t, ResolutionAbandoned, s4.Resolution())
	require.True(t, s4.Sealed())

	s5, res := s4.Begin(8)
	require.Equal(t, BeginRejected, res.Status)
	require.Equal(t, RejectResolved, res.Reason)
	require.Equal(t, s4, s5)

	s6, result := s4.Abandon()
	require.Equal(t, AbandonAlreadyResolved, result)
	require.Equal(t, s4, s6)
}

func TestAbandonRejectsActiveAttempt(t *testing.T) {
	s1, _ := New(8, 9).Begin(1)
	s2, result := s1.Abandon()
	require.Equal(t, AbandonAttemptActive, result)
	require.Equal(t, s1, s2)

	s3, _, ok := s1.CompleteClosed(1)
	require.True(t, ok)
	s4, result := s3.Abandon()
	require.Equal(t, AbandonAlreadyResolved, result)
	require.Equal(t, s3, s4)
}

func TestAbandonBeforeAnyAttempt(t *testing.T) {
	s := New(20, 21)
	next, result := s.Abandon()
	require.Equal(t, AbandonAccepted, result)
	require.Equal(t, ResolutionAbandoned, next.Resolution())
	require.False(t, next.Sealed())

	after, res := next.Begin(1)
	require.Equal(t, BeginRejected, res.Status)
	require.Equal(t, RejectResolved, res.Reason)
	require.Equal(t, next, after)
}

func TestFinishWithoutMatchingActiveAttemptIsIgnored(t *testing.T) {
	s := New(30, 31)
	for name, finish := range map[string]func(AttemptID) (State, Completion, bool){
		"closed":    s.CompleteClosed,
		"failed":    s.CompleteFailed,
		"cancelled": s.CancelAttempt,
	} {
		for _, id := range []AttemptID{0, 1, 2} {
			got, completion, emitted := finish(id)
			require.False(t, emitted, "%s(%d)", name, id)
			require.Zero(t, completion, "%s(%d)", name, id)
			require.Equal(t, s, got, "%s(%d)", name, id)
		}
	}
}

// TestReachableStateModel 穷举 3 个 AttemptID 下所有可达的合法状态迁移，并在每个状态
// 验证拒绝/陈旧事件不会改状态、封存单调、活动尝试唯一、完成只对应活动尝试。
// 策略计时和重试策略不在本状态机中，因此不需要假时钟或随机 sleep。
func TestReachableStateModel(t *testing.T) {
	ids := []AttemptID{10, 20, 30}
	start := New(100, 200)
	seen := map[string]struct{}{stateKey(start): {}}
	queue := []State{start}

	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		assertStateInvariants(t, s)
		assertSynchronousRejections(t, s, ids)

		for _, id := range ids {
			before := s
			beforeUsed := append([]AttemptID(nil), s.used...)

			next, res := s.Begin(id)
			require.Equal(t, before, s, "Begin mutated receiver")
			require.Equal(t, beforeUsed, s.used, "Begin mutated receiver used list")
			switch res.Status {
			case BeginAccepted:
				require.Equal(t, RejectNone, res.Reason)
				require.True(t, next.Sealed())
				active, ok := next.ActiveAttempt()
				require.True(t, ok)
				require.Equal(t, id, active)
				require.NotEqual(t, stateKey(s), stateKey(next))
				queue = enqueueState(queue, seen, next)
			case BeginAlreadyActive:
				require.Equal(t, s, next)
			case BeginRejected:
				require.Equal(t, s, next)
				require.Contains(t, []RejectReason{RejectResolved, RejectActiveAttempt, RejectAttemptIDReused}, res.Reason)
			default:
				require.FailNowf(t, "unknown begin status", "status=%d", res.Status)
			}

			next, completion, ok := s.CompleteClosed(id)
			require.Equal(t, before, s, "CompleteClosed mutated receiver")
			if active, has := s.ActiveAttempt(); has && active == id {
				require.True(t, ok)
				requireCompletion(t, s, completion, true, ReasonClosed)
				require.Equal(t, ResolutionClosed, next.Resolution())
				require.True(t, next.Sealed())
				_, activeAfter := next.ActiveAttempt()
				require.False(t, activeAfter)
				queue = enqueueState(queue, seen, next)
			} else {
				require.False(t, ok)
				require.Zero(t, completion)
				require.Equal(t, s, next)
			}

			next, completion, ok = s.CompleteFailed(id)
			require.Equal(t, before, s, "CompleteFailed mutated receiver")
			if active, has := s.ActiveAttempt(); has && active == id {
				require.True(t, ok)
				requireCompletion(t, s, completion, false, ReasonCloseFailed)
				require.Equal(t, ResolutionOpen, next.Resolution())
				require.True(t, next.Sealed())
				_, activeAfter := next.ActiveAttempt()
				require.False(t, activeAfter)
				require.Len(t, next.used, len(s.used))
				queue = enqueueState(queue, seen, next)
			} else {
				require.False(t, ok)
				require.Zero(t, completion)
				require.Equal(t, s, next)
			}

			next, completion, ok = s.CancelAttempt(id)
			require.Equal(t, before, s, "CancelAttempt mutated receiver")
			if active, has := s.ActiveAttempt(); has && active == id {
				require.True(t, ok)
				requireCompletion(t, s, completion, false, ReasonCancelledByPolicy)
				require.Equal(t, ResolutionOpen, next.Resolution())
				require.True(t, next.Sealed())
				_, activeAfter := next.ActiveAttempt()
				require.False(t, activeAfter)
				require.Len(t, next.used, len(s.used))
				queue = enqueueState(queue, seen, next)
			} else {
				require.False(t, ok)
				require.Zero(t, completion)
				require.Equal(t, s, next)
			}
		}

		before := s
		next, res := s.Abandon()
		require.Equal(t, before, s, "Abandon mutated receiver")
		switch res {
		case AbandonAccepted:
			require.Equal(t, ResolutionOpen, s.Resolution())
			_, has := s.ActiveAttempt()
			require.False(t, has)
			require.Equal(t, ResolutionAbandoned, next.Resolution())
			require.Equal(t, s.Sealed(), next.Sealed())
			queue = enqueueState(queue, seen, next)
		case AbandonAlreadyResolved, AbandonAttemptActive:
			require.Equal(t, s, next)
		default:
			require.FailNowf(t, "unknown abandon result", "result=%d", res)
		}
	}

	require.Greater(t, len(seen), 10, "model did not explore enough states")
}

func assertSynchronousRejections(t *testing.T, s State, ids []AttemptID) {
	t.Helper()

	active, hasActive := s.ActiveAttempt()
	for _, id := range ids {
		next, res := s.Begin(id)
		switch {
		case hasActive && id == active:
			if res.Status != BeginAlreadyActive {
				require.FailNowf(t, "active id should be idempotent", "id=%d status=%d reason=%d", id, res.Status, res.Reason)
			}
			require.Equal(t, s, next)
		case hasActive && id != active:
			if res.Status != BeginRejected || res.Reason != RejectActiveAttempt {
				require.FailNowf(t, "parallel attempt should be rejected", "id=%d status=%d reason=%d", id, res.Status, res.Reason)
			}
			require.Equal(t, s, next)
		case !hasActive && s.Resolution() != ResolutionOpen:
			if res.Status != BeginRejected || res.Reason != RejectResolved {
				require.FailNowf(t, "resolved obligation accepted a new attempt", "id=%d status=%d reason=%d", id, res.Status, res.Reason)
			}
			require.Equal(t, s, next)
		}
	}
}

func assertStateInvariants(t *testing.T, s State) {
	t.Helper()

	seenAttempts := make(map[AttemptID]struct{}, len(s.used))
	for _, id := range s.used {
		if _, ok := seenAttempts[id]; ok {
			require.FailNowf(t, "duplicate used AttemptID", "id=%d", id)
		}
		seenAttempts[id] = struct{}{}
	}

	active, hasActive := s.ActiveAttempt()
	if hasActive {
		require.Equal(t, ResolutionOpen, s.Resolution())
		require.True(t, s.Sealed())
		_, ok := seenAttempts[active]
		require.True(t, ok)
	}
	if s.Resolution() != ResolutionOpen {
		require.False(t, hasActive)
	}
	if s.Resolution() == ResolutionClosed {
		require.NotEmpty(t, s.used)
		require.True(t, s.Sealed())
	}
	if s.Resolution() == ResolutionOpen && len(s.used) > 0 {
		require.True(t, s.Sealed())
	}
}

func requireCompletion(t *testing.T, before State, got Completion, closed bool, reason CompletionReason) {
	t.Helper()
	active, ok := before.ActiveAttempt()
	require.True(t, ok)
	require.Equal(t, Completion{
		Obligation: before.ObligationID(),
		Attempt:    active,
		Target:     before.TargetID(),
		Closed:     closed,
		Reason:     reason,
	}, got)
}

func enqueueState(queue []State, seen map[string]struct{}, s State) []State {
	key := stateKey(s)
	if _, ok := seen[key]; ok {
		return queue
	}
	seen[key] = struct{}{}
	return append(queue, s)
}

func stateKey(s State) string {
	return fmt.Sprintf("%d|%d|%t|%d|%d|%t|%v",
		s.obligation, s.target, s.sealed, s.resolution, s.active, s.hasActive, s.used)
}
