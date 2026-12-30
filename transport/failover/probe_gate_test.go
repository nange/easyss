package failover

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// 发起判定与对外排期必须来自同一个时间门禁：取较晚的退避/排期/冷却截止时间，
// 待办 urgent 则只看它自己的短退避，而 healForce 复核不等待周期排期。
func TestProbeGateAndScheduleShareDeadline(t *testing.T) {
	base := time.Now()
	h := newUpgradeHarness(t)
	h.prime(base)
	h.advertise()
	h.tr.ctl.updateState(func(s *state) {
		s.h3Seen = true
		s.startupProbePending = false
	})
	tr := h.tr
	reset := func() {
		tr.ctl.updateState(func(s *state) {
			s.probeInFlight = false
			s.probeUrgentPending = false
			s.healProbePending = false
			s.nextProbeAt = time.Time{}
			s.probeBackoffUntil = time.Time{}
			s.probeUrgentBackoffUntil = time.Time{}
			s.h3ProbeCooldownUntil = time.Time{}
			s.probeUnsupportedUntil = time.Time{}
			s.h3CooldownUntil = time.Time{}
		})
	}
	t.Cleanup(reset)

	check := func(now time.Time) (periodic, urgent probeLaunchGate, schedule time.Time) {
		st := tr.ctl.stateSnapshot()
		en := tr.ctl.observe(now)
		schedule, _ = probeScheduleOf(&st, tr.ctl, en, now)
		return probeLaunchGateOf(&st, tr.ctl, en, false),
			probeLaunchGateOf(&st, tr.ctl, en, true),
			schedule
	}

	// 周期排期与限流退避取较晚者。
	reset()
	tr.ctl.updateState(func(s *state) {
		s.nextProbeAt = base.Add(10 * time.Minute)
		s.probeBackoffUntil = base.Add(20 * time.Minute)
	})
	periodicGate, _, schedule := check(base)
	require.False(t, periodicGate.ready || !periodicGate.retryAt.Equal(base.Add(20*time.Minute)), "periodic gate = %+v, want retryAt at the later backoff", periodicGate)
	require.True(t, schedule.Equal(periodicGate.retryAt), "periodic schedule = %v, want gate retryAt %v", schedule, periodicGate.retryAt)

	// 待办 urgent 让周期探针让位；排期改看 urgent 短退避，不被很远的周期排期遮住。
	reset()
	tr.ctl.updateState(func(s *state) {
		s.probeUrgentPending = true
		s.nextProbeAt = base.Add(time.Hour)
		s.probeBackoffUntil = base.Add(30 * time.Minute)
		s.probeUrgentBackoffUntil = base.Add(2 * time.Minute)
	})
	periodicGate, urgentGate, schedule := check(base)
	require.False(t, periodicGate.ready || !periodicGate.retryAt.IsZero(), "periodic gate while urgent pending = %+v, want blocked without schedule", periodicGate)
	require.False(t, urgentGate.ready || !urgentGate.retryAt.Equal(base.Add(2*time.Minute)), "urgent gate = %+v, want retryAt at urgent backoff", urgentGate)
	require.True(t, schedule.Equal(urgentGate.retryAt), "schedule while urgent pending = %v, want %v", schedule, urgentGate.retryAt)

	// h3 探针冷却不能拖住 h2 的常态探测；off 周期只看 h2 自己的排期与退避。
	reset()
	tr.ctl.updateState(func(s *state) {
		s.nextProbeAt = base.Add(10 * time.Minute)
		s.h3ProbeCooldownUntil = base.Add(40 * time.Minute)
	})
	periodicGate, _, schedule = check(base)
	require.False(t, periodicGate.ready || !periodicGate.retryAt.Equal(base.Add(10*time.Minute)), "h2 periodic gate = %+v, want retryAt at h2 schedule", periodicGate)
	require.True(t, schedule.Equal(periodicGate.retryAt), "cooldown schedule = %v, want gate retryAt %v", schedule, periodicGate.retryAt)

	// healForce 由恢复事件立即发起，nextProbeAt 再远也不能拖住它；排期视图同样不能再报未来时间。
	reset()
	tr.ctl.updateState(func(s *state) {
		s.healProbePending = true
		s.nextProbeAt = base.Add(time.Hour)
	})
	periodicGate, _, schedule = check(base)
	require.False(t, !periodicGate.ready || !periodicGate.healForce || !periodicGate.bypassIdle, "heal gate = %+v, want an immediate force probe", periodicGate)
	require.True(t, schedule.IsZero(), "heal schedule = %v, want no future schedule because the probe is due now", schedule)

	// 事件/永久阻塞没有未来排期。
	reset()
	tr.ctl.updateState(func(s *state) { s.nextProbeAt = base.Add(time.Hour) })
	tr.ctl.markH2Down(errors.New("h2 failed"))
	periodicGate, _, schedule = check(base)
	require.False(t, periodicGate.ready || !periodicGate.retryAt.IsZero() || !schedule.IsZero(), "h2Down gate = %+v schedule = %v, want blocked with no future schedule", periodicGate, schedule)
}
