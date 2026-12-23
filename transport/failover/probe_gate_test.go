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
	h.startUpgraded(t, base)
	tr := h.tr
	reset := func() {
		tr.stateMu.Lock()
		defer tr.stateMu.Unlock()
		tr.probeInFlight = false
		tr.probeUrgentPending = false
		tr.healProbePending = false
		tr.nextProbeAt = time.Time{}
		tr.probeBackoffUntil = time.Time{}
		tr.probeUrgentBackoffUntil = time.Time{}
		tr.h3ProbeCooldownUntil.Store(0)
		tr.probeUnsupportedUntil.Store(0)
		tr.h3CooldownUntil.Store(0)
	}
	t.Cleanup(reset)

	// 周期排期与限流退避取较晚者。
	reset()
	tr.stateMu.Lock()
	tr.nextProbeAt = base.Add(10 * time.Minute)
	tr.probeBackoffUntil = base.Add(20 * time.Minute)
	gate := tr.probeLaunchGateLocked(base, false)
	schedule := tr.probeScheduleAtLocked(base)
	tr.stateMu.Unlock()
	require.False(t, gate.ready || !gate.retryAt.Equal(base.Add(20*time.Minute)), "periodic gate = %+v, want retryAt at the later backoff", gate)
	require.True(t, schedule.Equal(gate.retryAt), "periodic schedule = %v, want gate retryAt %v", schedule, gate.retryAt)

	// 待办 urgent 让周期探针让位；排期改看 urgent 短退避，不被很远的周期排期遮住。
	reset()
	tr.stateMu.Lock()
	tr.probeUrgentPending = true
	tr.nextProbeAt = base.Add(time.Hour)
	tr.probeBackoffUntil = base.Add(30 * time.Minute)
	tr.probeUrgentBackoffUntil = base.Add(2 * time.Minute)
	periodicGate := tr.probeLaunchGateLocked(base, false)
	urgentGate := tr.probeLaunchGateLocked(base, true)
	schedule = tr.probeScheduleAtLocked(base)
	tr.stateMu.Unlock()
	require.False(t, periodicGate.ready || !periodicGate.retryAt.IsZero(), "periodic gate while urgent pending = %+v, want blocked without schedule", periodicGate)
	require.False(t, urgentGate.ready || !urgentGate.retryAt.Equal(base.Add(2*time.Minute)), "urgent gate = %+v, want retryAt at urgent backoff", urgentGate)
	require.True(t, schedule.Equal(urgentGate.retryAt), "schedule while urgent pending = %v, want %v", schedule, urgentGate.retryAt)

	// 冷却截止时间晚于内部排期时，两者都取冷却截止时间。
	reset()
	tr.stateMu.Lock()
	tr.nextProbeAt = base.Add(10 * time.Minute)
	tr.h3ProbeCooldownUntil.Store(base.Add(40 * time.Minute).UnixNano())
	gate = tr.probeLaunchGateLocked(base, false)
	schedule = tr.probeScheduleAtLocked(base)
	tr.stateMu.Unlock()
	require.False(t, gate.ready || !gate.retryAt.Equal(base.Add(40*time.Minute)), "cooldown gate = %+v, want retryAt at cooldown deadline", gate)
	require.True(t, schedule.Equal(gate.retryAt), "cooldown schedule = %v, want gate retryAt %v", schedule, gate.retryAt)

	// healForce 由恢复事件立即发起，nextProbeAt 再远也不能拖住它；排期视图同样不能再报未来时间。
	reset()
	tr.stateMu.Lock()
	tr.healProbePending = true
	tr.nextProbeAt = base.Add(time.Hour)
	gate = tr.probeLaunchGateLocked(base, false)
	schedule = tr.probeScheduleAtLocked(base)
	tr.stateMu.Unlock()
	require.False(t, !gate.ready || !gate.healForce || !gate.bypassIdle, "heal gate = %+v, want an immediate force probe", gate)
	require.True(t, schedule.IsZero(), "heal schedule = %v, want no future schedule because the probe is due now", schedule)

	// 事件/永久阻塞没有未来排期。
	reset()
	tr.stateMu.Lock()
	tr.nextProbeAt = base.Add(time.Hour)
	tr.stateMu.Unlock()
	tr.markH2Down(errors.New("h2 failed"))
	tr.stateMu.Lock()
	gate = tr.probeLaunchGateLocked(base, false)
	schedule = tr.probeScheduleAtLocked(base)
	tr.stateMu.Unlock()
	require.False(t, gate.ready || !gate.retryAt.IsZero() || !schedule.IsZero(), "h2Down gate = %+v schedule = %v, want blocked with no future schedule", gate, schedule)
}
