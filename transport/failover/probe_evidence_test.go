package failover

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// h2 故障前发起、恢复后才回来的旧探针不能把故障前样本写成恢复后的新证据，也不能
// 借此启动 repair trial；恢复后的强制复核由新证据代的探针完成。
func TestTrajectoryProbeCannotCrossH2FailureRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.advertise()

		tr.advance(5 * time.Second)
		oldProbe := tr.expectProbe()
		before, _, _ := tr.snapshot()
		require.Equal(t, before.probeEvidence, oldProbe.task.launch.evidence)

		tr.ctl.reportH2Failure(routeStamp{h2Gen: before.h2DownGen}, errors.New("real stream failed h2"))
		synctest.Wait()
		down, _, _ := tr.snapshot()
		require.True(t, down.h2Down)
		require.False(t, down.probeInFlight, "h2 failure must release the old probe slot")
		require.Zero(t, down.probeTaskID)
		require.Greater(t, down.probeEvidence, before.probeEvidence)
		require.Positive(t, tr.runner.canceledTasks.Load(), "the in-flight probe must be canceled on h2 failure")

		tr.advance(10 * time.Second)
		live := tr.expectLiveness()
		require.Equal(t, livenessH2, live.task.kind)
		tr.finishLiveness(live, livenessResult{ok: true})

		idle := tr.expectCutover()
		close(idle.release)
		synctest.Wait()
		recovered, _, _ := tr.snapshot()
		require.False(t, recovered.h2Down)
		require.Equal(t, upgradeOff, recovered.upgrade)
		require.True(t, recovered.healProbePending)
		require.True(t, recovered.quality.h2.probe.at.IsZero(), "recovery must clear old h2 evidence")
		require.Greater(t, recovered.probeEvidence, down.probeEvidence)

		// 即使旧任务结果在恢复后才到达，也只能被丢弃，不能刷新 h2 失败样本或进入 trial。
		tr.ctl.sendWithEnv(probeFinished{
			taskID: oldProbe.task.id,
			round:  oldProbe.task.round,
			launch: oldProbe.task.launch,
			result: probeResult{
				h2: outcomeFailed(),
				h3: outcomeOK(400<<10, 80*time.Millisecond),
			},
		}, tr.ctl.observeFull(tr.clock.Now()))
		synctest.Wait()
		after, _, _ := tr.snapshot()
		require.Equal(t, upgradeOff, after.upgrade)
		require.Equal(t, recovered.quality, after.quality, "stale failure must not rewrite quality evidence")
		require.True(t, after.healProbePending, "recovery's forced recheck must remain pending")
		require.True(t, after.nextProbeAt.IsZero())

		tr.advance(5 * time.Second)
		fresh := tr.expectProbe()
		require.NotEqual(t, oldProbe.task.id, fresh.task.id)
		require.Equal(t, after.probeEvidence, fresh.task.launch.evidence)
		require.True(t, fresh.task.bypassIdle, "the forced recheck must bypass the idle gate")
	})
}

// 任务 ID 仍匹配但证据代已失效时，只归还探针占位，不写质量样本、不改变相位或排期。
func TestTrajectoryProbeEvidenceMismatchOnlyClearsInflight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.advertise()
		now := tr.clock.Now()
		tr.ctl.updateState(func(s *state) {
			s.probeInFlight = true
			s.probeTaskID = 77
			s.probeEvidence = 5
			s.quality.h2.recordProbeSuccess(now, 1, 60*time.Millisecond, 1<<20)
			s.nextProbeAt = now.Add(time.Minute)
		})
		before, _, _ := tr.snapshot()

		tr.ctl.sendWithEnv(probeFinished{
			taskID: 77,
			round:  2,
			launch: probeRoundLaunch{phase: upgradeOff, evidence: 4},
			result: probeResult{
				h2: outcomeFailed(),
				h3: outcomeOK(400<<10, 80*time.Millisecond),
			},
		}, tr.ctl.observeFull(now))
		synctest.Wait()

		after, _, _ := tr.snapshot()
		require.False(t, after.probeInFlight)
		require.Zero(t, after.probeTaskID)
		require.Equal(t, before.upgrade, after.upgrade)
		require.Equal(t, before.quality, after.quality)
		require.True(t, after.nextProbeAt.Equal(before.nextProbeAt), "a stale result must not rewrite probe scheduling")
	})
}
