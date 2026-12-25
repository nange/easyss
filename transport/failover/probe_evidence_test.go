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

		tr.ctl.reportH2Failure(tr.ctl.currentRouteStamp(), errors.New("real stream failed h2"))
		synctest.Wait()
		down, _, _ := tr.snapshot()
		require.True(t, down.h2Down)
		require.False(t, down.probeInFlight, "h2 failure must release the old probe slot")
		require.Zero(t, down.probeTaskID)
		require.Nil(t, down.probeGrant, "h2 failure must revoke the active probe grant")
		require.Greater(t, down.probeEvidence, before.probeEvidence)
		require.Equal(t, before.probeEvidence+1, down.probeEvidence, "h2 failure must advance evidence exactly once")
		require.Equal(t, before.upgradeEpoch+1, down.upgradeEpoch, "h2 failure must advance the phase epoch exactly once")
		require.Positive(t, tr.runner.canceledTasks.Load(), "the in-flight probe must be canceled on h2 failure")

		tr.advance(10 * time.Second)
		live := tr.expectLiveness()
		require.Equal(t, livenessH2, live.task.kind)
		tr.finishLiveness(live, livenessResult{ok: true})

		idle := tr.expectIdle()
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
			task: oldProbe.task,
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

// 身份（任务 ID + 授权代）匹配后先消费这一份授权；快照或当前代次核对失败只丢弃它，
// 不写质量样本、不改相位或排期，后续重放同一结果也不会再匹配。
func TestTrajectoryProbeSnapshotOrEpochMismatchDropsConsumedGrant(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(s *state)
		event  func(task probeTask) probeFinished
	}{
		{
			name: "snapshot mismatch",
			event: func(task probeTask) probeFinished {
				forged := task
				forged.launch.evidence = 4
				return probeFinished{task: forged, result: probeResult{
					h2: outcomeFailed(),
					h3: outcomeOK(400<<10, 80*time.Millisecond),
				}}
			},
		},
		{
			name:   "phase changed",
			mutate: func(s *state) { s.upgrade = upgradeUpgraded },
			event: func(task probeTask) probeFinished {
				return probeFinished{task: task, result: probeResult{
					h2: outcomeOK(1<<20, 60*time.Millisecond),
					h3: outcomeOK(2<<20, 60*time.Millisecond),
				}}
			},
		},
		{
			name:   "epoch changed",
			mutate: func(s *state) { s.upgradeEpoch++ },
			event: func(task probeTask) probeFinished {
				return probeFinished{task: task, result: probeResult{
					h2: outcomeOK(1<<20, 60*time.Millisecond),
					h3: outcomeOK(2<<20, 60*time.Millisecond),
				}}
			},
		},
		{
			name:   "evidence changed",
			mutate: func(s *state) { s.probeEvidence++ },
			event: func(task probeTask) probeFinished {
				return probeFinished{task: task, result: probeResult{
					h2: outcomeFailed(),
					h3: outcomeOK(400<<10, 80*time.Millisecond),
				}}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tr := newTrajectory(t, nil)
				defer tr.ctl.close()
				tr.advertise()
				now := tr.clock.Now()
				tr.ctl.updateState(func(s *state) {
					s.probeEvidence = 5
					s.quality.h2.recordProbeSuccess(now, 1, 60*time.Millisecond, 1<<20)
					s.nextProbeAt = now.Add(time.Minute)
					s.startupProbePending = false
				})
				task := tr.ctl.installProbe(2, false, false,
					probeRoundLaunch{phase: upgradeOff, epoch: tr.ctl.stateSnapshot().upgradeEpoch, evidence: 5})
				tr.ctl.updateState(func(s *state) {
					if tc.mutate != nil {
						tc.mutate(s)
					}
				})
				before, _, _ := tr.snapshot()
				ev := tc.event(task)
				tr.ctl.sendWithEnv(ev, tr.ctl.observeFull(now))
				synctest.Wait()

				after, _, _ := tr.snapshot()
				require.Nil(t, after.probeGrant, "the matched grant must be consumed even when dropped")
				require.False(t, after.probeInFlight)
				require.Zero(t, after.probeTaskID)
				require.Equal(t, before.upgrade, after.upgrade)
				require.Equal(t, before.quality, after.quality)
				require.Equal(t, before.upgradeEpoch, after.upgradeEpoch)
				require.Equal(t, before.probeEvidence, after.probeEvidence)
				require.True(t, after.nextProbeAt.Equal(before.nextProbeAt), "a dropped result must not rewrite probe scheduling")

				// 同一份已消费授权不能被重放。
				tr.ctl.sendWithEnv(ev, tr.ctl.observeFull(now))
				synctest.Wait()
				replayed, _, _ := tr.snapshot()
				require.Equal(t, after, replayed)
			})
		})
	}
}
