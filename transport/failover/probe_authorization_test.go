package failover

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/require"
)

var (
	authSlowH2 = outcomeOK(20<<10, 60*time.Millisecond)
	authGoodH3 = outcomeOK(400<<10, 80*time.Millisecond)
)

// 旧 trial 探针被回退吊销后，在新 off 探针仍在飞时到达的迟到/伪造/重复结果只能被丢弃：
// 不写质量、不排期、不锁存能力，也不能清掉或覆盖新授权。
func TestTrajectoryStaleTrialProbeCannotTouchNewOffProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.advertise()

		tr.advance(5 * time.Second)
		startup := tr.expectProbe()
		require.Equal(t, probeSourceStartup, startup.task.source)
		require.Equal(t, probeRoundPeriodic, startup.task.mode)
		tr.finishProbe(startup, authSlowH2, authGoodH3)
		st, _, _ := tr.snapshot()
		require.Equal(t, upgradeTrial, st.upgrade)

		tr.runner.ignoreCancel.Store(true)
		tr.advance(15 * time.Second)
		old := tr.expectProbe()
		require.Equal(t, probeSourceTrialConfirm, old.task.source)
		require.Equal(t, probeRoundTrial, old.task.mode)
		require.True(t, old.task.bypassIdle)
		require.Equal(t, upgradeTrial, old.task.launch.phase)
		oldEpoch := old.task.launch.epoch

		// trial 2 分钟超时回退：旧 trial 探针被吊销，但旧 runner 仍挂起（不响应取消）。
		tr.advance(105 * time.Second)
		st, _, _ = tr.snapshot()
		require.Equal(t, upgradeOff, st.upgrade)
		require.False(t, st.probeInFlight)
		require.Nil(t, st.probeGrant)
		require.Zero(t, st.probeTaskID)
		require.Equal(t, oldEpoch+1, st.upgradeEpoch, "trial timeout must advance the upgrade epoch once")
		require.True(t, st.retryProbePending)
		require.True(t, st.nextProbeAt.Equal(st.cooldownUntil))
		require.EqualValues(t, 1, tr.runner.activeProbes.Load(), "the old trial runner must still be hanging")

		// 冷却结束后的 off 重试探针在旧任务仍挂起时正常发起。
		tr.runner.ignoreCancel.Store(false)
		tr.advance(config.H3UpgradeCooldown)
		fresh := tr.expectProbe()
		require.NotEqual(t, old.task.id, fresh.task.id)
		require.NotEqual(t, old.task.grant, fresh.task.grant)
		require.Equal(t, probeSourceRetry, fresh.task.source)
		require.Equal(t, probeRoundPeriodic, fresh.task.mode)
		require.Equal(t, upgradeOff, fresh.task.launch.phase)
		require.True(t, fresh.task.bypassIdle)
		require.EqualValues(t, 2, tr.runner.activeProbes.Load(), "new off probe must launch while the old runner is still hanging")
		baseline, _, _ := tr.snapshot()
		require.NotNil(t, baseline.probeGrant)
		require.Equal(t, fresh.task, baseline.probeGrant.task)

		poisons := []probeResult{
			{h2: authSlowH2, h3: authGoodH3},
			{h2: outcomeFailed(), h3: outcomeFailed()},
			{h3Err: errors.New("udp blocked")},
			{skipped: true},
			{aborted: true},
			{h2: probeOutcome{status: probeRateLimited}, h3: probeOutcome{status: probeRateLimited}},
		}
		for i, res := range poisons {
			tr.ctl.sendWithEnv(probeFinished{task: old.task, result: res}, tr.ctl.observeFull(tr.clock.Now()))
			synctest.Wait()
			after, _, _ := tr.snapshot()
			require.Equal(t, baseline, after, "stale result %d must not change any state", i)
			require.NotNil(t, after.probeGrant, "stale result must not clear the new active grant")
			require.Equal(t, fresh.task, after.probeGrant.task, "stale result must not overwrite the new active grant")
			require.False(t, after.h3Unsupported)
			require.False(t, after.pathDown)
		}

		// 旧 runner 最终返回真实结果：事件仍按旧授权身份被拒。
		tr.finishProbe(old, authSlowH2, authGoodH3)
		afterLate, _, _ := tr.snapshot()
		require.Equal(t, baseline, afterLate, "late old runner result must not change any state")
		require.NotNil(t, afterLate.probeGrant)
		require.Equal(t, fresh.task, afterLate.probeGrant.task, "late old runner result must not touch the new active probe")
		require.False(t, afterLate.h3Unsupported)

		// 新授权自己的结果可以正常完成并生效。
		tr.finishProbe(fresh, outcomeOK(300<<10, 50*time.Millisecond), outcomeOK(500<<10, 60*time.Millisecond))
		final, _, _ := tr.snapshot()
		require.False(t, final.probeInFlight)
		require.Nil(t, final.probeGrant)
		require.Zero(t, final.probeTaskID)
		require.Equal(t, fresh.task.round, final.quality.h2.probe.round)
		require.Equal(t, fresh.task.round, final.quality.h3.probe.round)
	})
}

// off 周期探针在飞行中进入 trial：旧任务按启动快照的 periodic/off 事实运行但被吊销；
// 新 trial 探针在旧任务仍挂起时独立发起并确认升级，旧结果不能成为 trial 确认依据。
func TestTrajectoryOffProbeFrozenFactsRevokedByTrial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.advertise()
		now := tr.clock.Now()
		epoch := tr.ctl.stateSnapshot().upgradeEpoch
		evidence := tr.ctl.stateSnapshot().probeEvidence
		tr.ctl.updateState(func(s *state) {
			s.cooldownUntil = now.Add(10 * time.Second)
			s.startupProbePending = false
			s.nextProbeAt = time.Time{}
		})
		tr.ctl.injectProbeAt(now, outcomeOK(1<<20, 60*time.Millisecond), outcomeOK(2<<20, 60*time.Millisecond), false,
			probeRoundLaunch{phase: upgradeOff, epoch: epoch, evidence: evidence})
		require.Equal(t, upgradeOff, tr.ctl.stateSnapshot().upgrade, "cooldown must keep the phase off at t0")

		tr.runner.ignoreCancel.Store(true)
		tr.advance(5 * time.Second)
		old := tr.expectProbe()
		require.Equal(t, probeRoundPeriodic, old.task.mode, "off probe must freeze periodic measurement mode")
		require.Equal(t, probeSourcePeriodic, old.task.source)
		require.False(t, old.task.bypassIdle, "off periodic probe keeps its non-bypass idle fact")
		require.Equal(t, upgradeOff, old.task.launch.phase)
		offEpoch := old.task.launch.epoch

		// cooldown 结束后同一策略 tick 进入 trial，旧 off 探针被吊销。
		tr.advance(5 * time.Second)
		st, _, _ := tr.snapshot()
		require.Equal(t, upgradeTrial, st.upgrade)
		require.Equal(t, offEpoch+1, st.upgradeEpoch)
		require.Nil(t, st.probeGrant)
		require.False(t, st.probeInFlight)
		require.Zero(t, st.probeTaskID)
		require.EqualValues(t, 1, tr.runner.activeProbes.Load(), "the revoked off runner must still be hanging")

		// 新 trial 探针按 trial 节拍发起：旧任务仍不返回也能启动。
		tr.runner.ignoreCancel.Store(false)
		tr.advance(tr.ctl.trialProbeInterval)
		fresh := tr.expectProbe()
		require.NotEqual(t, old.task.id, fresh.task.id)
		require.NotEqual(t, old.task.grant, fresh.task.grant)
		require.Equal(t, probeRoundTrial, fresh.task.mode, "trial probe must freeze trial measurement mode")
		require.True(t, fresh.task.bypassIdle, "trial probe must freeze its idle exemption")
		require.Equal(t, probeSourceTrialConfirm, fresh.task.source)
		require.Equal(t, upgradeTrial, fresh.task.launch.phase)
		require.Equal(t, offEpoch+1, fresh.task.launch.epoch)
		require.EqualValues(t, 2, tr.runner.activeProbes.Load(), "new trial probe must launch while the old off runner still hangs")
		baseline, _, _ := tr.snapshot()
		require.NotNil(t, baseline.probeGrant)
		require.Equal(t, fresh.task, baseline.probeGrant.task)

		// 旧 off 结果即使恰好满足修复型确认条件，也不能写质量或触发升级。
		tr.ctl.sendWithEnv(probeFinished{task: old.task, result: probeResult{h2: authSlowH2, h3: authGoodH3}},
			tr.ctl.observeFull(tr.clock.Now()))
		synctest.Wait()
		afterStale, _, _ := tr.snapshot()
		require.Equal(t, baseline, afterStale, "old off result must not be used as trial confirmation evidence")
		require.Equal(t, fresh.task, afterStale.probeGrant.task)
		tr.finishProbe(old, authSlowH2, authGoodH3)
		afterOldReturn, _, _ := tr.snapshot()
		require.Equal(t, baseline, afterOldReturn, "old runner returning must not change state")

		// 新 trial 探针自己的结果才确认升级。
		tr.finishProbe(fresh, authSlowH2, authGoodH3)
		final, _, _ := tr.snapshot()
		require.Equal(t, upgradeUpgraded, final.upgrade)
		require.Nil(t, final.probeGrant)
		require.False(t, final.probeInFlight)
	})
}

// 同一 tick 里 maybeLaunchProbe 刚排的 off 任务被 startTrial 吊销：launch effect 不得启动 runner，
// 新 trial 探针仍按 trial 节拍正常发起。
func TestTrajectoryQueuedOffProbeLaunchSkippedWhenSameTickStartsTrial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.advertise()
		now := tr.clock.Now()
		epoch := tr.ctl.stateSnapshot().upgradeEpoch
		evidence := tr.ctl.stateSnapshot().probeEvidence
		tr.ctl.updateState(func(s *state) {
			s.cooldownUntil = now.Add(time.Second)
			s.startupProbePending = false
			s.nextProbeAt = time.Time{}
		})
		tr.ctl.injectProbeAt(now, outcomeOK(1<<20, 60*time.Millisecond), outcomeOK(2<<20, 60*time.Millisecond), false,
			probeRoundLaunch{phase: upgradeOff, epoch: epoch, evidence: evidence})
		require.Equal(t, upgradeOff, tr.ctl.stateSnapshot().upgrade)
		startsBefore := tr.runner.probeStarts.Load()

		tr.advance(5 * time.Second)
		st, _, _ := tr.snapshot()
		require.Equal(t, upgradeTrial, st.upgrade)
		require.False(t, st.probeInFlight)
		require.Nil(t, st.probeGrant)
		require.Zero(t, st.probeTaskID)
		require.Equal(t, startsBefore, tr.runner.probeStarts.Load(), "revoked queued off launch must never start the runner")
		tr.expectNoProbe()
		require.True(t, st.nextProbeAt.Equal(now.Add(5*time.Second).Add(tr.ctl.trialProbeInterval)))
		require.Equal(t, epoch+1, st.upgradeEpoch)

		tr.advance(tr.ctl.trialProbeInterval)
		fresh := tr.expectProbe()
		require.Equal(t, probeRoundTrial, fresh.task.mode)
		require.True(t, fresh.task.bypassIdle)
		require.Equal(t, probeSourceTrialConfirm, fresh.task.source)
		require.Equal(t, upgradeTrial, fresh.task.launch.phase)
		tr.finishProbe(fresh, authSlowH2, authGoodH3)
		final, _, _ := tr.snapshot()
		require.Equal(t, upgradeUpgraded, final.upgrade)
	})
}

// 已经启动的 off 探针在 trial 开始时被取消，结果被拒；即使它不响应取消，新 trial 探针也照常发起。
func TestTrajectoryStartTrialCancelsStartedOffProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.advertise()
		now := tr.clock.Now()
		epoch := tr.ctl.stateSnapshot().upgradeEpoch
		evidence := tr.ctl.stateSnapshot().probeEvidence
		tr.ctl.updateState(func(s *state) {
			s.cooldownUntil = now.Add(10 * time.Second)
			s.startupProbePending = false
			s.nextProbeAt = time.Time{}
		})
		tr.ctl.injectProbeAt(now, outcomeOK(1<<20, 60*time.Millisecond), outcomeOK(2<<20, 60*time.Millisecond), false,
			probeRoundLaunch{phase: upgradeOff, epoch: epoch, evidence: evidence})

		tr.advance(5 * time.Second)
		old := tr.expectProbe()
		tr.advance(5 * time.Second)
		synctest.Wait()
		st, _, _ := tr.snapshot()
		require.Equal(t, upgradeTrial, st.upgrade)
		require.Nil(t, st.probeGrant)
		require.False(t, st.probeInFlight)
		require.Positive(t, tr.runner.canceledTasks.Load(), "startTrial must cancel the started off probe ctx")
		require.Zero(t, tr.runner.activeProbes.Load(), "the canceled off runner must exit")

		tr.advance(tr.ctl.trialProbeInterval)
		fresh := tr.expectProbe()
		require.NotEqual(t, old.task.id, fresh.task.id)
		require.NotEqual(t, old.task.grant, fresh.task.grant)
		require.Equal(t, probeRoundTrial, fresh.task.mode)
		require.True(t, fresh.task.bypassIdle)
		require.Equal(t, probeSourceTrialConfirm, fresh.task.source)
		tr.finishProbe(fresh, authSlowH2, authGoodH3)
		final, _, _ := tr.snapshot()
		require.Equal(t, upgradeUpgraded, final.upgrade)
	})
}

// 相同相位的普通排期字段调整不构成授权迁移：不得吊销当前 active 探针或丢弃它的结果。
func TestTrajectoryScheduleChangeKeepsActiveProbeAuthorization(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.advertise()
		tr.advance(5 * time.Second)
		call := tr.expectProbe()
		before, _, _ := tr.snapshot()
		require.NotNil(t, before.probeGrant)
		require.Equal(t, call.task, before.probeGrant.task)

		tr.ctl.updateState(func(s *state) {
			s.nextProbeAt = s.nextProbeAt.Add(time.Hour)
			s.probeBackoffUntil = s.probeBackoffUntil.Add(30 * time.Minute)
		})
		synctest.Wait()
		require.Zero(t, tr.runner.canceledTasks.Load(), "same-phase schedule change must not cancel the active probe")
		mid, _, _ := tr.snapshot()
		require.NotNil(t, mid.probeGrant)
		require.Equal(t, call.task, mid.probeGrant.task)
		require.True(t, mid.probeInFlight)

		tr.finishProbe(call, authSlowH2, authGoodH3)
		final, _, _ := tr.snapshot()
		require.False(t, final.probeInFlight)
		require.Nil(t, final.probeGrant)
		require.Equal(t, call.task.round, final.quality.h2.probe.round, "the still-authorized result must be accepted")
		require.Equal(t, call.task.round, final.quality.h3.probe.round)
	})
}

// 同一 tick 里 maybeLaunchProbe 刚排的 trial 探针被 trial 超时回退吊销：不得启动 runner，
// 冷却结束时新的 off 重试探针按自己的来源/模式正常发起。
func TestTrajectoryQueuedTrialProbeLaunchSkippedWhenSameTickReverts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.advertise()
		tr.advance(5 * time.Second)
		startup := tr.expectProbe()
		tr.finishProbe(startup, authSlowH2, authGoodH3)
		st, _, _ := tr.snapshot()
		require.Equal(t, upgradeTrial, st.upgrade)
		trialStart := st.trial.startedAt
		timeoutAt := trialStart.Add(config.H3UpgradeTrialTimeout)
		tr.ctl.updateState(func(s *state) { s.nextProbeAt = timeoutAt })
		startsBefore := tr.runner.probeStarts.Load()

		tr.advance(config.H3UpgradeTrialTimeout)
		st, _, _ = tr.snapshot()
		require.Equal(t, upgradeOff, st.upgrade)
		require.False(t, st.probeInFlight)
		require.Nil(t, st.probeGrant)
		require.Zero(t, st.probeTaskID)
		require.Equal(t, startsBefore, tr.runner.probeStarts.Load(), "revoked queued trial launch must never start the runner")
		tr.expectNoProbe()
		require.True(t, st.retryProbePending)
		require.True(t, st.nextProbeAt.Equal(timeoutAt.Add(config.H3UpgradeCooldown)))

		tr.advance(config.H3UpgradeCooldown)
		retry := tr.expectProbe()
		require.Equal(t, probeSourceRetry, retry.task.source)
		require.Equal(t, probeRoundPeriodic, retry.task.mode)
		require.Equal(t, upgradeOff, retry.task.launch.phase)
		require.True(t, retry.task.bypassIdle)
	})
}

// Route 在升级相位遇到 h3 不可用时回退 h2，同时吊销在飞 trial 探针；旧结果不能写回状态。
func TestTrajectoryRouteRevertRevokesActiveTrialProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.advertise()
		tr.advance(5 * time.Second)
		startup := tr.expectProbe()
		tr.finishProbe(startup, authSlowH2, authGoodH3)
		tr.advance(15 * time.Second)
		probe := tr.expectProbe()
		epoch := probe.task.launch.epoch
		require.Equal(t, probeRoundTrial, probe.task.mode)
		require.Equal(t, upgradeTrial, probe.task.launch.phase)

		tr.ctl.updateState(func(s *state) { s.h3CooldownUntil = tr.clock.Now().Add(time.Minute) })
		dec := tr.ctl.Route()
		require.Equal(t, routePrimary, dec.target)
		synctest.Wait()
		st, _, _ := tr.snapshot()
		require.Equal(t, upgradeOff, st.upgrade)
		require.Nil(t, st.probeGrant)
		require.False(t, st.probeInFlight)
		require.Zero(t, st.probeTaskID)
		require.Equal(t, epoch+1, st.upgradeEpoch)
		require.Positive(t, tr.runner.canceledTasks.Load(), "Route revert must cancel the active trial probe ctx")
		baseline, _, _ := tr.snapshot()

		tr.ctl.sendWithEnv(probeFinished{
			task:   probe.task,
			result: probeResult{h2: authSlowH2, h3: authGoodH3},
		}, tr.ctl.observeFull(tr.clock.Now()))
		synctest.Wait()
		after, _, _ := tr.snapshot()
		require.Equal(t, baseline, after, "late trial result after Route revert must be dropped")
	})
}

// abandonUpgrade（h3 开流失败/传输不可用）与 h3BecameUnavailable 都必须吊销在飞探针。
func TestTrajectoryAbandonAndH3UnavailableRevokeActiveTrialProbe(t *testing.T) {
	setup := func(t *testing.T) (*trajectory, probeCall) {
		t.Helper()
		tr := newTrajectory(t, nil)
		tr.advertise()
		tr.advance(5 * time.Second)
		startup := tr.expectProbe()
		tr.finishProbe(startup, authSlowH2, authGoodH3)
		tr.advance(15 * time.Second)
		probe := tr.expectProbe()
		require.Equal(t, upgradeTrial, probe.task.launch.phase)
		return tr, probe
	}

	t.Run("abandon", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tr, probe := setup(t)
			defer tr.ctl.close()
			epoch := probe.task.launch.epoch
			tr.ctl.abandonUpgrade(epoch, "h3 transport unavailable")
			synctest.Wait()
			st, _, _ := tr.snapshot()
			require.Equal(t, upgradeOff, st.upgrade)
			require.Nil(t, st.probeGrant)
			require.False(t, st.probeInFlight)
			require.Zero(t, st.probeTaskID)
			require.Equal(t, epoch+1, st.upgradeEpoch)
			require.Positive(t, tr.runner.canceledTasks.Load())
			baseline, _, _ := tr.snapshot()

			tr.ctl.sendWithEnv(probeFinished{
				task:   probe.task,
				result: probeResult{h2: outcomeFailed(), h3: outcomeFailed()},
			}, tr.ctl.observeFull(tr.clock.Now()))
			synctest.Wait()
			after, _, _ := tr.snapshot()
			require.Equal(t, baseline, after, "late trial result after abandon must be dropped")
		})
	})

	t.Run("h3 unavailable", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tr, probe := setup(t)
			defer tr.ctl.close()
			epoch := probe.task.launch.epoch
			tr.ctl.reportH3Unavailable(errors.New("udp blocked"))
			synctest.Wait()
			st, _, _ := tr.snapshot()
			require.True(t, st.h3Unsupported)
			require.Equal(t, upgradeTrial, st.upgrade, "h3BecameUnavailable itself does not revert the phase")
			require.Equal(t, epoch, st.upgradeEpoch, "h3BecameUnavailable must not advance the phase epoch")
			require.Nil(t, st.probeGrant)
			require.False(t, st.probeInFlight)
			require.Zero(t, st.probeTaskID)
			require.Positive(t, tr.runner.canceledTasks.Load())
			baseline, _, _ := tr.snapshot()

			tr.ctl.sendWithEnv(probeFinished{
				task:   probe.task,
				result: probeResult{h2: authSlowH2, h3: authGoodH3},
			}, tr.ctl.observeFull(tr.clock.Now()))
			synctest.Wait()
			after, _, _ := tr.snapshot()
			require.Equal(t, baseline, after, "late trial result after h3 unavailable must be dropped")

			// 下一次判定周期因 h3 能力不可用回退，只推进一次 phase epoch。
			tr.advance(5 * time.Second)
			reverted, _, _ := tr.snapshot()
			require.Equal(t, upgradeOff, reverted.upgrade)
			require.True(t, reverted.h3Unsupported)
			require.Equal(t, epoch+1, reverted.upgradeEpoch)
		})
	})
}

// promoteUpgrade 正常路径的探针结果已消费授权；若其它入口让 trial 晋升时仍留 active 探针，
// 也必须防御性吊销，旧结果不能写回 upgraded 质量证据。
func TestTrajectoryPromoteUpgradeRevokesDefensiveActiveProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newTrajectory(t, nil)
		defer tr.ctl.close()
		tr.advertise()
		tr.advance(5 * time.Second)
		startup := tr.expectProbe()
		tr.finishProbe(startup, authSlowH2, authGoodH3)
		tr.advance(15 * time.Second)
		probe := tr.expectProbe()
		require.Equal(t, probeRoundTrial, probe.task.mode)
		require.Equal(t, upgradeTrial, probe.task.launch.phase)

		now := tr.clock.Now()
		tr.ctl.updateState(func(s *state) {
			s.quality.h2.recordProbeSuccess(now, 3, 60*time.Millisecond, 20<<10)
			s.quality.h3.recordProbeSuccess(now, 3, 80*time.Millisecond, 400<<10)
		})
		tr.advance(5 * time.Second)
		synctest.Wait()
		st, _, _ := tr.snapshot()
		require.Equal(t, upgradeUpgraded, st.upgrade)
		require.Nil(t, st.probeGrant)
		require.False(t, st.probeInFlight)
		require.Zero(t, st.probeTaskID)
		require.Positive(t, tr.runner.canceledTasks.Load(), "promote must defensively cancel the leftover active probe")
		require.Equal(t, uint64(3), st.quality.h3.probe.round)
		baseline, _, _ := tr.snapshot()

		tr.ctl.sendWithEnv(probeFinished{
			task:   probe.task,
			result: probeResult{h2: outcomeFailed(), h3: outcomeFailed()},
		}, tr.ctl.observeFull(tr.clock.Now()))
		synctest.Wait()
		after, _, _ := tr.snapshot()
		require.Equal(t, baseline, after, "stale trial result must not write upgraded quality or phase")
	})
}

// RunProbe 的测量模式与空闲豁免只来自启动快照：即使 controller 当前相位不同，也不中途改模式；
// 仍尊重取消/关闭与实时空闲统计。
func TestRunProbeUsesFrozenTaskFactsOnly(t *testing.T) {
	primary := &fakeTransport{}
	secondary := &fakeTransport{}
	tr := &Transport{
		cfg: Config{
			Primary: primary,
			BuildSecondary: func() (transport.Transport, error) {
				return secondary, nil
			},
		},
		done: make(chan struct{}),
	}
	ctl := newController(controllerConfig{
		probeEndpoint:     "/v3/probe",
		probeToken:        "token",
		canBuildSecondary: true,
	}, newFakeClock(time.Now()), nil, time.Hour)
	defer ctl.cancel()

	var seenModes []probeRoundMode
	runner := &autoRunner{
		t: tr,
		c: ctl,
		probeFn: func(ctx context.Context, _ transport.Transport) probeOutcome {
			mode, ok := ctx.Value(probeRoundModeKey{}).(probeRoundMode)
			if !ok {
				mode = probeRoundMode(255)
			}
			seenModes = append(seenModes, mode)
			return probeOutcome{status: probeOK, rtt: 50 * time.Millisecond, bps: 300 << 10}
		},
		probeSpeed: func() (int64, int64) { return 0, 0 },
	}
	tr.runner = runner
	busy := false
	runner.probeSpeed = func() (int64, int64) {
		if busy {
			return config.H3UpgradeIdleMaxUploadBPS + 1, 0
		}
		return 0, 0
	}
	setPhase := func(phase upgradePhase) {
		ctl.mu.Lock()
		ctl.st.upgrade = phase
		ctl.mu.Unlock()
	}
	task := func(mode probeRoundMode, bypassIdle bool) probeTask {
		return probeTask{round: 2, mode: mode, bypassIdle: bypassIdle}
	}

	// 实时相位是 trial 且繁忙：periodic/非豁免任务必须按快照被空闲门控拦下，
	// 不能因为实时相位是 trial 就获得豁免或改成 trial 模式。
	setPhase(upgradeTrial)
	busy = true
	res := runner.RunProbe(context.Background(), task(probeRoundPeriodic, false))
	require.True(t, res.skipped, "periodic task with frozen bypassIdle=false must respect live idle stats even if live phase is trial")
	require.Empty(t, seenModes, "idle-gated probe must not call probeFn")

	// 实时相位是 off 且繁忙：trial 模式 + 冻结豁免的任务必须照常运行并传入 trial 模式。
	setPhase(upgradeOff)
	res = runner.RunProbe(context.Background(), task(probeRoundTrial, true))
	require.False(t, res.skipped)
	require.Equal(t, []probeRoundMode{probeRoundTrial, probeRoundTrial}, seenModes)
	require.Equal(t, probeOK, res.h2.status)
	require.Equal(t, probeOK, res.h3.status)

	// 实时相位是 trial，但任务启动事实是 periodic 且不豁免：繁忙时必须被拦下。
	seenModes = nil
	setPhase(upgradeTrial)
	res = runner.RunProbe(context.Background(), task(probeRoundPeriodic, false))
	require.True(t, res.skipped, "task's frozen periodic mode and bypassIdle=false must not be overridden by live trial phase")
	require.Empty(t, seenModes)

	// 同一 periodic 任务在不繁忙时按 periodic 模式运行。
	busy = false
	res = runner.RunProbe(context.Background(), task(probeRoundPeriodic, false))
	require.False(t, res.skipped)
	require.Equal(t, []probeRoundMode{probeRoundPeriodic, probeRoundPeriodic}, seenModes)

	// 控制器 ctx 关闭：RunProbe 仍按 aborted 处理。
	ctl.cancel()
	res = runner.RunProbe(context.Background(), task(probeRoundTrial, true))
	require.True(t, res.aborted)
}
