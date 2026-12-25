package failover

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/require"
)

type rescueStats struct {
	ok   int64
	fail int64
}

func rescueStatsNow() rescueStats {
	s := stats.Collect()
	return rescueStats{ok: s.H3RescueOK, fail: s.H3RescueFail}
}

func requireRescueStats(t *testing.T, before rescueStats, wantOK, wantFail int64) {
	t.Helper()
	after := rescueStatsNow()
	require.Equal(t, before.ok+wantOK, after.ok, "h3 rescue ok stats = %d, want %d", after.ok, before.ok+wantOK)
	require.Equal(t, before.fail+wantFail, after.fail, "h3 rescue fail stats = %d, want %d", after.fail, before.fail+wantFail)
}

func newRescueEpochTrajectory(t *testing.T) *trajectory {
	t.Helper()
	return newTrajectory(t, func(c *controller) {
		c.cfg.probeBackoff = []time.Duration{time.Hour}
	})
}

// downH2AndCaptureRescueStamp 通过真实 Route 取得 h2 判死前的旧戳与判死后救援流的旧戳。
func downH2AndCaptureRescueStamp(t *testing.T, tr *trajectory) routeStamp {
	t.Helper()
	initial := tr.ctl.Route()
	require.NoError(t, initial.err, "initial Route")
	require.Equal(t, routePrimary, initial.target, "initial target")
	tr.ctl.reportH2Failure(initial.stamp, errors.New("h2 failed"))
	synctest.Wait()
	dec := tr.ctl.Route()
	require.NoError(t, dec.err, "rescue Route")
	require.Equal(t, routeSecondary, dec.target, "rescue target")
	require.True(t, dec.rescue, "Route must be in h3 rescue mode")
	return dec.stamp
}

// armRescueCooldown 以当前代次的救援失败达到阈值，建立一档新冷却并推进救援代次。
func armRescueCooldown(t *testing.T, tr *trajectory) state {
	t.Helper()
	gen := tr.ctl.stateSnapshot().h2DownGen
	for range config.HTTP3RescueFailThreshold {
		tr.ctl.observeRescue(gen, false)
	}
	synctest.Wait()
	armed, _, _ := tr.snapshot()
	require.Equal(t, config.HTTP3RescueCooldownBase, armed.h3RescueBackoff, "first rescue cooldown backoff")
	require.Equal(t, 0, armed.h3Failures, "failure count after arming")
	require.True(t, h3CoolingDownAt(&armed, tr.clock.Now()), "armed cooldown must be active")
	return armed
}

// publishRescueRecovery 推进冷却到期并走完存活探测与清理，返回清空冷却后的状态。
func publishRescueRecovery(t *testing.T, tr *trajectory, armed state) state {
	t.Helper()
	tr.advance(armed.h3CooldownUntil.Sub(tr.clock.Now()))
	call := tr.expectLiveness()
	require.Equal(t, livenessH3, call.task.kind, "liveness task kind")
	require.Equal(t, armed.h3RescueEpoch, call.task.epoch, "liveness task epoch")
	tr.finishLiveness(call, livenessResult{ok: true})
	idle := tr.expectIdle()
	require.Equal(t, idleScope{secondary: true}, idle.scope, "h3 cleanup scope")
	require.Equal(t, armed.h3RescueEpoch, tr.ctl.stateSnapshot().cleaning[recoveryH3].h3RescueEpoch, "cleanup task epoch")
	close(idle.release)
	synctest.Wait()
	cleared, _, _ := tr.snapshot()
	require.Equal(t, armed.h3RescueEpoch+1, cleared.h3RescueEpoch, "cleanup publish must advance the rescue epoch once")
	require.Equal(t, armed.h2DownGen, cleared.h2DownGen, "rescue recovery must not advance h2DownGen")
	require.Zero(t, cleared.h3RescueBackoff, "backoff after rescue recovery")
	require.True(t, cleared.h3CooldownUntil.IsZero(), "cooldown after rescue recovery")
	require.False(t, cleared.recoveringH3, "recovering after rescue recovery")
	require.Nil(t, cleared.cleaning[recoveryH3], "cleanup after rescue recovery")
	return cleared
}

// clearedRescueEpochStamp 让一条恢复前打开的救援流迟到：冷却建立、清理发布都已推进救援代次，
// 但旧 h2DownGen 未变；返回的戳由真实 Route 在旧代次捕获。
func clearedRescueEpochStamp(t *testing.T, tr *trajectory) routeStamp {
	t.Helper()
	stale := downH2AndCaptureRescueStamp(t, tr)
	armed := armRescueCooldown(t, tr)
	cleared := publishRescueRecovery(t, tr, armed)
	require.Equal(t, cleared.h2DownGen, stale.h2Gen, "stale stamp must share h2DownGen and differ only by rescue epoch")
	require.Equal(t, cleared.h3RescueEpoch, armed.h3RescueEpoch+1, "cleared rescue epoch")
	return stale
}

func requireNoIdleCleanup(t *testing.T, tr *trajectory) {
	t.Helper()
	select {
	case call := <-tr.runner.idles:
		t.Fatalf("unexpected idle cleanup %+v", call.scope)
	default:
	}
}

// 旧冷却已由恢复清理发布清除并推进救援代次后，同 h2DownGen 的旧流迟到失败不能重新计数、
// arm 冷却或记 stat；恢复后按当前代次路由的新流结果仍正常生效。
func TestStaleRescueEpochFailureAfterCooldownClearedHasNoEffect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newRescueEpochTrajectory(t)
		defer tr.ctl.close()

		stale := clearedRescueEpochStamp(t, tr)
		cleared, _, _ := tr.snapshot()
		beforeStats := rescueStatsNow()
		for range config.HTTP3RescueFailThreshold + 1 {
			tr.ctl.reportRescue(stale, false)
		}
		synctest.Wait()
		after, _, _ := tr.snapshot()
		require.Equal(t, cleared, after, "stale-epoch rescue failures must not change any controller state")
		requireRescueStats(t, beforeStats, 0, 0)
		require.Zero(t, tr.runner.canceledTasks.Load(), "stale failures must not touch recovery tasks")
		requireNoIdleCleanup(t, tr)
		tr.expectNoLiveness()

		// 恢复发布后 Route 捕获的当前代次戳必须携带新的救援代次并被接受。
		fresh := tr.ctl.Route()
		require.NoError(t, fresh.err, "fresh rescue Route")
		require.Equal(t, routeSecondary, fresh.target, "fresh rescue target")
		require.True(t, fresh.rescue, "fresh Route must be in h3 rescue mode")
		tr.ctl.reportRescue(fresh.stamp, false)
		synctest.Wait()
		one, _, _ := tr.snapshot()
		require.Equal(t, 1, one.h3Failures, "current-epoch failure count")
		require.True(t, one.h3CooldownUntil.IsZero(), "one current failure must not arm the cooldown")
		require.Equal(t, cleared.h3RescueEpoch, one.h3RescueEpoch, "current failure must not advance the rescue epoch")
		requireRescueStats(t, beforeStats, 0, 1)

		// 已有 1 次当前失败时再插入旧失败：不得把它推到阈值。
		tr.ctl.reportRescue(stale, false)
		tr.ctl.reportRescue(stale, false)
		synctest.Wait()
		still, _, _ := tr.snapshot()
		require.Equal(t, one, still, "stale-epoch failure must not push the current failure count to the threshold")
		requireRescueStats(t, beforeStats, 0, 1)

		// 当前代次的新失败达到阈值：正常 arm 冷却并推进代次。
		second := tr.ctl.Route()
		require.NoError(t, second.err, "second fresh rescue Route")
		require.Equal(t, routeSecondary, second.target, "second fresh rescue target")
		tr.ctl.reportRescue(second.stamp, false)
		synctest.Wait()
		armed, _, _ := tr.snapshot()
		require.Equal(t, 0, armed.h3Failures, "failure count after current-epoch arm")
		require.Equal(t, config.HTTP3RescueCooldownBase, armed.h3RescueBackoff, "current-epoch armed backoff")
		require.Equal(t, cleared.h3RescueEpoch+1, armed.h3RescueEpoch, "current-epoch arm must advance the rescue epoch")
		require.True(t, h3CoolingDownAt(&armed, tr.clock.Now()), "current-epoch arm must set a future cooldown")
		requireRescueStats(t, beforeStats, 0, 2)

		// 当前代次的真实成功仍清除冷却并再推进一次代次。
		tr.ctl.observeRescue(armed.h2DownGen, true)
		synctest.Wait()
		reset, _, _ := tr.snapshot()
		require.Equal(t, 0, reset.h3Failures, "failure count after current-epoch success")
		require.Zero(t, reset.h3RescueBackoff, "backoff after current-epoch success")
		require.True(t, reset.h3CooldownUntil.IsZero(), "cooldown after current-epoch success")
		require.Equal(t, armed.h3RescueEpoch+1, reset.h3RescueEpoch, "current-epoch success must advance the rescue epoch")
		requireRescueStats(t, beforeStats, 1, 2)
	})
}

// 恢复清理清掉旧冷却并推进救援代次后，新代次里已有真实失败计数，旧流迟到成功不能改状态、
// 清零新失败、推进代次或记 stat；当前代次的失败/成功仍正常生效。
func TestStaleRescueEpochSuccessAfterCooldownClearedCannotResetNewFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newRescueEpochTrajectory(t)
		defer tr.ctl.close()

		stale := clearedRescueEpochStamp(t, tr)
		cleared, _, _ := tr.snapshot()
		fresh := tr.ctl.Route()
		require.NoError(t, fresh.err, "fresh rescue Route")
		require.Equal(t, routeSecondary, fresh.target, "fresh rescue target")
		require.True(t, fresh.rescue, "fresh Route must be in h3 rescue mode")
		tr.ctl.reportRescue(fresh.stamp, false)
		synctest.Wait()
		one, _, _ := tr.snapshot()
		require.Equal(t, 1, one.h3Failures, "new-epoch failure count")
		require.Equal(t, cleared.h3RescueEpoch, one.h3RescueEpoch, "new-epoch failure must not advance the rescue epoch")

		before := one
		beforeStats := rescueStatsNow()
		tr.ctl.reportRescue(stale, true)
		tr.ctl.reportRescue(stale, true)
		synctest.Wait()
		after, _, _ := tr.snapshot()
		require.Equal(t, before, after, "stale-epoch rescue success must not reset new failures or publish state")
		requireRescueStats(t, beforeStats, 0, 0)
		require.Zero(t, tr.runner.canceledTasks.Load(), "stale success must not cancel recovery tasks")
		requireNoIdleCleanup(t, tr)

		// 当前代次真实失败达到阈值并 arm 冷却。
		second := tr.ctl.Route()
		require.NoError(t, second.err, "second fresh rescue Route")
		require.Equal(t, routeSecondary, second.target, "second fresh rescue target")
		tr.ctl.reportRescue(second.stamp, false)
		synctest.Wait()
		armed, _, _ := tr.snapshot()
		require.Equal(t, 0, armed.h3Failures, "failure count after current-epoch arm")
		require.Equal(t, config.HTTP3RescueCooldownBase, armed.h3RescueBackoff, "current-epoch armed backoff")
		require.Equal(t, before.h3RescueEpoch+1, armed.h3RescueEpoch, "current-epoch arm must advance the rescue epoch")
		require.True(t, h3CoolingDownAt(&armed, tr.clock.Now()), "current-epoch arm must set a future cooldown")
		requireRescueStats(t, beforeStats, 0, 1)

		// 当前代次真实成功清除冷却。
		tr.ctl.observeRescue(armed.h2DownGen, true)
		synctest.Wait()
		reset, _, _ := tr.snapshot()
		require.Equal(t, 0, reset.h3Failures, "failure count after current-epoch success")
		require.Zero(t, reset.h3RescueBackoff, "backoff after current-epoch success")
		require.True(t, reset.h3CooldownUntil.IsZero(), "cooldown after current-epoch success")
		require.Equal(t, armed.h3RescueEpoch+1, reset.h3RescueEpoch, "current-epoch success must advance the rescue epoch")
		requireRescueStats(t, beforeStats, 1, 1)
	})
}

// 新冷却已建立并推进救援代次（当前代次已有 1 次失败）时，旧流迟到成功不能清冷却/退避/失败数，
// 也不能让冷却到期后的当前代次存活探测与清理发布失效。
func TestStaleRescueEpochSuccessCannotClearArmedCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newRescueEpochTrajectory(t)
		defer tr.ctl.close()

		stale := downH2AndCaptureRescueStamp(t, tr)
		armed := armRescueCooldown(t, tr)
		gen := armed.h2DownGen
		tr.ctl.observeRescue(gen, false)
		synctest.Wait()
		before, _, _ := tr.snapshot()
		require.Equal(t, 1, before.h3Failures, "current-epoch failure count before stale success")
		require.Equal(t, armed.h3RescueEpoch, before.h3RescueEpoch, "current-epoch failure must not advance the rescue epoch")
		require.Equal(t, armed.h3RescueBackoff, before.h3RescueBackoff, "current-epoch failure must not change backoff")
		require.Equal(t, armed.h3CooldownUntil, before.h3CooldownUntil, "current-epoch failure must not move the cooldown")
		beforeStats := rescueStatsNow()

		tr.ctl.reportRescue(stale, true)
		tr.ctl.reportRescue(stale, true)
		synctest.Wait()
		after, _, _ := tr.snapshot()
		require.Equal(t, before, after, "stale-epoch rescue success must not clear the new cooldown, backoff or failures")
		requireRescueStats(t, beforeStats, 0, 0)
		require.Zero(t, tr.runner.canceledTasks.Load(), "stale success must not cancel recovery tasks")
		requireNoIdleCleanup(t, tr)
		require.ErrorIs(t, tr.ctl.Route().err, errH2Unavailable, "new cooldown must keep blocking rescue routing")

		final := publishRescueRecovery(t, tr, armed)
		require.Equal(t, 0, final.h3Failures, "failures after current-epoch recovery")
		requireRescueStats(t, beforeStats, 0, 0)
	})
}

// 新冷却的存活探测在飞时，旧流迟到成功不能取消/替换当前存活任务或提前进入清理，也不能清零
// 当前代次的新失败；同 epoch 结果在恢复窗口仍按原语义计数，存活成功后清理发布正常完成。
func TestStaleRescueEpochSuccessDoesNotCancelInFlightRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newRescueEpochTrajectory(t)
		defer tr.ctl.close()

		stale := downH2AndCaptureRescueStamp(t, tr)
		armed := armRescueCooldown(t, tr)
		tr.advance(armed.h3CooldownUntil.Sub(tr.clock.Now()))
		call := tr.expectLiveness()
		require.Equal(t, livenessH3, call.task.kind, "liveness task kind")
		require.Equal(t, armed.h3RescueEpoch, call.task.epoch, "liveness task epoch")

		// 当前代次的新失败在恢复窗口内仍正常计数。
		tr.ctl.observeRescue(armed.h2DownGen, false)
		synctest.Wait()
		before, _, _ := tr.snapshot()
		require.True(t, before.recoveringH3, "liveness probe must be in flight")
		require.NotZero(t, before.h3RecoveryTaskID, "liveness task must be current")
		require.Equal(t, 1, before.h3Failures, "current-epoch failure count during recovery window")
		beforeStats := rescueStatsNow()

		tr.ctl.reportRescue(stale, true)
		tr.ctl.reportRescue(stale, true)
		synctest.Wait()
		after, _, _ := tr.snapshot()
		require.Equal(t, before, after, "stale-epoch success must not cancel the in-flight probe or start cleanup")
		requireRescueStats(t, beforeStats, 0, 0)
		require.Zero(t, tr.runner.canceledTasks.Load(), "stale success must not cancel the current liveness task")
		requireNoIdleCleanup(t, tr)

		tr.finishLiveness(call, livenessResult{ok: true})
		idle := tr.expectIdle()
		require.Equal(t, idleScope{secondary: true}, idle.scope, "h3 cleanup scope")
		close(idle.release)
		synctest.Wait()
		final, _, _ := tr.snapshot()
		require.Equal(t, armed.h3RescueEpoch+1, final.h3RescueEpoch, "cleanup publish must advance the rescue epoch once")
		require.Equal(t, 0, final.h3Failures, "failures after cleanup publish")
		require.Zero(t, final.h3RescueBackoff, "backoff after cleanup publish")
		require.True(t, final.h3CooldownUntil.IsZero(), "cooldown after cleanup publish")
		require.False(t, final.recoveringH3, "recovering after cleanup publish")
		requireRescueStats(t, beforeStats, 0, 0)
	})
}

// 新冷却刚建立（失败计数 0 或 1）时，旧失败不能累加计数、把冷却翻倍延长或推进代次；
// 当前代次失败仍正常从 1 计到阈值并 arm 下一档冷却。
func TestStaleRescueEpochFailureIgnoredDuringNewCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newRescueEpochTrajectory(t)
		defer tr.ctl.close()

		stale := downH2AndCaptureRescueStamp(t, tr)
		armed := armRescueCooldown(t, tr)
		gen := armed.h2DownGen
		beforeStats := rescueStatsNow()

		for range config.HTTP3RescueFailThreshold {
			tr.ctl.reportRescue(stale, false)
		}
		synctest.Wait()
		after, _, _ := tr.snapshot()
		require.Equal(t, armed, after, "stale-epoch rescue failures must not count or re-arm the new cooldown")
		requireRescueStats(t, beforeStats, 0, 0)

		tr.ctl.observeRescue(gen, false)
		synctest.Wait()
		one, _, _ := tr.snapshot()
		require.Equal(t, 1, one.h3Failures, "current-epoch failure count")
		require.Equal(t, armed.h3RescueEpoch, one.h3RescueEpoch, "current failure must not advance the rescue epoch")
		require.Equal(t, armed.h3RescueBackoff, one.h3RescueBackoff, "current failure must not change backoff")
		require.Equal(t, armed.h3CooldownUntil, one.h3CooldownUntil, "current failure must not move the cooldown")
		requireRescueStats(t, beforeStats, 0, 1)

		tr.ctl.reportRescue(stale, false)
		tr.ctl.reportRescue(stale, false)
		synctest.Wait()
		still, _, _ := tr.snapshot()
		require.Equal(t, one, still, "stale-epoch failure must not push the current failure count to the threshold")
		requireRescueStats(t, beforeStats, 0, 1)

		tr.ctl.observeRescue(gen, false)
		synctest.Wait()
		next, _, _ := tr.snapshot()
		require.Equal(t, 0, next.h3Failures, "failure count after next current-epoch arm")
		require.Equal(t, 2*config.HTTP3RescueCooldownBase, next.h3RescueBackoff, "next current-epoch cooldown must double")
		require.Equal(t, armed.h3RescueEpoch+1, next.h3RescueEpoch, "next current-epoch arm must advance the rescue epoch")
		require.True(t, next.h3CooldownUntil.Equal(tr.clock.Now().Add(next.h3RescueBackoff)), "next current-epoch cooldown deadline")
		requireRescueStats(t, beforeStats, 0, 2)
	})
}

// 新冷却的存活探测在飞（失败计数已到阈值并推进代次）时，旧失败不能累加计数、翻倍延长冷却
// 或推进代次令当前存活任务失效；存活成功仍进入清理并发布恢复。
func TestStaleRescueEpochFailureDoesNotInvalidateInFlightRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := newRescueEpochTrajectory(t)
		defer tr.ctl.close()

		stale := downH2AndCaptureRescueStamp(t, tr)
		armed := armRescueCooldown(t, tr)
		tr.advance(armed.h3CooldownUntil.Sub(tr.clock.Now()))
		call := tr.expectLiveness()
		require.Equal(t, livenessH3, call.task.kind, "liveness task kind")
		require.Equal(t, armed.h3RescueEpoch, call.task.epoch, "liveness task epoch")
		before, _, _ := tr.snapshot()
		require.True(t, before.recoveringH3, "liveness probe must be in flight")
		require.NotZero(t, before.h3RecoveryTaskID, "liveness task must be current")
		beforeStats := rescueStatsNow()

		for range config.HTTP3RescueFailThreshold + 1 {
			tr.ctl.reportRescue(stale, false)
		}
		synctest.Wait()
		after, _, _ := tr.snapshot()
		require.Equal(t, before, after, "stale-epoch failures must not extend the new cooldown or invalidate the in-flight liveness task")
		requireRescueStats(t, beforeStats, 0, 0)
		require.Zero(t, tr.runner.canceledTasks.Load(), "stale failures must not cancel or replace recovery tasks")
		requireNoIdleCleanup(t, tr)
		require.ErrorIs(t, tr.ctl.Route().err, errH2Unavailable, "rescue must stay unavailable while recovery is in flight")

		tr.finishLiveness(call, livenessResult{ok: true})
		idle := tr.expectIdle()
		require.Equal(t, idleScope{secondary: true}, idle.scope, "h3 cleanup scope")
		close(idle.release)
		synctest.Wait()
		final, _, _ := tr.snapshot()
		require.Equal(t, armed.h3RescueEpoch+1, final.h3RescueEpoch, "cleanup publish must advance the rescue epoch once")
		require.Zero(t, final.h3RescueBackoff, "backoff after cleanup publish")
		require.True(t, final.h3CooldownUntil.IsZero(), "cooldown after cleanup publish")
		require.False(t, final.recoveringH3, "recovering after cleanup publish")
		require.Nil(t, final.cleaning[recoveryH3], "cleanup after cleanup publish")
		requireRescueStats(t, beforeStats, 0, 0)
		dec := tr.ctl.Route()
		require.NoError(t, dec.err, "Route after rescue recovery")
		require.Equal(t, routeSecondary, dec.target, "target after rescue recovery")
		require.True(t, dec.rescue, "Route after rescue recovery must be in h3 rescue mode")
	})
}

// 真实回调接线：Route 在 openSecondary 时捕获的旧戳随 watchAttempt 的 AwaitResponse 结果一起
// 迟到，冷却清理推进救援代次后，旧失败/成功都不能改变状态；当前代次的新流结果仍正常生效。
func TestTransportRescueCallbacksCarryEpochSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		primary := &fakeTransport{openErr: errors.New("tcp blocked")}
		holdFail := make(chan struct{})
		holdOK := make(chan struct{})
		secondary := &fakeTransport{stream: &fakeStream{blockAwait: holdFail, awaitErr: context.DeadlineExceeded}}
		tr := newTestTransport(primary, secondary, nil)
		defer func() { _ = tr.Close() }()

		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.Error(t, err, "first h2 Open must surface the open error")

		// 冷却建立前打开三条旧救援流：两条会失败、一条会成功，都尚未上报首个结果。
		oldFail1, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "first stale rescue Open")
		oldFail2, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "second stale rescue Open")
		secondary.stream = &fakeStream{blockAwait: holdOK}
		oldOK, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "stale success rescue Open")

		// 当前代次的两条失败流达到阈值，arm 新冷却并推进救援代次。
		secondary.stream = &fakeStream{awaitErr: context.DeadlineExceeded}
		for range config.HTTP3RescueFailThreshold {
			stream, err := tr.Open(context.Background(), transport.OpenRequest{})
			require.NoError(t, err, "arming rescue Open")
			require.Error(t, stream.AwaitResponse(context.Background()), "arming rescue AwaitResponse")
		}
		armed := tr.ctl.stateSnapshot()
		require.Equal(t, config.HTTP3RescueCooldownBase, armed.h3RescueBackoff, "armed rescue backoff")
		require.True(t, h3CoolingDownAt(&armed, time.Now()), "armed rescue cooldown")
		require.Equal(t, uint64(1), armed.h3RescueEpoch, "armed rescue epoch")

		// 恢复清理发布清掉冷却，救援代次再推进一次；旧流仍未上报。
		tr.ctl.clearH3RescueState()
		cleared := tr.ctl.stateSnapshot()
		require.Equal(t, armed.h3RescueEpoch+1, cleared.h3RescueEpoch, "cleared rescue epoch")
		require.Zero(t, cleared.h3RescueBackoff, "cleared rescue backoff")
		require.True(t, cleared.h3CooldownUntil.IsZero(), "cleared rescue cooldown")
		require.Equal(t, armed.h2DownGen, cleared.h2DownGen, "clearing the cooldown must not advance h2DownGen")

		close(holdFail)
		for i, stream := range []transport.Attempt{oldFail1, oldFail2} {
			require.ErrorIs(t, stream.AwaitResponse(context.Background()), context.DeadlineExceeded, "stale failure AwaitResponse %d", i+1)
		}
		afterFails := tr.ctl.stateSnapshot()
		require.Equal(t, cleared, afterFails, "stale-epoch rescue callbacks must not re-count failures or re-arm the cooldown")

		close(holdOK)
		require.NoError(t, oldOK.AwaitResponse(context.Background()), "stale success AwaitResponse")
		afterSuccess := tr.ctl.stateSnapshot()
		require.Equal(t, cleared, afterSuccess, "stale-epoch rescue success must not clear failure state or advance the epoch")

		// 恢复后 Route 重新发给新流的戳必须被真实回调接受。
		secondary.stream = &fakeStream{awaitErr: context.DeadlineExceeded}
		fresh, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "fresh rescue Open")
		require.Error(t, fresh.AwaitResponse(context.Background()), "fresh rescue AwaitResponse")
		one := tr.ctl.stateSnapshot()
		require.Equal(t, 1, one.h3Failures, "fresh-epoch failure count")
		require.Equal(t, cleared.h3RescueEpoch, one.h3RescueEpoch, "fresh failure must not advance the rescue epoch")
		require.True(t, one.h3CooldownUntil.IsZero(), "one fresh failure must not arm the cooldown")

		second, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "second fresh rescue Open")
		require.Error(t, second.AwaitResponse(context.Background()), "second fresh rescue AwaitResponse")
		rearmed := tr.ctl.stateSnapshot()
		require.Equal(t, 0, rearmed.h3Failures, "failure count after fresh arm")
		require.Equal(t, config.HTTP3RescueCooldownBase, rearmed.h3RescueBackoff, "fresh arm backoff")
		require.Equal(t, cleared.h3RescueEpoch+1, rearmed.h3RescueEpoch, "fresh arm must advance the rescue epoch")
		require.True(t, h3CoolingDownAt(&rearmed, time.Now()), "fresh arm must set a future cooldown")
	})
}
