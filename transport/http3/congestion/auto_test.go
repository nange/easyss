package congestion

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/monotime"
	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
)

func fillLossSlots(b *brutalSender, at monotime.Time, acked, lost uint64) {
	sec := int64(time.Duration(at) / time.Second)
	for i := range int64(brutalSlotCount) {
		slot := (sec - i) % brutalSlotCount
		b.slots[slot] = brutalSlot{timestamp: sec - i, ackCount: acked, lossCount: lost}
	}
}

func TestAutoUpgradesOnRandomLossAndRevertsOnCongestion(t *testing.T) {
	t.Parallel()

	h := newHandle(config.MbpsToBPS(50))
	a := newAutoSender(h, nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})

	t0 := monotime.Now()
	fillLossSlots(a.brutal, t0, 88, 12)
	a.evaluate(t0)
	require.Equal(t, autoModeBBR, a.currentMode(), "must hold for the upgrade duration")
	require.False(t, a.upgradeSince.IsZero())

	t1 := t0.Add(2 * time.Second)
	fillLossSlots(a.brutal, t1, 88, 12)
	a.evaluate(t1)
	require.Equal(t, autoModeBrutal, a.currentMode(), "stable random loss must upgrade to brutal")

	// 冷却期内的拥塞信号不切换。
	t2 := t1.Add(2 * time.Second)
	fillLossSlots(a.brutal, t2, 40, 60)
	a.evaluate(t2)
	require.Equal(t, autoModeBrutal, a.currentMode(), "cooldown must suppress flapping")

	// 冷却结束后，持续 3s 的真实拥塞回退 BBR。
	t3 := t1.Add(20 * time.Second)
	fillLossSlots(a.brutal, t3, 40, 60)
	a.evaluate(t3)
	t4 := t3.Add(3 * time.Second)
	fillLossSlots(a.brutal, t4, 40, 60)
	a.evaluate(t4)
	require.Equal(t, autoModeBBR, a.currentMode())
}

func TestAutoRevertsWhenLinkClearsOrIdle(t *testing.T) {
	t.Parallel()

	clear := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	clear.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	clear.mode = autoModeBrutal
	start := monotime.Now()
	fillLossSlots(clear.brutal, start, 99, 1)
	clear.evaluate(start)
	require.False(t, clear.recoverSince.IsZero())
	fillLossSlots(clear.brutal, start.Add(10*time.Second), 99, 1)
	clear.evaluate(start.Add(10 * time.Second))
	require.Equal(t, autoModeBBR, clear.currentMode(), "link clear must revert to BBR")

	idle := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	idle.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	idle.mode = autoModeBrutal
	now := monotime.Now()
	idle.evaluate(now)
	require.False(t, idle.idleSince.IsZero())
	idle.evaluate(now.Add(15 * time.Second))
	require.Equal(t, autoModeBBR, idle.currentMode(), "idle/low-load period must revert to BBR")
}

func TestAutoUpgradeBlockedBelowMeasuredBandwidth(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(400) }

	t0 := monotime.Now()
	fillLossSlots(a.brutal, t0, 88, 12)
	a.evaluate(t0)
	fillLossSlots(a.brutal, t0.Add(2*time.Second), 88, 12)
	a.evaluate(t0.Add(2 * time.Second))
	require.Equal(t, autoModeBBR, a.currentMode(), "50 Mbps target must not replace a measured 400 Mbps link")

	allowed := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	allowed.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	allowed.bbrEstimate = func() uint64 { return config.MbpsToBPS(55) }
	fillLossSlots(allowed.brutal, t0, 88, 12)
	allowed.evaluate(t0)
	fillLossSlots(allowed.brutal, t0.Add(2*time.Second), 88, 12)
	allowed.evaluate(t0.Add(2 * time.Second))
	require.Equal(t, autoModeBrutal, allowed.currentMode(), "target close to measured bandwidth must upgrade")
}

func TestAutoUpgradeBlockedAboveMeasuredBandwidth(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(30)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(10) }

	t0 := monotime.Now()
	fillLossSlots(a.brutal, t0, 88, 12)
	a.evaluate(t0)
	fillLossSlots(a.brutal, t0.Add(2*time.Second), 88, 12)
	a.evaluate(t0.Add(2 * time.Second))
	require.Equal(t, autoModeBBR, a.currentMode(), "30 Mbps target must not replace a measured 10 Mbps link")
}

func TestAutoRevertsWhenTargetFarBelowMeasured(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.mode = autoModeBrutal
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(400) }

	start := monotime.Now()
	a.evaluate(start)
	require.False(t, a.lowTargetSince.IsZero())
	a.evaluate(start.Add(10 * time.Second))
	require.Equal(t, autoModeBBR, a.currentMode())
}

func TestAutoKeepsBrutalWhenPeerLimitsTarget(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(100)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.mode = autoModeBrutal
	a.handle.SetPeerBPS(config.MbpsToBPS(10))
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(100) }

	start := monotime.Now()
	a.evaluate(start)
	require.False(t, a.handle.LocalBinds())
	require.True(t, a.lowTargetSince.IsZero(), "peer-limited target must not look like local misconfiguration")
	a.evaluate(start.Add(10 * time.Second))
	require.Equal(t, autoModeBrutal, a.currentMode(), "peer-limited target must stay on brutal")
}

func TestAutoRevertsAtFivePercentLoss(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.mode = autoModeBrutal
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(50) }

	start := monotime.Now()
	fillLossSlots(a.brutal, start, 95, 5)
	a.evaluate(start)
	require.False(t, a.recoverSince.IsZero())
	fillLossSlots(a.brutal, start.Add(10*time.Second), 95, 5)
	a.evaluate(start.Add(10 * time.Second))
	require.Equal(t, autoModeBBR, a.currentMode(), "5% loss must be treated as link recovery")
}

func TestAutoRevertsOnRTTInflation(t *testing.T) {
	t.Parallel()

	h := newHandle(config.MbpsToBPS(50))
	a := newAutoSender(h, nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 300 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.mode = autoModeBrutal

	start := monotime.Now()
	a.evaluate(start)
	require.False(t, a.congestionSince.IsZero())
	a.evaluate(start.Add(3 * time.Second))
	require.Equal(t, autoModeBBR, a.currentMode())
}
