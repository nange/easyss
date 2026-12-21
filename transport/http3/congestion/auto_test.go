package congestion

import (
	"testing"
	"time"

	quiccongestion "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
)

func fillLossSlots(b *brutalSender, at monotime.Time, acked, lost uint64) {
	fillLossSlotsWith(b, at, acked, lost, 0, saturatedSentBytes(b))
}

// fillLossSlotsBytes 写入带确认字节的样本：deliveredBPS 由 ackBytes/span 得出。
func fillLossSlotsBytes(b *brutalSender, at monotime.Time, acked, lost, ackBytesPerSlot uint64) {
	fillLossSlotsWith(b, at, acked, lost, ackBytesPerSlot, saturatedSentBytes(b))
}

// fillLossSlotsWith 的 sentBytesPerSlot 为 0 时不是饱和连接；应用受限回归用例显式传入实际发送量。
func fillLossSlotsWith(b *brutalSender, at monotime.Time, acked, lost, ackBytesPerSlot, sentBytesPerSlot uint64) {
	sec := int64(time.Duration(at) / time.Second)
	for i := range int64(brutalSlotCount) {
		slot := (sec - i) % brutalSlotCount
		b.slots[slot] = brutalSlot{
			timestamp: sec - i,
			ackCount:  acked,
			lossCount: lost,
			ackBytes:  ackBytesPerSlot,
			sentBytes: sentBytesPerSlot,
		}
	}
}

// saturatedSentBytes 取 target / minAckRate：按补偿上限满发时的每秒字节数，供现有高丢包
// 退出用例模拟"目标超发"。
func saturatedSentBytes(b *brutalSender) uint64 {
	target := b.handle.TargetBPS()
	if target == 0 {
		return 0
	}
	return uint64(float64(target) / b.minAckRate)
}

// holdAuto 在 from→to 之间以短于静默阈值的事件间隔刷新窗口统计并 evaluate，模拟持续有
// ACK 事件，让 hold 计时不被事件间隔清零。fill 为 nil 时只维持事件心跳。
func holdAuto(a *autoSender, from, to monotime.Time, fill func(at monotime.Time)) {
	step := max(min(a.eventIdleGap()/2, 500*time.Millisecond), 20*time.Millisecond)
	for at := from; ; {
		if fill != nil {
			fill(at)
		}
		a.evaluate(at)
		if !at.Before(to) {
			return
		}
		at = at.Add(step)
		if at.After(to) {
			at = to
		}
	}
}

// reseedBBR 只覆盖重播种测试用到的接口，其余方法由嵌入的 nil 接口占位（测试不会调到）。
type reseedBBR struct {
	quiccongestion.CongestionControlEx
	cwnd       quiccongestion.ByteCount
	resets     int
	inRecovery bool
	appLimited bool
	inProbeRtt bool
}

func (h *reseedBBR) GetCongestionWindow() quiccongestion.ByteCount { return h.cwnd }
func (h *reseedBBR) InSlowStart() bool                             { return false }
func (h *reseedBBR) InRecovery() bool                              { return h.inRecovery }
func (h *reseedBBR) IsAppLimited() bool                            { return h.appLimited }
func (h *reseedBBR) InProbeRtt() bool                              { return h.inProbeRtt }

func (h *reseedBBR) ReseedWindow() {
	h.resets++
	h.cwnd = 4 << 20
}

func TestAutoReseedsBBRWindowWhenRevertingFromBrutal(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	spy := &reseedBBR{cwnd: 5 << 10}
	a.bbr = spy
	a.mode = autoModeBrutal

	t0 := monotime.Now()
	fillLossSlots(a.brutal, t0, 40, 60)
	a.evaluate(t0)
	require.Equal(t, autoModeBrutal, a.currentMode(), "转回 BBR 前必须满足拥塞持续时长")
	require.Zero(t, spy.resets)

	t1 := t0.Add(autoCongestionHold)
	holdAuto(a, t0, t1, func(at monotime.Time) { fillLossSlots(a.brutal, at, 40, 60) })
	require.Equal(t, autoModeBBR, a.currentMode())
	require.Equal(t, 1, spy.resets, "从 Brutal 回切时必须重新播种 BBR 窗口")
}

func TestAutoReseedsStalledBBRWindow(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(100) }
	spy := &reseedBBR{cwnd: 6 << 10, inRecovery: true}
	a.bbr = spy

	t0 := monotime.Now()
	// 窗口受限的流在每次事件之前都会补发过包。
	send := func() { a.sentSinceEvent = true }

	drive := func(from, to monotime.Time) {
		for at := from; !at.After(to); at = at.Add(a.eventIdleGap() / 2) {
			send()
			a.evaluate(at)
		}
	}
	drive(t0, t0.Add(time.Second))
	require.Zero(t, spy.resets, "低于保持时长不得重播种")

	drive(t0.Add(time.Second+a.eventIdleGap()/2), t0.Add(autoBBRStallHold))
	require.Equal(t, 1, spy.resets, "recovery 窗口被钉住时必须重播种")

	// 两次事件之间没有补发就不算活跃。
	spy.cwnd = 6 << 10
	a.evaluate(t0.Add(5 * time.Second))
	require.Equal(t, 1, spy.resets, "空闲连接不重播种")
}

func TestAutoDoesNotReseedAcrossIdleGap(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 200 * time.Millisecond, minRTT: 200 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(100) }
	spy := &reseedBBR{cwnd: 6 << 10, inRecovery: true}
	a.bbr = spy

	t0 := monotime.Now()
	for _, at := range []time.Duration{0, 1500 * time.Millisecond} {
		a.sentSinceEvent = true
		a.evaluate(t0.Add(at))
	}
	require.Zero(t, spy.resets, "保持时长未到")

	// 空闲 30s 后恢复发送：事件间隔远超保持时长，计时必须重新开始。
	a.sentSinceEvent = true
	a.evaluate(t0.Add(30 * time.Second))
	require.Zero(t, spy.resets, "空闲打断后的第一个事件不得立即播种")
}

func TestAutoKeepsNonRecoveryWindow(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(100) }
	spy := &reseedBBR{cwnd: 6 << 10}
	a.bbr = spy

	t0 := monotime.Now()
	for _, at := range []time.Duration{0, time.Second, 5 * time.Second} {
		a.sentSinceEvent = true
		a.evaluate(t0.Add(at))
	}
	require.Zero(t, spy.resets, "STARTUP 等非 recovery 的小窗口不得重播种")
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

	t1 := t0.Add(autoUpgradeHold)
	holdAuto(a, t0, t1, func(at monotime.Time) { fillLossSlots(a.brutal, at, 88, 12) })
	require.Equal(t, autoModeBrutal, a.currentMode(), "stable random loss must upgrade to brutal")

	// 冷却期内的拥塞信号不切换。
	t2 := t1.Add(2 * time.Second)
	fillLossSlots(a.brutal, t2, 40, 60)
	a.evaluate(t2)
	require.Equal(t, autoModeBrutal, a.currentMode(), "cooldown must suppress flapping")

	// 冷却结束后，持续 3s 的真实拥塞回退 BBR。
	t3 := t1.Add(20 * time.Second)
	holdAuto(a, t3, t3.Add(autoCongestionHold), func(at monotime.Time) { fillLossSlots(a.brutal, at, 40, 60) })
	require.Equal(t, autoModeBBR, a.currentMode())
}

func TestAutoRevertsWhenLinkClears(t *testing.T) {
	t.Parallel()

	clear := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	clear.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	clear.mode = autoModeBrutal
	start := monotime.Now()
	fillLossSlots(clear.brutal, start, 99, 1)
	clear.evaluate(start)
	require.False(t, clear.recoverSince.IsZero())
	half := start.Add(autoRecoverHold / 2)
	holdAuto(clear, start, half, func(at monotime.Time) { fillLossSlots(clear.brutal, at, 99, 1) })
	require.Equal(t, autoModeBrutal, clear.currentMode(), "short clean stretch must not revert")
	end := start.Add(autoRecoverHold)
	holdAuto(clear, half, end, func(at monotime.Time) { fillLossSlots(clear.brutal, at, 99, 1) })
	require.Equal(t, autoModeBBR, clear.currentMode(), "sustained link clear must revert to BBR")

}

// 国际链路的短时低丢包不能直接触发回切：确认期内出现一次超过阈值的窗口就清零。
func TestAutoLinkClearNeedsSustainedLowLoss(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(50) }
	a.mode = autoModeBrutal
	a.lastSwitch = monotime.Now().Add(-2 * time.Minute)

	t0 := monotime.Now()
	fillLossSlots(a.brutal, t0, 99, 1)
	a.evaluate(t0)
	require.False(t, a.recoverSince.IsZero())

	// 确认期快到时插入一个丢包窗口：观察必须从头开始。
	lossy := t0.Add(autoRecoverHold - 5*time.Second)
	fillLossSlots(a.brutal, lossy, 90, 10)
	a.evaluate(lossy)
	require.True(t, a.recoverSince.IsZero())
	require.Equal(t, autoModeBrutal, a.currentMode())

	restart := lossy.Add(time.Second)
	fillLossSlots(a.brutal, restart, 99, 1)
	a.evaluate(restart)
	require.False(t, a.recoverSince.IsZero())
	early := restart.Add(autoRecoverHold - time.Second)
	holdAuto(a, restart, early, func(at monotime.Time) { fillLossSlots(a.brutal, at, 99, 1) })
	require.Equal(t, autoModeBrutal, a.currentMode(), "low loss must persist for the whole confirmation period")

	at := restart.Add(autoRecoverHold)
	holdAuto(a, early, at, func(at monotime.Time) { fillLossSlots(a.brutal, at, 99, 1) })
	require.Equal(t, autoModeBBR, a.currentMode())
}

// 低速率窗口（样本不足）既不能判链路恢复，也不该被当成"空闲"拆掉固定速率：真正空闲的
// 发送方向不会再产生拥塞事件，能走到这里的只有低速率活跃流量。
func TestAutoHoldsBrutalOnSparseWindows(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(55) }
	a.mode = autoModeBrutal
	t0 := monotime.Now()
	a.lastSwitch = t0.Add(-2 * time.Minute)

	// 每秒 4~6 个包、零丢包，持续 41s：任意 5 秒窗口里都有 5 秒样本、总数 < 50，这才是
	// "低速率活跃流量"；每秒都写才会轮转 5 个环槽，每 5s 写一次只会反复覆盖同一个槽。
	for i := range 42 {
		at := t0.Add(time.Duration(i) * time.Second)
		sec := int64(time.Duration(at) / time.Second)
		a.brutal.slots[sec%brutalSlotCount] = brutalSlot{timestamp: sec, ackCount: uint64(4 + i%3)}
		a.evaluate(at)
	}

	require.Equal(t, autoModeBrutal, a.currentMode(), "几十个包的干净窗口不足以退出固定速率")
	require.True(t, a.recoverSince.IsZero(), "样本不足时恢复计时不得累积")
}

func TestAutoUpgradeBlockedBelowMeasuredBandwidth(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(400) }

	// 下界看的是投递：BBR 已经跑出 400 Mbps 时，50 Mbps 的固定速率只会把连接钉低。
	t0 := monotime.Now()
	fillLossSlotsBytes(a.brutal, t0, 88, 12, config.MbpsToBPS(400))
	a.evaluate(t0)
	holdAuto(a, t0, t0.Add(2*time.Second), func(at monotime.Time) {
		fillLossSlotsBytes(a.brutal, at, 88, 12, config.MbpsToBPS(400))
	})
	require.Equal(t, autoModeBBR, a.currentMode(), "50 Mbps target must not replace a measured 400 Mbps link")

	allowed := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	allowed.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	allowed.bbrEstimate = func() uint64 { return config.MbpsToBPS(55) }
	fillLossSlotsBytes(allowed.brutal, t0, 88, 12, config.MbpsToBPS(40))
	allowed.evaluate(t0)
	holdAuto(allowed, t0, t0.Add(2*time.Second), func(at monotime.Time) {
		fillLossSlotsBytes(allowed.brutal, at, 88, 12, config.MbpsToBPS(40))
	})
	require.Equal(t, autoModeBrutal, allowed.currentMode(), "target above the delivered rate must upgrade")
}

// 入场下界按 delivered 而不是 estimate：实测 est=87 Mbps、delivered=42 Mbps、target=45 Mbps
// 时旧下沿（0.8×estimate=69.6）一直挡着，等估算衰减到 45 才进来，新连接因此卡在 BBR 数分钟。
func TestAutoUpgradesWhenTargetBeatsDeliveredDespiteStaleEstimate(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(45)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 230 * time.Millisecond, minRTT: 228 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(87) }

	t0 := monotime.Now()
	fillLossSlotsBytes(a.brutal, t0, 88, 12, config.MbpsToBPS(42))
	a.evaluate(t0)
	holdAuto(a, t0, t0.Add(2*time.Second), func(at monotime.Time) {
		fillLossSlotsBytes(a.brutal, at, 88, 12, config.MbpsToBPS(42))
	})

	require.Equal(t, autoModeBrutal, a.currentMode(), "目标已高于实际投递时必须能入场，不得等 estimate 衰减")
	require.Zero(t, a.handle.CapBPS(), "目标未超过实测 125% 时不得额外加上限")
}

// 目标超过 BBR 实测能力 125%（但仍在 2.5×estimate 内）时不能永远拒绝：以 125% 为
// 上限入场既避免超发，又让连接能切到 Brutal。
func TestAutoCapsUpgradeTargetAboveMeasuredBandwidth(t *testing.T) {
	t.Parallel()

	target := config.MbpsToBPS(30)
	estimate := config.MbpsToBPS(15)
	wantCap := uint64(float64(estimate) * autoUpgradeMaxTargetRatio)

	a := newAutoSender(newHandle(target), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return estimate }

	t0 := monotime.Now()
	fillLossSlots(a.brutal, t0, 88, 12)
	a.evaluate(t0)
	holdAuto(a, t0, t0.Add(2*time.Second), func(at monotime.Time) { fillLossSlots(a.brutal, at, 88, 12) })
	require.Equal(t, autoModeBrutal, a.currentMode(), "目标高于实测能力时必须能以上限入场")
	require.Equal(t, wantCap, a.handle.CapBPS())
	require.Equal(t, wantCap, a.handle.TargetBPS(), "入场目标必须被压到实测能力的 125%，不能按配置值超发")
	require.Equal(t, target, a.handle.RawTargetBPS(), "配置目标本身不得被改写")
}

// BBR 估计极低时不能按 1.25×estimate 入场：新连接初期 estimate 只有几 Mbps，
// 压出来的 cap 会把下载钉在极低速率；先留在 BBR 等估计反映实际能力。
func TestAutoUpgradeWaitsWhenEstimateFarBelowTarget(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		target   uint64
		estimate uint64
	}{
		{name: "default target on 10 Mbps link", target: config.MbpsToBPS(30), estimate: config.MbpsToBPS(10)},
		{name: "new connection with tiny estimate", target: config.MbpsToBPS(45), estimate: config.MbpsToBPS(2)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			a := newAutoSender(newHandle(tc.target), nil)
			a.SetRTTStatsProvider(fakeRTTStats{srtt: 206 * time.Millisecond, minRTT: 204 * time.Millisecond})
			a.bbrEstimate = func() uint64 { return tc.estimate }

			t0 := monotime.Now()
			for _, at := range []time.Duration{0, 2 * time.Second} {
				fillLossSlotsBytes(a.brutal, t0.Add(at), 88, 12, config.MbpsToBPS(4))
				a.evaluate(t0.Add(at))
			}
			require.Equal(t, autoModeBBR, a.currentMode(), "估计远低于目标时必须继续留在 BBR")
			require.Zero(t, a.handle.CapBPS(), "未入场不得设置 cap")
		})
	}
}

// 现场日志：target 45、BBR 估计 29，丢包 12% 且 RTT 稳定，旧上限门（45 > 1.25×29）
// 让该连接永远停在 BBR；现在必须按 36.25 Mbps 的上限进入 Brutal。
func TestAutoCapsUpgradeTargetForLossyVideoConnection(t *testing.T) {
	t.Parallel()

	target := config.MbpsToBPS(45)
	estimate := config.MbpsToBPS(29)
	wantCap := uint64(float64(estimate) * autoUpgradeMaxTargetRatio)

	a := newAutoSender(newHandle(target), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 224 * time.Millisecond, minRTT: 220 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return estimate }

	t0 := monotime.Now()
	holdAuto(a, t0, t0.Add(2*time.Second), func(at monotime.Time) {
		fillLossSlotsBytes(a.brutal, at, 88, 12, config.MbpsToBPS(9))
	})
	require.Equal(t, autoModeBrutal, a.currentMode())
	require.Equal(t, wantCap, a.handle.CapBPS())
	require.Equal(t, wantCap, a.handle.TargetBPS())
	require.Equal(t, uint64(config.MbpsToBPS(45)), a.handle.RawTargetBPS())

	// 丢包到 20% 时 cap 已经高于链路能力，投递贴近也不得继续抬。
	held := t0.Add(2*time.Second + a.starvedGrowHold())
	for range 2 {
		fillLossSlotsBytes(a.brutal, held, 75, 25, config.MbpsToBPS(35))
		a.evaluate(held)
		held = held.Add(a.starvedGrowHold())
	}
	require.Equal(t, wantCap, a.handle.CapBPS(), "丢包达到 20% 时不得继续抬升")

	// 投递远离 cap 时不得抬升。
	for range 2 {
		fillLossSlotsBytes(a.brutal, held, 88, 12, config.MbpsToBPS(10))
		a.evaluate(held)
		held = held.Add(a.starvedGrowHold())
	}
	require.Equal(t, wantCap, a.handle.CapBPS(), "投递不到 cap 的 75% 时必须停止抬升")

	// 投递贴近 cap 后按步长抬回配置目标。
	for range 2 {
		fillLossSlotsBytes(a.brutal, held, 88, 12, config.MbpsToBPS(35))
		a.evaluate(held)
		held = held.Add(a.starvedGrowHold())
	}
	require.Zero(t, a.handle.CapBPS(), "投递贴近 cap 后必须抬回配置目标并撤掉上限")
	require.Equal(t, target, a.handle.TargetBPS())
}

// 入场 cap 被压到 25 Mbps 后，投递贴近 cap 时必须按步长继续抬升，不能永久钉在低速率。
func TestAutoUpgradeCapGrowsByStep(t *testing.T) {
	t.Parallel()

	target := config.MbpsToBPS(45)
	estimate := config.MbpsToBPS(20)
	wantCap := uint64(float64(estimate) * autoUpgradeMaxTargetRatio)

	a := newAutoSender(newHandle(target), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 224 * time.Millisecond, minRTT: 220 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return estimate }

	t0 := monotime.Now()
	holdAuto(a, t0, t0.Add(2*time.Second), func(at monotime.Time) {
		fillLossSlotsBytes(a.brutal, at, 88, 12, config.MbpsToBPS(12))
	})
	require.Equal(t, autoModeBrutal, a.currentMode())
	require.Equal(t, wantCap, a.handle.TargetBPS())

	at := t0.Add(2*time.Second + a.starvedGrowHold())
	for range 2 {
		fillLossSlotsBytes(a.brutal, at, 88, 12, config.MbpsToBPS(22))
		a.evaluate(at)
		at = at.Add(a.starvedGrowHold())
	}
	wantNext := uint64(float64(wantCap) * autoUpgradeCapStep)
	require.Less(t, wantNext, target, "测试前提：一步还不能到配置目标")
	require.Equal(t, wantNext, a.handle.TargetBPS(), "投递贴近 cap 时按配置步长抬升")
}

func TestAutoRevertsWhenTargetFarBelowMeasured(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.mode = autoModeBrutal
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(400) }

	// 要有样本、且链路干净，才拿 estimate 说"目标配得太低"。
	start := monotime.Now()
	fillLossSlots(a.brutal, start, 99, 1)
	a.evaluate(start)
	require.False(t, a.lowTargetSince.IsZero())
	half := start.Add(autoTargetLowHold / 2)
	holdAuto(a, start, half, func(at monotime.Time) { fillLossSlots(a.brutal, at, 99, 1) })
	require.Equal(t, autoModeBrutal, a.currentMode(), "short clean stretch must not revert")
	end := start.Add(autoTargetLowHold)
	holdAuto(a, half, end, func(at monotime.Time) { fillLossSlots(a.brutal, at, 99, 1) })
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
	mid := start.Add(autoRecoverHold - 5*time.Second)
	holdAuto(a, start, mid, func(at monotime.Time) { fillLossSlots(a.brutal, at, 95, 5) })
	require.Equal(t, autoModeBrutal, a.currentMode(), "5% loss must be sustained before recovery")
	end := start.Add(autoRecoverHold)
	holdAuto(a, mid, end, func(at monotime.Time) { fillLossSlots(a.brutal, at, 95, 5) })
	require.Equal(t, autoModeBBR, a.currentMode(), "sustained 5% loss must be treated as link recovery")
}

func TestAutoRevertsOnRTTInflation(t *testing.T) {
	t.Parallel()

	h := newHandle(config.MbpsToBPS(50))
	a := newAutoSender(h, nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.mode = autoModeBrutal

	start := monotime.Now()
	// 真实活跃连接的基准窗口是满的：先用过去 30 秒的低 RTT 每秒槽位铺满，避免只有
	// 两三个高 RTT 秒时下四分位立刻翻上去（那会让 3s 的 RTT 膨胀永远攒不够 hold）。
	for i := 30; i >= 1; i-- {
		a.noteRTT(start.Add(-time.Duration(i) * time.Second))
	}
	a.evaluate(start)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 300 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.evaluate(start)
	require.False(t, a.congestionSince.IsZero())
	holdAuto(a, start, start.Add(autoCongestionHold), nil)
	require.Equal(t, autoModeBBR, a.currentMode())
}

// RTT 基准只看最近 30 秒的 srtt：连接级 minRTT 是历史最低，不适合当链路分钟级抬升后的基准。
func TestAutoRTTBaselineUsesRecentWindow(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	require.Zero(t, a.rttBaseline(), "没有槽位时基准为 0")
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	require.Zero(t, a.rttBaseline(), "有 RTT 统计但没有槽位时仍为 0，不回落 minRTT")
	t0 := monotime.Now()
	a.noteRTT(t0)
	require.Equal(t, 100*time.Millisecond, a.rttBaseline())

	a.SetRTTStatsProvider(fakeRTTStats{srtt: 300 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.noteRTT(t0.Add(10 * time.Second))
	require.Equal(t, 100*time.Millisecond, a.rttBaseline(), "旧的低 RTT 仍在窗口内")
	a.noteRTT(t0.Add(20 * time.Second))
	a.noteRTT(t0.Add(30 * time.Second))
	require.Equal(t, 300*time.Millisecond, a.rttBaseline(), "滑出窗口后以最近的 srtt 为基准")
}

// 个别秒的 RTT 因队列短暂排空而偏低时，不能把基准拖低。
func TestAutoRTTBaselineIgnoresBriefLowSeconds(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	t0 := monotime.Now()
	a.noteRTT(t0)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 300 * time.Millisecond, minRTT: 100 * time.Millisecond})
	for i := int64(1); i < int64(autoRTTBaseWindow); i++ {
		a.noteRTT(t0.Add(time.Duration(i) * time.Second))
	}
	require.Equal(t, 300*time.Millisecond, a.rttBaseline(), "单秒低 RTT 不应拖低基准")
}

// 首个事件（冷启动或空闲超过窗口）用当前 srtt 播种基准：历史 minRTT 不再参与 RTT 门。
func TestAutoRTTBaselineSeedsFromCurrentSrtt(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		idle time.Duration
	}{
		{name: "cold_start"},
		{name: "after_idle", idle: autoRTTBaseWindow*time.Second + time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			a := newAutoSender(newHandle(config.MbpsToBPS(45)), nil)
			a.bbrEstimate = func() uint64 { return config.MbpsToBPS(87) }
			a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
			t0 := monotime.Now()
			if tc.idle > 0 {
				a.evaluate(t0)
				require.Equal(t, 100*time.Millisecond, a.rttBaseline())
				t0 = t0.Add(tc.idle)
			}
			a.SetRTTStatsProvider(fakeRTTStats{srtt: 300 * time.Millisecond, minRTT: 100 * time.Millisecond})
			fillLossSlotsBytes(a.brutal, t0, 88, 12, config.MbpsToBPS(40))
			a.evaluate(t0)
			require.Equal(t, 300*time.Millisecond, a.rttBaseline(), "首个事件用当前 srtt 播种，不回落 minRTT")
			holdAuto(a, t0, t0.Add(2*time.Second), func(at monotime.Time) {
				fillLossSlotsBytes(a.brutal, at, 88, 12, config.MbpsToBPS(40))
			})
			require.Equal(t, autoModeBrutal, a.currentMode(), "基准由首事件播种，不应被历史 minRTT 拦住")
		})
	}
}

// 链路 RTT 在分钟级整体抬升时，RTT 门必须随基准窗口放行；否则连接会一直被挡在 BBR 里。
func TestAutoUpgradesAfterPersistentRTTShift(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(45)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(87) }

	t0 := monotime.Now()
	a.evaluate(t0)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 300 * time.Millisecond, minRTT: 100 * time.Millisecond})
	for _, at := range []time.Duration{10 * time.Second, 20 * time.Second} {
		fillLossSlotsBytes(a.brutal, t0.Add(at), 88, 12, config.MbpsToBPS(40))
		a.evaluate(t0.Add(at))
		require.Equal(t, autoModeBBR, a.currentMode(), "低 RTT 样本仍在基准窗口内时不得入场")
	}

	at31 := t0.Add(31 * time.Second)
	fillLossSlotsBytes(a.brutal, at31, 88, 12, config.MbpsToBPS(40))
	a.evaluate(at31)
	require.Equal(t, autoModeBBR, a.currentMode())
	holdAuto(a, at31, t0.Add(33*time.Second), func(at monotime.Time) {
		fillLossSlotsBytes(a.brutal, at, 88, 12, config.MbpsToBPS(40))
	})
	require.Equal(t, autoModeBrutal, a.currentMode(), "持续抬升超过窗口后必须能入场")
}

// 干净链路 + 实测远低于目标：BBR 永远等不到丢包信号，auto 必须自己切到固定速率，
// 并且从"实测的若干倍"起步，避免目标配得远高于链路时一次性超发。
func TestAutoEscalatesWhenTargetFarAboveMeasured(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(1) }

	t0 := monotime.Now()
	fillLossSlotsBytes(a.brutal, t0, 100, 0, config.MbpsToBPS(1))
	a.evaluate(t0)
	require.Equal(t, autoModeBBR, a.currentMode(), "must hold for the escalation duration")
	require.False(t, a.starvedSince.IsZero())

	t1 := t0.Add(autoStarvedHold)
	holdAuto(a, t0, t1, func(at monotime.Time) {
		fillLossSlotsBytes(a.brutal, at, 100, 0, config.MbpsToBPS(1))
	})
	require.Equal(t, autoModeBrutal, a.currentMode(), "clean link far below target must hand over to brutal")
	startCap := uint64(float64(config.MbpsToBPS(1)) * autoStarvedCapRatio)
	require.Equal(t, startCap, a.handle.TargetBPS(), "escalation must start from a capped target")

	t2 := t1.Add(a.starvedGrowHold())
	holdAuto(a, t1, t2, func(at monotime.Time) {
		fillLossSlotsBytes(a.brutal, at, 100, 0, config.MbpsToBPS(1))
	})
	require.Equal(t, startCap*2, a.handle.TargetBPS(), "clean escalation must double the cap")

	// 冷却结束后持续拥塞必须回 BBR，并把探索上限撤掉。
	t3 := t1.Add(20 * time.Second)
	holdAuto(a, t3, t3.Add(autoCongestionHold), func(at monotime.Time) { fillLossSlots(a.brutal, at, 40, 60) })
	require.Equal(t, autoModeBBR, a.currentMode())
	require.Zero(t, a.handle.CapBPS())
}

// 接管必须粘到 BBR 的估计恢复为止：否则 link_clear 会在 20s 后把连接送回低速率 BBR，
// 形成"22s brutal / 14s bbr"的锯齿。
func TestAutoStarvedBoostStaysUntilEstimateRecovers(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(1) }

	t0 := monotime.Now()
	fillLossSlots(a.brutal, t0, 100, 0)
	a.evaluate(t0)
	t1 := t0.Add(autoStarvedHold)
	holdAuto(a, t0, t1, func(at monotime.Time) { fillLossSlots(a.brutal, at, 100, 0) })
	require.Equal(t, autoModeBrutal, a.currentMode())

	for _, d := range []time.Duration{20 * time.Second, 30 * time.Second, 40 * time.Second} {
		at := t1.Add(d)
		fillLossSlots(a.brutal, at, 100, 0)
		a.evaluate(at)
		require.Equal(t, autoModeBrutal, a.currentMode(), "估计未恢复时接管必须保持")
	}

	// 估计回到目标/2.5 以上：BBR 重新可用，随后的正常回切（估计驱动）把它接回去。
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(100) }
	t2 := t1.Add(50 * time.Second)
	// 接管时目标仍低于估计的一半，lowTarget 分支会先挡住 recover 计时；上限爬满后
	// 才开始 30s 低丢包确认，所以持续活跃事件要覆盖爬坡 + 完整确认期。
	holdAuto(a, t2, t2.Add(autoRecoverHold+5*time.Second), func(at monotime.Time) { fillLossSlots(a.brutal, at, 100, 0) })
	require.Equal(t, autoModeBBR, a.currentMode(), "估计恢复后必须允许回到 BBR")
	require.Zero(t, a.handle.CapBPS())
}

// 投递低于对端下限时，起点由下限决定（1.5 × 100kbps），必须改用配置目标的份额起步：
// 日志里的 delivered_mbps=0 只说明 < 1Mbps，整段 (0, 100kbps) 都要走这条分支。
func TestAutoStarvedStartCapBelowPeerFloor(t *testing.T) {
	t.Parallel()

	wantCap := uint64(float64(config.MbpsToBPS(200)/autoStarvedFloorDivisor) * autoStarvedCapRatio)
	for _, delivered := range []uint64{0, MinPeerBPS / 2, MinPeerBPS - 1} {
		a := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
		a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
		// 估算虚高也不影响起点：起点只按投递算。
		a.bbrEstimate = func() uint64 { return config.MbpsToBPS(400) }

		t0 := monotime.Now()
		fillLossSlotsBytes(a.brutal, t0, 100, 0, delivered)
		a.evaluate(t0)
		require.False(t, a.starvedSince.IsZero(), "delivered=%d 时接管计时必须开始", delivered)

		t1 := t0.Add(autoStarvedHold)
		holdAuto(a, t0, t1, func(at monotime.Time) {
			fillLossSlotsBytes(a.brutal, at, 100, 0, delivered)
		})
		require.Equal(t, autoModeBrutal, a.currentMode(), "delivered=%d", delivered)
		require.Equal(t, wantCap, a.handle.TargetBPS(), "delivered=%d 必须从配置目标的份额起步", delivered)
		require.Greater(t, a.handle.TargetBPS(), uint64(float64(MinPeerBPS)*autoStarvedCapRatio),
			"delivered=%d 时起点不得停在对端下限决定的 150kbps", delivered)
	}

	// 到下限以上就按投递起算。
	a := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(400) }
	t0 := monotime.Now()
	fillLossSlotsBytes(a.brutal, t0, 100, 0, config.MbpsToBPS(1))
	a.evaluate(t0)
	t1 := t0.Add(autoStarvedHold)
	holdAuto(a, t0, t1, func(at monotime.Time) {
		fillLossSlotsBytes(a.brutal, at, 100, 0, config.MbpsToBPS(1))
	})
	require.Equal(t, uint64(float64(config.MbpsToBPS(1))*autoStarvedCapRatio), a.handle.TargetBPS())
}

// 入场判据按 delivered：估算被 ACK 聚合抬高（est=104 Mbps、投递 10 Mbps、目标 45 Mbps）时
// 也要能接管——按 estimate 乘 2.5 的老判据永远够不着。
func TestAutoStarvedEntryIgnoresInflatedEstimate(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(45)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(104) }

	t0 := monotime.Now()
	fillLossSlotsBytes(a.brutal, t0, 100, 0, config.MbpsToBPS(10))
	a.evaluate(t0)
	require.False(t, a.starvedSince.IsZero(), "目标 ≥ 投递 2.5 倍时必须开始接管计时")

	t1 := t0.Add(autoStarvedHold)
	holdAuto(a, t0, t1, func(at monotime.Time) {
		fillLossSlotsBytes(a.brutal, at, 100, 0, config.MbpsToBPS(10))
	})
	require.Equal(t, autoModeBrutal, a.currentMode())
	require.Equal(t, uint64(float64(config.MbpsToBPS(10))*autoStarvedCapRatio), a.handle.TargetBPS())
}

// 失败退避按成因分档：上限没翻过倍就失败（探针本身超发）用长退避，翻倍过用短退避。
func TestStarvedRetryBackoffDependsOnProbeProgress(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(20)), nil)
	require.Equal(t, autoStarvedRetryBackoffProbe, a.starvedRetryBackoff())

	a.starvedStart = config.MbpsToBPS(10)
	a.handle.SetCapBPS(config.MbpsToBPS(10))
	a.starvedCapSince = monotime.Now().Add(-a.starvedGrowHold())
	a.growStarvedCap(monotime.Now(), 0, brutalMinSamples)
	require.Zero(t, a.handle.CapBPS(), "一步涨到配置目标：SetCapBPS(0) 撤掉上限")
	require.Equal(t, autoStarvedRetryBackoffRamp, a.starvedRetryBackoff(), "上限被清掉后仍必须按已爬坡走短退避")

	a.handle.SetPeerBPS(config.MbpsToBPS(5))
	require.Equal(t, autoStarvedRetryBackoffRamp, a.starvedRetryBackoff(), "peer 下调不得改变已爬坡的判定")
}

// 翻倍间隔跟随 RTT：慢链路上不早于一个往返，快链路上用 250ms 下限。
func TestStarvedGrowHoldFollowsRTT(t *testing.T) {
	t.Parallel()

	slow := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
	slow.SetRTTStatsProvider(fakeRTTStats{srtt: 400 * time.Millisecond, minRTT: 300 * time.Millisecond})
	require.Equal(t, 400*time.Millisecond, slow.starvedGrowHold())

	fast := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
	fast.SetRTTStatsProvider(fakeRTTStats{srtt: 20 * time.Millisecond, minRTT: 20 * time.Millisecond})
	require.Equal(t, autoStarvedGrowHoldMin, fast.starvedGrowHold())

	// 还没有 RTT 样本时用下限，不能算出 0 让每次事件都翻倍。
	noRTT := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
	require.Equal(t, autoStarvedGrowHoldMin, noRTT.starvedGrowHold())
}

// 上限翻倍到配置目标时直接取目标并由 SetCapBPS 撤销，不能越过配置值。
func TestGrowStarvedCapStopsAtRawTarget(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
	a.handle.SetCapBPS(config.MbpsToBPS(200) - 1)
	a.starvedCapSince = monotime.Now().Add(-a.starvedGrowHold())

	a.growStarvedCap(monotime.Now(), 0, brutalMinSamples)

	require.Zero(t, a.handle.CapBPS())
	require.Equal(t, config.MbpsToBPS(200), a.handle.TargetBPS())
}

// 目标没有高出投递 2.5 倍时不能接管：慢链路上"目标高于链路"与"被压塌"形态相似，
// 只看比例会周期性超发。
func TestAutoNoTakeoverWhenTargetNearDelivered(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})

	t0 := monotime.Now()
	// 投递 100 Mbps 时目标 200 Mbps 只有 2 倍，未达 2.5 倍门槛。
	fillLossSlotsBytes(a.brutal, t0, 100, 0, config.MbpsToBPS(100))
	a.evaluate(t0)
	t1 := t0.Add(autoStarvedHold)
	fillLossSlotsBytes(a.brutal, t1, 100, 0, config.MbpsToBPS(100))
	a.evaluate(t1)
	require.Equal(t, autoModeBBR, a.currentMode(), "目标未达投递 2.5 倍不得接管")
}

// 7% 附近是新的升级阈值：8% 丢包必须能在 1.5s 内升级。
func TestAutoUpgradesAtEightPercentLoss(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(50) }

	t0 := monotime.Now()
	fillLossSlots(a.brutal, t0, 92, 8)
	a.evaluate(t0)
	holdAuto(a, t0, t0.Add(autoUpgradeHold), func(at monotime.Time) { fillLossSlots(a.brutal, at, 92, 8) })
	require.Equal(t, autoModeBrutal, a.currentMode())
}

// 接管失败（持续丢包）后必须交回 BBR 并进入退避，退避期内不得重复接管。
func TestAutoStarvedRetryBacksOffAfterFailure(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(1) }

	t0 := monotime.Now()
	fillLossSlots(a.brutal, t0, 100, 0)
	a.evaluate(t0)
	t1 := t0.Add(autoStarvedHold)
	holdAuto(a, t0, t1, func(at monotime.Time) { fillLossSlots(a.brutal, at, 100, 0) })
	require.Equal(t, autoModeBrutal, a.currentMode())

	t2 := t1.Add(20 * time.Second)
	t3 := t2.Add(autoStarvedFailHold)
	holdAuto(a, t2, t3, func(at monotime.Time) { fillLossSlots(a.brutal, at, 80, 20) })
	require.Equal(t, autoModeBBR, a.currentMode(), "接管期持续丢包必须交回 BBR")

	for _, d := range []time.Duration{20 * time.Second, autoStarvedRetryBackoffProbe / 2, autoStarvedRetryBackoffProbe - 10*time.Second} {
		at := t3.Add(d)
		fillLossSlots(a.brutal, at, 100, 0)
		a.evaluate(at)
		require.Equal(t, autoModeBBR, a.currentMode(), "退避期内不得重复接管")
	}

	t4 := t3.Add(autoStarvedRetryBackoffProbe + time.Second)
	fillLossSlots(a.brutal, t4, 100, 0)
	a.evaluate(t4)
	t5 := t4.Add(autoStarvedHold)
	holdAuto(a, t4, t5, func(at monotime.Time) { fillLossSlots(a.brutal, at, 100, 0) })
	require.Equal(t, autoModeBrutal, a.currentMode(), "退避结束后允许重试")
}

// 失败判定必须绕过 12s 切换冷却：否则慢链路上一次误接管要按 1.5× 超发十几秒。
func TestAutoStarvedFailureExitsDuringCooldown(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(1) }

	t0 := monotime.Now()
	fillLossSlots(a.brutal, t0, 100, 0)
	a.evaluate(t0)
	t1 := t0.Add(autoStarvedHold)
	holdAuto(a, t0, t1, func(at monotime.Time) { fillLossSlots(a.brutal, at, 100, 0) })
	require.Equal(t, autoModeBrutal, a.currentMode())

	// 冷却期（12s）内出现 20% 丢包：失败保持期一到就必须交回 BBR。
	t2 := t1.Add(5 * time.Second)
	fillLossSlots(a.brutal, t2, 80, 20)
	a.evaluate(t2)
	require.Equal(t, autoModeBrutal, a.currentMode())

	t3 := t2.Add(autoStarvedFailHold)
	holdAuto(a, t2, t3, func(at monotime.Time) { fillLossSlots(a.brutal, at, 80, 20) })
	require.Equal(t, autoModeBBR, a.currentMode(), "失败判定不得被切换冷却挡住")
}

// 样本不足时不得抬升探索上限。
func TestGrowStarvedCapRequiresSamples(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
	a.handle.SetCapBPS(config.MbpsToBPS(4))
	a.starvedCapSince = monotime.Now().Add(-a.starvedGrowHold())

	a.growStarvedCap(monotime.Now(), 0, 0)

	require.Equal(t, config.MbpsToBPS(4), a.handle.CapBPS())
}

func TestAutoEscalationRequiresCleanSignals(t *testing.T) {
	t.Parallel()

	t.Run("loss", func(t *testing.T) {
		a := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
		a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
		a.bbrEstimate = func() uint64 { return config.MbpsToBPS(1) }

		t0 := monotime.Now()
		fillLossSlots(a.brutal, t0, 95, 5)
		a.evaluate(t0)
		fillLossSlots(a.brutal, t0.Add(autoStarvedHold), 95, 5)
		a.evaluate(t0.Add(autoStarvedHold))
		require.Equal(t, autoModeBBR, a.currentMode(), "loss above the starvation budget must stay on BBR")
	})

	t.Run("loss blocks cap growth", func(t *testing.T) {
		a := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
		a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
		a.bbrEstimate = func() uint64 { return config.MbpsToBPS(1) }

		t0 := monotime.Now()
		fillLossSlots(a.brutal, t0, 100, 0)
		a.evaluate(t0)
		t1 := t0.Add(autoStarvedHold)
		holdAuto(a, t0, t1, func(at monotime.Time) { fillLossSlots(a.brutal, at, 100, 0) })
		require.Equal(t, autoModeBrutal, a.currentMode())

		capped := a.handle.TargetBPS()
		t2 := t1.Add(a.starvedGrowHold())
		fillLossSlots(a.brutal, t2, 90, 10)
		a.evaluate(t2)
		require.Equal(t, capped, a.handle.TargetBPS(), "有丢包时必须停止抬升上限")
	})

	t.Run("background loss still grows the cap", func(t *testing.T) {
		a := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
		a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
		a.bbrEstimate = func() uint64 { return config.MbpsToBPS(1) }

		t0 := monotime.Now()
		fillLossSlots(a.brutal, t0, 100, 0)
		a.evaluate(t0)
		t1 := t0.Add(autoStarvedHold)
		holdAuto(a, t0, t1, func(at monotime.Time) { fillLossSlots(a.brutal, at, 100, 0) })
		require.Equal(t, autoModeBrutal, a.currentMode())
		capped := a.handle.TargetBPS()

		// 3% 背景丢包：接管阈值（2%）不允许进入，但爬坡预算（5%）允许继续翻倍。
		t2 := t1.Add(a.starvedGrowHold())
		holdAuto(a, t1, t2, func(at monotime.Time) { fillLossSlots(a.brutal, at, 97, 3) })
		require.Equal(t, capped*2, a.handle.TargetBPS(), "背景丢包不得冻结爬坡")
	})

	// 5%~8% 是本次改动造出来的中间带：不能爬坡、也不算失败。两个常量任一向错都会破坏语义。
	t.Run("loss between grow and fail budgets keeps brutal", func(t *testing.T) {
		a := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
		a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
		a.bbrEstimate = func() uint64 { return config.MbpsToBPS(1) }

		t0 := monotime.Now()
		fillLossSlots(a.brutal, t0, 100, 0)
		a.evaluate(t0)
		t1 := t0.Add(autoStarvedHold)
		holdAuto(a, t0, t1, func(at monotime.Time) { fillLossSlots(a.brutal, at, 100, 0) })
		require.Equal(t, autoModeBrutal, a.currentMode())
		capped := a.handle.TargetBPS()

		// 7%：高于爬坡预算（5%）→ 上限冻结；低于失败预算（8%）→ 保持 Brutal、不进退避。
		t2 := t1.Add(autoCooldown)
		fillLossSlots(a.brutal, t2, 93, 7)
		a.evaluate(t2)
		t3 := t2.Add(autoStarvedFailHold + time.Second)
		fillLossSlots(a.brutal, t3, 93, 7)
		a.evaluate(t3)

		require.Equal(t, autoModeBrutal, a.currentMode(), "7% 丢包既不能爬坡也不能判失败")
		require.Equal(t, capped, a.handle.TargetBPS(), "高于爬坡预算时上限必须冻结")
		require.True(t, a.starvedRetryAt.IsZero(), "未失败不得进入退避")
	})
}

// 接管后 60s 内发生 link_clear 会抬高下一次入场的确认时长，避免边缘抖动反复切换。
func TestAutoLinkClearFlapBacksOffUpgrade(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(50) }
	a.mode = autoModeBrutal
	t0 := monotime.Now()
	// 接管发生在 t0 前 5s；到 cleanStart 时 12s 冷却已经结束。
	a.lastSwitch = t0.Add(-5 * time.Second)

	// 干净窗口开始累计确认期。
	cleanStart := t0.Add(8 * time.Second)
	fillLossSlots(a.brutal, cleanStart, 99, 1)
	a.evaluate(cleanStart)
	require.False(t, a.recoverSince.IsZero())

	// 回切时距接管 43s，仍小于 60s 的抖动判定窗口，计数一次。
	recoveredAt := cleanStart.Add(autoRecoverHold)
	holdAuto(a, cleanStart, recoveredAt, func(at monotime.Time) { fillLossSlots(a.brutal, at, 99, 1) })
	require.Equal(t, autoModeBBR, a.currentMode())
	require.Equal(t, uint8(1), a.flapStreak)
	require.Equal(t, 2*autoUpgradeHold, a.upgradeHold(), "抖动一次，确认时长翻倍")

	// 冷却结束后重新出现 8% 丢包：3s 确认期内不得再进。
	back := recoveredAt.Add(autoCooldown)
	fillLossSlots(a.brutal, back, 92, 8)
	a.evaluate(back)
	half := back.Add(autoUpgradeHold)
	holdAuto(a, back, half, func(at monotime.Time) { fillLossSlots(a.brutal, at, 92, 8) })
	require.Equal(t, autoModeBBR, a.currentMode(), "确认时长翻倍后 1.5s 不足以再进")

	end := back.Add(2 * autoUpgradeHold)
	holdAuto(a, half, end, func(at monotime.Time) { fillLossSlots(a.brutal, at, 92, 8) })
	require.Equal(t, autoModeBrutal, a.currentMode())
}

// 接管活过抖动窗口再回退说明入场有效：计数清零，确认时长回到 1.5s。
func TestAutoFlapStreakResetsAfterLongSession(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.mode = autoModeBrutal
	a.flapStreak = 2
	t0 := monotime.Now()
	a.lastSwitch = t0.Add(-(autoRecoverFlapWindow + time.Second))

	fillLossSlots(a.brutal, t0, 99, 1)
	a.evaluate(t0)
	holdAuto(a, t0, t0.Add(autoRecoverHold), func(at monotime.Time) { fillLossSlots(a.brutal, at, 99, 1) })

	require.Equal(t, autoModeBBR, a.currentMode())
	require.Zero(t, a.flapStreak, "活过抖动窗口的接管必须清零")
	require.Equal(t, autoUpgradeHold, a.upgradeHold())
}

// 确认时长单调、封顶：连续抖动最多把 1.5s 抬到 12s。
func TestAutoUpgradeHoldScalesWithFlapStreak(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	for streak, want := range map[uint8]time.Duration{
		0: autoUpgradeHold,
		1: 3 * time.Second,
		2: 6 * time.Second,
		3: autoUpgradeHoldMax,
		4: autoUpgradeHoldMax,
	} {
		a.flapStreak = streak
		require.Equal(t, want, a.upgradeHold(), "streak=%d", streak)
	}
}

// 高丢包但投递远高于接管前的 BBR：这是 ackRate 补偿在起作用，不能按拥塞退回。
func TestAutoKeepsBrutalWhenDeliveredBeatsEntry(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(45)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 230 * time.Millisecond, minRTT: 228 * time.Millisecond})
	a.mode = autoModeBrutal
	a.entryDelivered = config.MbpsToBPS(4)
	t0 := monotime.Now()
	a.lastSwitch = t0.Add(-2 * time.Minute)

	// 47% 丢包、投递 31 Mbps：丢包高于 40% 的阈值，但收益是 7 倍。
	for _, at := range []time.Duration{0, autoCongestionHold + time.Second} {
		fillLossSlotsBytes(a.brutal, t0.Add(at), 530, 470, config.MbpsToBPS(31))
		a.evaluate(t0.Add(at))
	}

	require.Equal(t, autoModeBrutal, a.currentMode(), "投递远高于接管前时不得按丢包退出")
	require.True(t, a.congestionSince.IsZero(), "判成拥塞前不得累积拥塞计时")
}

// 高丢包且投递没比接管前更高：这才该回 BBR。
func TestAutoExitsOnHighLossWithoutDeliveredGain(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(45)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 230 * time.Millisecond, minRTT: 228 * time.Millisecond})
	a.mode = autoModeBrutal
	a.entryDelivered = config.MbpsToBPS(20)
	t0 := monotime.Now()
	a.lastSwitch = t0.Add(-2 * time.Minute)

	fillLossSlotsBytes(a.brutal, t0, 530, 470, config.MbpsToBPS(18))
	a.evaluate(t0)
	holdAuto(a, t0, t0.Add(autoCongestionHold), func(at monotime.Time) {
		fillLossSlotsBytes(a.brutal, at, 530, 470, config.MbpsToBPS(18))
	})

	require.Equal(t, autoModeBBR, a.currentMode(), "丢包高且投递没有增量时必须退出")
}

// 用 estimate 判"目标配得太低"只在链路干净时成立：lossy 链路上 estimate 是窗口峰值
// （服务端实测 est=104 Mbps、实际投递 40 Mbps 上下），按它退出等于把刚恢复的投递丢掉。
func TestAutoKeepsBrutalOnLowTargetWhenLinkIsLossy(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(45)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.mode = autoModeBrutal
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(104) }
	t0 := monotime.Now()
	a.lastSwitch = t0.Add(-2 * time.Minute)

	// 30% 丢包：estimate 是 target 的 2.3 倍，但链路不干净，不得按"目标太低"退出。
	for _, at := range []time.Duration{0, 5 * time.Second, 12 * time.Second} {
		fillLossSlotsBytes(a.brutal, t0.Add(at), 70, 30, config.MbpsToBPS(34))
		a.evaluate(t0.Add(at))
	}
	require.Equal(t, autoModeBrutal, a.currentMode(), "有丢包时 estimate 不足以证明目标配低了")

	// 干净窗口持续整个确认期：这时 estimate 可信，按"目标配得太低"回 BBR。
	clean := t0.Add(30 * time.Second)
	fillLossSlotsBytes(a.brutal, clean, 99, 1, config.MbpsToBPS(34))
	a.evaluate(clean)
	holdAuto(a, clean, clean.Add(autoTargetLowHold), func(at monotime.Time) {
		fillLossSlotsBytes(a.brutal, at, 99, 1, config.MbpsToBPS(34))
	})
	require.Equal(t, autoModeBBR, a.currentMode())
}

// 应用受限时投递低不说明链路被压塌：starved 接管不得启动计时；放开后同一窗口必须能接管。
func TestAutoNoStarvedTakeoverWhenAppLimited(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	spy := &reseedBBR{appLimited: true}
	a.bbr = spy

	t0 := monotime.Now()
	// 目标 200 Mbps ≥ 投递 10 Mbps × 2.5，样本充足、零丢包，唯一不满足的是应用受限。
	fillLossSlotsBytes(a.brutal, t0, 100, 0, config.MbpsToBPS(10))
	a.evaluate(t0)
	require.True(t, a.starvedSince.IsZero(), "应用受限时不得启动接管计时")

	spy.appLimited = false
	t1 := t0.Add(autoStarvedHold)
	fillLossSlotsBytes(a.brutal, t1, 100, 0, config.MbpsToBPS(10))
	a.evaluate(t1)
	require.False(t, a.starvedSince.IsZero(), "不再受限后必须开始计时")
	t2 := t1.Add(autoStarvedHold)
	holdAuto(a, t1, t2, func(at monotime.Time) {
		fillLossSlotsBytes(a.brutal, at, 100, 0, config.MbpsToBPS(10))
	})
	require.Equal(t, autoModeBrutal, a.currentMode())
}

// span 只算有样本的秒数：稀疏突发按"活跃秒的速率"读，不能拿 5 秒平均把一秒 100 Mbps 的
// 突发摊成 20 Mbps，进而误判成"被压塌"。
func TestAutoStarvedUsesActiveSecondRate(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})

	t0 := monotime.Now()
	sec := int64(time.Duration(t0) / time.Second)
	a.brutal.slots[sec%brutalSlotCount] = brutalSlot{timestamp: sec, ackCount: 100, ackBytes: config.MbpsToBPS(100)}
	a.evaluate(t0)
	require.True(t, a.starvedSince.IsZero(), "一秒跑出 100 Mbps 的突发不是被压塌（目标只有 200 Mbps）")
}

// 目标顶到上限（1.25×estimate）且没有投递增益时，自造丢包约 1 - 0.7/1.25 = 44%：退出阈值
// 必须仍然够得着，否则"目标在上限处空转"的连接永远退不出去。
func TestAutoExitsAtTargetCapWithNoGain(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(40) } // 目标上限 1.25×40 = 50 = target
	a.mode = autoModeBrutal
	a.entryDelivered = config.MbpsToBPS(40) // 接管前 BBR 就跑到 40：brutal 没有增益
	t0 := monotime.Now()
	a.lastSwitch = t0.Add(-2 * time.Minute)

	// 饱和：容量 40 Mbps、发送 = 50/0.7 ≈ 71 Mbps → 丢包 44%、投递 40 Mbps。
	holdAuto(a, t0, t0.Add(autoCongestionHold), func(at monotime.Time) {
		fillLossSlotsBytes(a.brutal, at, 56, 44, config.MbpsToBPS(40))
	})

	require.Equal(t, autoModeBBR, a.currentMode(), "目标在上限、没有增益时高丢包必须还能触发退出")
}

// 应用受限时 delivered 低于入场值只反映需求下降，不能据此判 brutal 没增益。
// 复现现场日志：target 45、丢包 43.5%、投递 11、入场 15，实际发送约 20 Mbps（pacing 预算约 64）。
func TestAutoKeepsBrutalWhenPacingNotSaturated(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(45)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 210 * time.Millisecond, minRTT: 207 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(86) }
	a.mode = autoModeBrutal
	a.entryDelivered = config.MbpsToBPS(15)
	t0 := monotime.Now()
	a.lastSwitch = t0.Add(-2 * time.Minute)

	for _, at := range []time.Duration{0, autoCongestionHold} {
		fillLossSlotsWith(a.brutal, t0.Add(at), 565, 435, config.MbpsToBPS(11), config.MbpsToBPS(20))
		a.evaluate(t0.Add(at))
	}

	require.Equal(t, autoModeBrutal, a.currentMode(), "实际发送远未达到 pacing 预算时，高丢包不得按无增益退出")
	require.True(t, a.congestionSince.IsZero(), "应用受限时不得开始拥塞计时")
}

// 事件间隔达到静默阈值时各 hold 计时必须归零：空闲前攒下的确认不能靠静默时间在
// 下一个事件上直接兑现。覆盖 upgrade/starved/congestion/recover/lowTarget/capRaise。
func TestAutoHoldsResetAfterEventIdleGap(t *testing.T) {
	t.Parallel()

	t.Run("upgrade", func(t *testing.T) {
		t.Parallel()
		a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
		a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
		a.bbrEstimate = func() uint64 { return config.MbpsToBPS(50) }

		t0 := monotime.Now()
		fillLossSlots(a.brutal, t0, 88, 12)
		a.evaluate(t0)
		require.False(t, a.upgradeSince.IsZero())

		t1 := t0.Add(autoUpgradeHold + time.Second)
		fillLossSlots(a.brutal, t1, 88, 12)
		a.evaluate(t1)
		require.Equal(t, autoModeBBR, a.currentMode(), "空闲后的首个事件不得直接兑现升级确认期")
		require.Equal(t, t1, a.upgradeSince, "upgradeSince 必须从当前事件重新计时")
	})

	t.Run("starved", func(t *testing.T) {
		t.Parallel()
		a := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
		a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
		a.bbrEstimate = func() uint64 { return config.MbpsToBPS(1) }

		t0 := monotime.Now()
		fillLossSlotsBytes(a.brutal, t0, 100, 0, config.MbpsToBPS(1))
		a.evaluate(t0)
		require.False(t, a.starvedSince.IsZero())

		t1 := t0.Add(autoStarvedHold)
		fillLossSlotsBytes(a.brutal, t1, 100, 0, config.MbpsToBPS(1))
		a.evaluate(t1)
		require.Equal(t, autoModeBBR, a.currentMode(), "正好一个 hold 的静默不得直接触发饥饿接管")
		require.Equal(t, t1, a.starvedSince)
	})

	t.Run("congestion", func(t *testing.T) {
		t.Parallel()
		a := newAutoSender(newHandle(config.MbpsToBPS(45)), nil)
		a.SetRTTStatsProvider(fakeRTTStats{srtt: 230 * time.Millisecond, minRTT: 228 * time.Millisecond})
		a.mode = autoModeBrutal
		a.entryDelivered = config.MbpsToBPS(20)
		t0 := monotime.Now()
		a.lastSwitch = t0.Add(-2 * time.Minute)

		fillLossSlotsBytes(a.brutal, t0, 530, 470, config.MbpsToBPS(18))
		a.evaluate(t0)
		require.False(t, a.congestionSince.IsZero())

		t1 := t0.Add(autoCongestionHold)
		fillLossSlotsBytes(a.brutal, t1, 530, 470, config.MbpsToBPS(18))
		a.evaluate(t1)
		require.Equal(t, autoModeBrutal, a.currentMode(), "静默后的首个事件不得直接兑现拥塞保持期")
		require.Equal(t, t1, a.congestionSince)
	})

	t.Run("recover", func(t *testing.T) {
		t.Parallel()
		a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
		a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
		a.bbrEstimate = func() uint64 { return config.MbpsToBPS(50) }
		a.mode = autoModeBrutal
		t0 := monotime.Now()
		a.lastSwitch = t0.Add(-2 * time.Minute)

		fillLossSlots(a.brutal, t0, 99, 1)
		a.evaluate(t0)
		require.False(t, a.recoverSince.IsZero())

		t1 := t0.Add(autoRecoverHold)
		fillLossSlots(a.brutal, t1, 99, 1)
		a.evaluate(t1)
		require.Equal(t, autoModeBrutal, a.currentMode(), "空闲后的首个事件不得直接兑现 30s 恢复确认期")
		require.Equal(t, t1, a.recoverSince)
	})

	t.Run("low target", func(t *testing.T) {
		t.Parallel()
		a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
		a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
		a.bbrEstimate = func() uint64 { return config.MbpsToBPS(400) }
		a.mode = autoModeBrutal
		t0 := monotime.Now()
		a.lastSwitch = t0.Add(-2 * time.Minute)

		fillLossSlots(a.brutal, t0, 99, 1)
		a.evaluate(t0)
		require.False(t, a.lowTargetSince.IsZero())

		t1 := t0.Add(autoTargetLowHold)
		fillLossSlots(a.brutal, t1, 99, 1)
		a.evaluate(t1)
		require.Equal(t, autoModeBrutal, a.currentMode(), "空闲后的首个事件不得直接兑现目标过低确认期")
		require.Equal(t, t1, a.lowTargetSince)
	})

	t.Run("cap raise", func(t *testing.T) {
		t.Parallel()
		a := newAutoSender(newHandle(config.MbpsToBPS(45)), nil)
		a.SetRTTStatsProvider(fakeRTTStats{srtt: 224 * time.Millisecond, minRTT: 220 * time.Millisecond})
		a.mode = autoModeBrutal
		t0 := monotime.Now()
		a.lastSwitch = t0.Add(-2 * time.Minute)
		a.handle.SetCapBPS(config.MbpsToBPS(20))
		capped := a.handle.TargetBPS()

		fillLossSlotsBytes(a.brutal, t0, 88, 12, config.MbpsToBPS(35))
		a.evaluate(t0)
		require.False(t, a.capRaiseSince.IsZero())

		t1 := t0.Add(3 * time.Second)
		fillLossSlotsBytes(a.brutal, t1, 88, 12, config.MbpsToBPS(35))
		a.evaluate(t1)
		require.Equal(t, capped, a.handle.TargetBPS(), "静默不能把 cap 的抬升计时当连续观察")
		require.Equal(t, t1, a.capRaiseSince)
	})

	t.Run("starved cap", func(t *testing.T) {
		t.Parallel()
		a := newAutoSender(newHandle(config.MbpsToBPS(45)), nil)
		a.SetRTTStatsProvider(fakeRTTStats{srtt: 224 * time.Millisecond, minRTT: 220 * time.Millisecond})
		a.mode = autoModeBrutal
		a.starvedEntry = true
		a.handle.SetCapBPS(config.MbpsToBPS(20))
		capped := a.handle.TargetBPS()

		t0 := monotime.Now()
		fillLossSlots(a.brutal, t0, 100, 0)
		a.evaluate(t0)
		require.False(t, a.starvedCapSince.IsZero())

		t1 := t0.Add(3 * time.Second)
		fillLossSlots(a.brutal, t1, 100, 0)
		a.evaluate(t1)
		require.Equal(t, capped, a.handle.TargetBPS(), "静默不能直接兑现翻倍间隔")
		require.Equal(t, t1, a.starvedCapSince)
	})

	t.Run("starved cap short idle", func(t *testing.T) {
		t.Parallel()
		a := newAutoSender(newHandle(config.MbpsToBPS(45)), nil)
		a.SetRTTStatsProvider(fakeRTTStats{srtt: 50 * time.Millisecond, minRTT: 45 * time.Millisecond})
		a.mode = autoModeBrutal
		a.starvedEntry = true
		a.handle.SetCapBPS(config.MbpsToBPS(20))
		capped := a.handle.TargetBPS()

		t0 := monotime.Now()
		fillLossSlots(a.brutal, t0, 100, 0)
		a.evaluate(t0)
		require.False(t, a.starvedCapSince.IsZero())

		// 1s 虽超过 250ms 的翻倍保持期，但已超过事件静默阈值，同样不能兑现。
		t1 := t0.Add(time.Second)
		fillLossSlots(a.brutal, t1, 100, 0)
		a.evaluate(t1)
		require.Equal(t, capped, a.handle.TargetBPS(), "短于旧 2s 阈值的空闲也不能兑现翻倍保持期")
		require.Equal(t, t1, a.starvedCapSince)
	})
}

// 非 link_clear 的长会话退出同样必须复位 flapStreak（接管存活超过抖动窗口即有效）。
func TestAutoFlapStreakResetsOnLongNonLinkClearExit(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(45)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 230 * time.Millisecond, minRTT: 228 * time.Millisecond})
	a.mode = autoModeBrutal
	a.entryDelivered = config.MbpsToBPS(20)
	a.flapStreak = 2
	t0 := monotime.Now()
	a.lastSwitch = t0.Add(-(autoRecoverFlapWindow + time.Second))

	holdAuto(a, t0, t0.Add(autoCongestionHold), func(at monotime.Time) {
		fillLossSlotsBytes(a.brutal, at, 530, 470, config.MbpsToBPS(18))
	})
	require.Equal(t, autoModeBBR, a.currentMode())
	require.Zero(t, a.flapStreak, "非 link_clear 的长会话退出同样必须复位抖动计数")
}

// 窗口内的非 link_clear 退出既不加也不减：flapStreak 只记录 link_clear 抖动。
func TestAutoFlapStreakKeptOnShortNonLinkClearExit(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(45)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 230 * time.Millisecond, minRTT: 228 * time.Millisecond})
	a.mode = autoModeBrutal
	a.entryDelivered = config.MbpsToBPS(20)
	a.flapStreak = 2
	t0 := monotime.Now()
	a.lastSwitch = t0.Add(-5 * time.Second)

	holdAuto(a, t0, t0.Add(autoCooldown+autoCongestionHold), func(at monotime.Time) {
		fillLossSlotsBytes(a.brutal, at, 530, 470, config.MbpsToBPS(18))
	})
	require.Equal(t, autoModeBBR, a.currentMode())
	require.Equal(t, uint8(2), a.flapStreak)
}

// ProbeRTT 的最小窗口是主动排空，auto 的 recovery 钉窗重播种不得在 ProbeRTT 里触发；
// 同一状态离开 ProbeRTT 后仍必须正常重播种。
func TestAutoDoesNotReseedProbeRttAsStalled(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	a.SetRTTStatsProvider(fakeRTTStats{srtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond})
	a.bbrEstimate = func() uint64 { return config.MbpsToBPS(100) }
	spy := &reseedBBR{cwnd: 6 << 10, inRecovery: true, inProbeRtt: true}
	a.bbr = spy

	t0 := monotime.Now()
	keepSending := func(at monotime.Time) { a.sentSinceEvent = true }
	probeEnd := t0.Add(autoBBRStallHold + time.Second)
	holdAuto(a, t0, probeEnd, keepSending)
	require.Zero(t, spy.resets, "ProbeRTT 的最小窗口是主动排空，不是 recovery 钉窗")

	spy.inProbeRtt = false
	holdAuto(a, probeEnd, probeEnd.Add(autoBBRStallHold+time.Second), keepSending)
	require.Equal(t, 1, spy.resets, "离开 ProbeRTT 后 recovery 钉窗仍需识别并重播种")
}

// peer 下调 raw target 时 growStarvedCap 会把 cap 重算回 raw（实际是降不是爬坡），不能算作 ramp 进度。
func TestStarvedRetryBackoffIgnoresPeerCapDrop(t *testing.T) {
	t.Parallel()

	a := newAutoSender(newHandle(config.MbpsToBPS(200)), nil)
	a.starvedStart = config.MbpsToBPS(10)
	a.handle.SetCapBPS(config.MbpsToBPS(100))
	a.handle.SetPeerBPS(config.MbpsToBPS(5))
	a.starvedCapSince = monotime.Now().Add(-a.starvedGrowHold())
	a.growStarvedCap(monotime.Now(), 0, brutalMinSamples)
	require.Equal(t, config.MbpsToBPS(5), a.handle.CapBPS())
	require.Equal(t, autoStarvedRetryBackoffProbe, a.starvedRetryBackoff(), "peer 下调导致的 cap 重算不算已爬坡")
}

func TestAutoEventIdleGapFollowsSmoothedRTT(t *testing.T) {
	t.Parallel()

	noRTT := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	require.Equal(t, autoEventIdleMin, noRTT.eventIdleGap())

	slow := newAutoSender(newHandle(config.MbpsToBPS(50)), nil)
	slow.SetRTTStatsProvider(fakeRTTStats{srtt: 1500 * time.Millisecond, minRTT: 1200 * time.Millisecond})
	require.Equal(t, 3*time.Second, slow.eventIdleGap())
}
