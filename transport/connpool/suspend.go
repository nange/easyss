package connpool

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport"
)

// suspendOrigin 必须由 time.Now() 产生：time.Time.Sub 只在两边都带单调读数时才走单调钟，
// 用零值会让 suspendOffset 恒为零，检测静默失效。
var suspendOrigin = time.Now()

// suspendOffset 返回一次采样的标量：墙钟 UnixNano 减相对 suspendOrigin 的单调读数。只存这一个
// 标量：分开存会在并发采样时撕裂出负离差。
func suspendOffset(now time.Time) int64 {
	return now.Round(0).UnixNano() - now.Sub(suspendOrigin).Nanoseconds()
}

// suspendBaselineUnset 取零值：真实的 suspendOffset 是 1e18 量级的正数，不会落到 0。
const suspendBaselineUnset = 0

// suspendSampler 用"墙钟推进 − 单调钟推进"的离差识别挂起：Go 的单调钟在系统睡眠、VM 暂停
// 时冻结，墙钟照走；用 ticker 的实到间隔测不到。判据有假阳性，调用方绝不能据此判死在飞流，
// 只能退役已越过空闲阈值、不可能再被复用的空闲连接，或标记待复核。
type suspendSampler struct {
	baseline atomic.Int64
}

func (s *suspendSampler) sample(now time.Time) (divergence time.Duration, ok bool) {
	return s.sampleOffset(suspendOffset(now))
}

// sampleOffset 的 CAS 保证"一次挂起只记账一次"：第二个采样者量到的区间里没有挂起。
func (s *suspendSampler) sampleOffset(offset int64) (divergence time.Duration, ok bool) {
	for {
		prev := s.baseline.Load()
		if prev == suspendBaselineUnset {
			if s.baseline.CompareAndSwap(prev, offset) {
				return 0, false
			}
			continue
		}
		if !s.baseline.CompareAndSwap(prev, offset) {
			continue // 另一个采样者先认领了这次推进
		}
		return time.Duration(offset - prev), true
	}
}

// observeSuspend 采样一次墙钟/单调钟离差，识别到挂起后交给调度器处理。开流路径与健康循环
// 共用同一个采样器："一次挂起只记账一次"由采样器的 CAS 保证，第二个采样者量到的区间里没有挂起。
func (t *poolTransport) observeSuspend(now time.Time) {
	divergence, ok := t.suspend.sample(now)
	if !ok || divergence < config.SuspendDivergenceThreshold {
		return
	}
	stats.RecordSuspendDetected()

	var armed, retired int
	for _, ev := range t.sched.OnSuspend(now) {
		if summary, ok := ev.(suspendEvent); ok {
			armed, retired = summary.armed, summary.retired
			continue
		}
		t.applySchedEvents([]schedEvent{ev}, transport.OpenRequest{})
	}
	if armed > 0 {
		log.Info("[TRANSPORT] suspend detected, slots marked for reverify",
			"divergence", divergence.Round(time.Second),
			"suspects", armed,
			"retired_idle", retired)
		return
	}
	if retired > 0 {
		log.Info("[TRANSPORT] suspend detected, idle connections retired",
			"divergence", divergence.Round(time.Second),
			"retired_idle", retired)
		return
	}
	log.Debug("[TRANSPORT] suspend detected, no slot armed",
		"divergence", divergence.Round(time.Second))
}

// runHealth 驱动健康循环：h2 做降级评估/探测/轮换/退役，h3 只做轮换。
func (t *poolTransport) runHealth(ctx context.Context) {
	interval := config.HealthCheckInterval
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			now := time.Now()
			t.observeSuspend(now)
			t.applySchedEvents(t.sched.Tick(now, interval), transport.OpenRequest{})
			// 突发后没有新样本触发窗口滚动，被压掉的最后一批只能靠这里交代。
			t.slowRTT.flushDue(now)
		case <-ctx.Done():
			return
		}
	}
}
