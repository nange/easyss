package connpool

import (
	"context"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/stats"
)

// h2Health 驱动每个槽位的健康评估与连接轮换。
type h2Health struct {
	sched        *h2Scheduler
	connLifetime time.Duration
	connMaxBytes int64
	// net/http 的空闲连接阈值（墙钟口径）：挂起跳变后，空闲超过它的连接会被 h2 判成
	// tooIdle 拒绝复用，留着只会让下一个请求在同一代里再拨一条。
	idleTimeout time.Duration

	// 为 nil 时禁用主动探测（未配置令牌）。
	probeFunc func(ctx context.Context, slot *transportSlot) (speedBps float64, verdict probeVerdict)

	slowRTT *slowRTTLogLimiter

	// 探测状态，仅由健康循环 goroutine 访问。
	probeUnsupported bool // 服务端不提供 /v3/probe：回退为仅被动检测
	unsupportedCount int  // 已观察到的 unsupported 结论次数

}

// tick 是一个健康周期：降级评估、轮换与探测。
func (lc *h2Health) tick(interval time.Duration) []schedEvent {
	return lc.evaluate(interval)
}

// onSuspend 处理一次系统挂起：先重置吞吐采样基线（挂起期间的零吞吐不是降级证据），
// 再退役越过 h2 空闲阈值的空闲连接，最后把仍有连接信号的槽位标记为待复核。
func (lc *h2Health) onSuspend(now time.Time) (events []schedEvent, armed, retired int) {
	slots := lc.sched.occupiedSlots()
	for _, ls := range slots {
		ls.Slot.resetHeavyBaseline()
	}
	events, retired = lc.retireIdlePastH2Timeout(now)
	armed = armSuspects(slots, lc.probeFunc != nil)
	return events, armed, retired
}

// retireIdlePastH2Timeout 退役"h2 已经不会复用"的空闲连接：net/http 用墙钟算 tooIdle，
// 睡眠跳变会让休眠前就空闲的连接越过阈值。留到开流时，它只会让同一代里再拨一条。
func (lc *h2Health) retireIdlePastH2Timeout(now time.Time) (events []schedEvent, retired int) {
	if lc.idleTimeout <= 0 {
		return nil, 0
	}
	for _, ls := range lc.sched.occupiedSlots() {
		s := ls.Slot
		gen := s.generation()
		if gen == nil || s.inUse() || s.idleFor(now) <= lc.idleTimeout {
			continue
		}
		if ev, ok := s.retireIdleConn(gen); ok {
			events = append(events,
				ev,
				schedLogEvent{
					level: schedLogInfo,
					msg:   "[TRANSPORT] idle connection retired",
					args:  []any{"slot", s.idx, "active_streams", s.active.Load(), "reason", "suspend outlived h2 idle timeout"},
				})
			retired++
		}
	}
	return events, retired
}

func (lc *h2Health) evaluate(interval time.Duration) []schedEvent {
	var events []schedEvent
	// 拥塞链路上每条连接都慢，标记或退役只会增加握手抖动，因此降级检测以健康的 RTT 为前提；
	// 轮换与 RTT 无关，始终执行。
	linkOK := stats.Collect().AvgRTT() <= config.DegradedMaxRTT

	for _, pool := range []*slotPool{lc.sched.priority, lc.sched.bulk} {
		// shrink 和 retire 在写锁下交换删除槽位，遍历活跃区间必须持读锁。
		lc.sched.mu.RLock()
		live := int(pool.liveCount.Load())
		slots := make([]*transportSlot, live)
		copy(slots, pool.slots[:live])
		lc.sched.mu.RUnlock()

		for i, s := range slots {
			// 健康决策绑定到评估开始时的代：执行侧再用 genMu 校验仍是该代，避免把针对
			// 旧连接的决定作用到并发安装的后继代上。
			gen := s.generation()
			connSeq := s.connSeq.Load()
			lc.evaluateSlotHealth(i, s, interval, linkOK)
			events = append(events, lc.evaluateRotation(i, s)...)
			if linkOK && s.degraded.Load() && !s.inUse() {
				events = append(events, lc.retire(i, s, gen, connSeq)...)
			}
		}
	}

	events = append(events, lc.evaluateProbes(linkOK)...)
	return events
}

// probeStateStale 报告探测状态是否属于已经不在的那条连接。
func (s *transportSlot) probeStateStale() bool {
	return s.probeConn != nil && s.probeConn != s.connIdentity()
}

// resetProbeState 作废探测状态：嫌疑、退避与静默期都只对被探测的那条连接成立。
func (s *transportSlot) resetProbeState() {
	s.probeConn = nil
	s.suspected = false
	s.clearProbeProgress()
	s.probeHoldUntil = time.Time{}
	s.lastProbeAt = time.Time{}
}

// clearProbeProgress 清零"连续慢探测/inconclusive"的计数：空闲与恢复都不属于该序列。
func (s *transportSlot) clearProbeProgress() {
	s.probeLowCycles = 0
	s.probeBackoff = 0
}

func (lc *h2Health) evaluateSlotHealth(idx int, s *transportSlot, interval time.Duration, linkOK bool) {
	s.sampleMu.Lock()
	defer s.sampleMu.Unlock()
	if s.probeStateStale() {
		s.resetProbeState()
	}
	if s.heavy.Load() == 0 {
		s.lastHeavy = 0
		s.suspected = false
		s.clearProbeProgress()
		return
	}
	if s.lastHeavy == 0 {
		// 自空闲以来第一条 heavy 流：之前小流的字节数不得进入第一个样本。
		s.lastHeavy = 1
		s.lastBytes = s.bytesRecv.Load()
		s.lowCycles = 0
		s.recoverCycles = 0
		return
	}
	if !linkOK {
		// 低吞吐是链路属性而非连接损坏：推进基线并冻结计数器。
		s.lastBytes = s.bytesRecv.Load()
		return
	}
	if time.Now().Before(s.probeHoldUntil) {
		// 探测刚判定这条连接无责：慢吞吐只能归因于源站，推进基线且不累计慢周期。
		s.lastBytes = s.bytesRecv.Load()
		return
	}

	now := s.bytesRecv.Load()
	perSec := int64(interval / time.Second)
	if perSec <= 0 {
		perSec = 1
	}
	throughput := (now - s.lastBytes) / perSec
	s.lastBytes = now

	if throughput >= int64(config.DegradedThroughputThreshold) {
		s.lowCycles = 0
		s.suspected = false
		s.clearProbeProgress()
		if s.degraded.Load() {
			s.recoverCycles++
			if s.recoverCycles >= config.DegradedRecoverCycles {
				s.degraded.Store(false)
				s.recoverCycles = 0
				log.Info("[TRANSPORT] slot recovered", "slot", idx, "throughput_kb_s", throughput/1024)
			}
		}
		return
	}

	s.recoverCycles = 0
	s.lowCycles++
	if s.lowCycles >= config.DegradedPersistCycles && !s.degraded.Load() {
		s.lowCycles = 0
		if lc.probeUnsupported || lc.probeFunc == nil {
			s.degraded.Store(true)
			stats.RecordSlotDegraded()
			log.Info("[TRANSPORT] slot degraded", "slot", idx, "throughput_kb_s", throughput/1024)
		} else {
			s.suspected = true
			s.probeConn = s.connIdentity()
		}
	}
}

func (lc *h2Health) evaluateProbes(linkOK bool) []schedEvent {
	if !linkOK || lc.probeUnsupported || lc.probeFunc == nil {
		return nil
	}

	now := time.Now()
	probed := 0
	var events []schedEvent
	for _, pool := range []*slotPool{lc.sched.priority, lc.sched.bulk} {
		lc.sched.mu.RLock()
		live := int(pool.liveCount.Load())
		slots := make([]*transportSlot, live)
		copy(slots, pool.slots[:live])
		lc.sched.mu.RUnlock()

		for i := 0; i < len(slots) && probed < config.ProbeMaxPerInterval; i++ {
			s := slots[i]
			if s.probeStateStale() {
				s.resetProbeState()
			}
			if !s.suspected || s.degraded.Load() {
				continue
			}
			if !s.hasConnSignal() {
				// 连接身份未登记且池也没有存活连接：嫌疑已失去对象，一并作废；池仍存活则继续。
				s.resetProbeState()
				continue
			}
			if now.Sub(s.lastProbeAt) < probeCooldown(s.probeBackoff) {
				continue
			}
			events = append(events, healthProbeEvent{health: lc, idx: i, slot: s, now: now})
			probed++
		}
	}
	return events
}

// probeCooldown 让得不出结论的探测按连续次数翻倍退避：非 200 与传输错误都会一直得不出
// 结论，只有 ProbeCooldown 的话同一槽位会无限重试。上限的代价是瞬时非 200 最多换来 10
// 分钟的确认延迟；inconclusive 本身不会触发降级，因此只是检测延迟。
func probeCooldown(backoff int) time.Duration {
	d := config.ProbeCooldown
	for i := 0; i < backoff && d < config.ProbeMaxBackoff; i++ {
		d *= 2
	}
	return min(d, config.ProbeMaxBackoff)
}

// unsupported 累计两次才回退为仅被动检测：单次可能是服务端的瞬时故障。
func (lc *h2Health) probeSlot(idx int, s *transportSlot, now time.Time) {
	conn := s.connIdentity()
	if !s.hasConnSignal() {
		s.resetProbeState()
		return
	}
	gen := s.generation()

	ctx, cancel := context.WithTimeout(context.Background(), config.ProbeTimeout)
	defer cancel()

	speed, verdict := lc.probeFunc(ctx, s)
	stats.RecordSlotProbeGet()
	if s.generation() != gen || s.connIdentity() != conn {
		// 探测期间换了连接或换代：结论属于旧对象，不能记到新对象头上。
		s.resetProbeState()
		return
	}
	s.probeConn = conn
	s.lastProbeAt = now
	// 退避只累计连续的"得不出结论"。
	if verdict == probeInconclusive {
		s.probeBackoff++
	} else {
		s.probeBackoff = 0
	}

	switch verdict {
	case probeFast:
		s.probeLowCycles = 0
		s.suspected = false
		s.probeHoldUntil = now.Add(config.ProbeHoldWindow)
	case probeSlow:
		stats.RecordSlotProbeSlow()
		s.probeLowCycles++
		if s.probeLowCycles >= config.ProbeConfirmCycles {
			s.probeLowCycles = 0
			s.suspected = false
			s.degraded.Store(true)
			stats.RecordSlotDegraded()
			log.Info("[TRANSPORT] slot degraded", "slot", idx, "probe_kb_s", int64(speed)/1024)
		}
	case probeUnsupported:
		lc.unsupportedCount++
		if lc.unsupportedCount >= 2 {
			lc.probeUnsupported = true
			stats.RecordSlotProbeUnsupported()
			log.Info("[TRANSPORT] server does not serve /v3/probe, falling back to passive detection")
		}
	case probeInconclusive:
	}
}

// 标记 expiring 后只在 idle 时收尾，绝不打断在飞流。
func (lc *h2Health) evaluateRotation(idx int, s *transportSlot) []schedEvent {
	// 先捕获代再读槽位状态：产生的关闭/收尾事件必须属于做出判定时的那一代。
	gen := s.generation()
	if s.expiring.Load() {
		if gen == nil {
			if s.inUse() {
				return nil
			}
			s.expiring.Store(false)
			s.expireAt.Store(0)
			s.connBytes.Store(0)
			return []schedEvent{
				schedStatEvent{kind: statConnRotated},
				schedLogEvent{level: schedLogInfo, msg: "[TRANSPORT] connection rotated", args: []any{"slot", idx}},
			}
		}
		seq, idle := s.rotationSnapshot()
		if !idle || !s.isCurrentActive(gen) {
			return nil
		}
		// 轮换标记与期限保留到精确代的空闲回收执行完毕，期间槽位继续不可选；若有新流
		// 在清理期间获取槽位，完成事件会因序号变化而放弃清除，等下一轮空闲再收尾。
		return []schedEvent{
			closeIdleEvent{slot: s, gen: gen},
			finishRotationEvent{slot: s, gen: gen, seq: seq},
			schedStatEvent{kind: statConnRotated},
			schedLogEvent{level: schedLogInfo, msg: "[TRANSPORT] connection rotated", args: []any{"slot", idx}},
		}
	}
	if gen == nil || !s.isCurrentActive(gen) {
		return nil
	}
	if lc.rotationDue(s, time.Now()) {
		s.expiring.Store(true)
		return []schedEvent{schedLogEvent{level: schedLogInfo, msg: "[TRANSPORT] slot connection expiring", args: []any{"slot", idx}}}
	}
	return nil
}

func (lc *h2Health) rotationDue(s *transportSlot, now time.Time) bool {
	return rotator{connLifetime: lc.connLifetime, connMaxBytes: lc.connMaxBytes}.due(s, now)
}

func (lc *h2Health) retire(idx int, s *transportSlot, expected *slotTransport, connSeq uint64) []schedEvent {
	old := lc.sched.retireSlot(s, expected, connSeq)
	if old == nil {
		return nil
	}
	// 退役的槽位留在预分配数组里等下次扩容；旧代由槽位所有者关闭。
	return []schedEvent{
		retireGenEvent{gen: old, closeIdle: true},
		schedStatEvent{kind: statSlotRetiredDegraded},
		schedLogEvent{level: schedLogInfo, msg: "[TRANSPORT] slot retired (degraded)", args: []any{"slot", idx}},
	}
}
