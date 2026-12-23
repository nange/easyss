package connpool

import (
	"testing"
	"time"

	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/require"
)

// h2Sched 取引擎背后的 h2 调度器：这几条测试要直接读写它的池与锁。
func h2Sched(t *testing.T, pt *poolTransport) *h2Scheduler {
	t.Helper()
	s, ok := pt.sched.(*h2Scheduler)
	require.True(t, ok, "scheduler = %T, want *h2Scheduler", pt.sched)
	return s
}

// newH2 用默认形状参数构建 h2 传输层：多数测试只关心共享参数。
func newH2(cfg Config) (transport.Transport, error) { return NewH2(H2Config{Config: cfg}) }

// acquireSlot 只取槽位，丢弃调度器返回的副作用事件；测试显式检查槽位状态。
func acquireSlot(s scheduler, priority bool) *transportSlot {
	slot, _ := s.Acquire(acquireRequest{priority: priority})
	return slot
}

func acquireProbeSlot(s scheduler, priority bool) *transportSlot {
	slot, _ := s.Acquire(acquireRequest{priority: priority, probe: true})
	return slot
}

// applySchedEventsForTest 用零值引擎执行策略事件，等同于 poolTransport 在锁外处理它们。
func applySchedEventsForTest(events []schedEvent) {
	(&poolTransport{}).applySchedEvents(events, transport.OpenRequest{})
}

// tickSched / closeIdleSched 调用策略并把事件交给零值引擎执行，等同生产路径。
func tickSched(s scheduler, now time.Time, interval time.Duration) {
	applySchedEventsForTest(s.Tick(now, interval))
}

func closeIdleSched(s scheduler) {
	applySchedEventsForTest(s.CloseIdle())
}

// evaluateProbesForTest 执行健康探测规划并把探测事件交给零值引擎同步跑完。
func evaluateProbesForTest(lc *h2Health, linkOK bool) {
	applySchedEventsForTest(lc.evaluateProbes(linkOK))
}

// setPoolAlive 模拟适配器经 Gen 上报的池存活缓存，不拨真实连接。
func setPoolAlive(s *transportSlot, alive bool) {
	if gen := s.generation(); gen != nil {
		gen.poolAlive.Store(alive)
	}
}
