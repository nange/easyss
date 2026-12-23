package connpool

import (
	"testing"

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
