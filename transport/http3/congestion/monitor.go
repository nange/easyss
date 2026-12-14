package congestion

import (
	"context"
	"sync"
)

// Monitor 汇总本进程内的 h3 控制器快照，供服务端周期日志复盘"入场/退出为什么这样判"：
// 客户端有 /stats，服务端没有。ConnContext 没有连接关闭回调，按 ctx 惰性清理。
type Monitor struct {
	mu      sync.Mutex
	tracked map[*Conn]context.Context
}

func NewMonitor() *Monitor {
	return &Monitor{tracked: make(map[*Conn]context.Context)}
}

// Track 登记一条已安装控制器的连接；ctx 用于判定连接是否仍然存活。
func (m *Monitor) Track(ctx context.Context, c *Conn) {
	if m == nil || c == nil || ctx == nil {
		return
	}
	m.mu.Lock()
	m.tracked[c] = ctx
	m.mu.Unlock()
}

// Snapshots 返回仍存活连接的快照，顺带丢掉已关闭的连接。
func (m *Monitor) Snapshots() []Snapshot {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Snapshot, 0, len(m.tracked))
	for c, ctx := range m.tracked {
		if ctx.Err() != nil {
			delete(m.tracked, c)
			continue
		}
		out = append(out, c.Snapshot())
	}
	return out
}
