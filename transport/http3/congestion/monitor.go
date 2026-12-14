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

// Snapshots 返回仍存活且有过样本的连接快照（limit 条为上限，其余只报数量），顺带清理已
// 关闭的连接。样本为 0 的连接只是握了手、还没发过数据；未认证连接也会被 Track，按连接数
// 线性放大日志在公网上不可接受。
func (m *Monitor) Snapshots(limit int) ([]Snapshot, int) {
	if m == nil {
		return nil, 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var snaps []Snapshot
	elided := 0
	for c, ctx := range m.tracked {
		if ctx.Err() != nil {
			delete(m.tracked, c)
			continue
		}
		s := c.Snapshot()
		if s.Samples == 0 {
			continue
		}
		if limit > 0 && len(snaps) >= limit {
			elided++
			continue
		}
		snaps = append(snaps, s)
	}
	return snaps, elided
}
