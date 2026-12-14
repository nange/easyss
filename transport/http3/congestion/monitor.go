package congestion

import (
	"context"
	"reflect"
	"sort"
	"sync"
)

// Monitor 汇总本进程内的 h3 控制器快照，供服务端周期日志复盘"入场/退出为什么这样判"：
// 客户端有 /stats，服务端没有。ConnContext 没有连接关闭回调，按 ctx 惰性清理，条数由
// maxTracked 封顶。
type Monitor struct {
	mu      sync.Mutex
	tracked map[*Conn]context.Context
}

func NewMonitor() *Monitor {
	return &Monitor{tracked: make(map[*Conn]context.Context)}
}

// maxTracked 限制同时持有的连接数：未认证的握手连接也会被 Track，每条带着 BBR 采样器
// （几十 KB 量级），公网扫描下不能按连接速率线性吃内存。
const maxTracked = 256

// Track 登记一条已安装控制器的连接；ctx 用于判定连接是否仍然存活。满员时先腾位置：
// 已关闭的优先，其次是还没出样本的握手连接，有样本的活跃连接不会被挤掉。
func (m *Monitor) Track(ctx context.Context, c *Conn) {
	if m == nil || c == nil || ctx == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.tracked) >= maxTracked {
		m.evictLocked()
		if len(m.tracked) >= maxTracked {
			return
		}
	}
	m.tracked[c] = ctx
}

// evictLocked 腾出至少一个位置；调用方持锁。
func (m *Monitor) evictLocked() {
	for conn, ctx := range m.tracked {
		if ctx.Err() != nil {
			delete(m.tracked, conn)
		}
	}
	if len(m.tracked) < maxTracked {
		return
	}
	for conn := range m.tracked {
		if s := conn.Snapshot(); s.Samples == 0 {
			delete(m.tracked, conn)
			return
		}
	}
}

// Snapshots 返回仍存活且有过样本的连接快照（limit 条为上限，其余只报数量），顺带清理已
// 关闭的连接。样本为 0 的连接只是握了手、还没发过数据；未认证连接也会被 Track，按连接数
// 线性放大日志在公网上不可接受。
//
// 输出按"切过算法的优先、样本多的优先、指针定序"排好：map 迭代顺序随机，不排序时每周期
// 出线的连接都不一样，复盘时最想看的那条可能连续被排除在外。
func (m *Monitor) Snapshots(limit int) ([]Snapshot, int) {
	if m == nil {
		return nil, 0
	}
	type entry struct {
		conn *Conn
		snap Snapshot
	}
	m.mu.Lock()
	live := make([]entry, 0, len(m.tracked))
	for c, ctx := range m.tracked {
		if ctx.Err() != nil {
			delete(m.tracked, c)
			continue
		}
		s := c.Snapshot()
		if s.Samples == 0 {
			continue
		}
		live = append(live, entry{conn: c, snap: s})
	}
	m.mu.Unlock()

	sort.Slice(live, func(i, j int) bool {
		a, b := live[i], live[j]
		if a.snap.Switches != b.snap.Switches {
			return a.snap.Switches > b.snap.Switches
		}
		if a.snap.Samples != b.snap.Samples {
			return a.snap.Samples > b.snap.Samples
		}
		return reflect.ValueOf(a.conn).Pointer() < reflect.ValueOf(b.conn).Pointer()
	})

	capHint := len(live)
	if limit > 0 && limit < capHint {
		capHint = limit
	}
	snaps := make([]Snapshot, 0, capHint)
	elided := 0
	for i, e := range live {
		if limit > 0 && i >= limit {
			elided++
			continue
		}
		snaps = append(snaps, e.snap)
	}
	return snaps, elided
}
