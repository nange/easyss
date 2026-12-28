package dns

import (
	"sync"
	"time"
)

// 全部内置 DNS 都失败后跳过它们的时间；冷却结束即允许一次重试，网络恢复后能被重新探测到。
const builtinDNSCoolDown = 3 * time.Minute

var (
	builtinDNSMu     sync.Mutex
	builtinDNSDown   bool
	builtinDNSDownAt time.Time
)

func BuiltinDNSAvailable() bool {
	builtinDNSMu.Lock()
	defer builtinDNSMu.Unlock()
	if !builtinDNSDown {
		return true
	}
	return time.Since(builtinDNSDownAt) >= builtinDNSCoolDown
}

func MarkBuiltinDNSUnavailable() {
	builtinDNSMu.Lock()
	builtinDNSDown = true
	builtinDNSDownAt = time.Now()
	builtinDNSMu.Unlock()
}

func MarkBuiltinDNSAvailable() {
	builtinDNSMu.Lock()
	builtinDNSDown = false
	builtinDNSMu.Unlock()
}

// 三个状态互斥，调用方必须用 switch 显式处理。
type BuiltinRoute uint8

const (
	// 熔断器健康：先试内置池，失败再回退系统 DNS。
	BuiltinRouteFirst BuiltinRoute = iota
	// 熔断生效且有系统兜底：直接用系统 DNS，不碰内置池。
	BuiltinRouteSkip
	// 熔断生效但没有任何系统兜底：无视冷却继续试内置池，否则冷却期会变成彻底中断
	// （Android 上系统 DNS 对应用不可见正是这种情形）。
	BuiltinRouteRetry
)

func (r BuiltinRoute) String() string {
	switch r {
	case BuiltinRouteSkip:
		return "skip-builtin"
	case BuiltinRouteRetry:
		return "retry-builtin"
	default:
		return "builtin-first"
	}
}

// hasFailover 必须惰性求值：健康路径不该为一次预解析付出系统 DNS 发现的代价。只有确实存在
// 兜底时才跳过内置池，否则冷却期内每一次解析都会在空列表上立刻失败。
func BuiltinRouteFor(hasFailover func() bool) BuiltinRoute {
	if BuiltinDNSAvailable() {
		return BuiltinRouteFirst
	}
	if hasFailover() {
		return BuiltinRouteSkip
	}
	return BuiltinRouteRetry
}
