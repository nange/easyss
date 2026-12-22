package failover

import "errors"

var (
	// errH3Unavailable 表示 h3 已被判定不可用（失败一次后进程内不再重试）。
	errH3Unavailable = errors.New("failover: h3 transport is unavailable")
	// errH2Unavailable 是 h2 判死期间向调用方回报的原因。
	errH2Unavailable = errors.New("failover: h2 transport is unavailable")
	// errInvalidated 是代理层在 InvalidateConn 成功后显式上报 PathDead 时携带的路径死亡信号。
	errInvalidated = errors.New("failover: the stream reported its connection dead")
	// errRetiredForRetry 是代理层在 RetireConn 成功后显式上报 PathUnresponsive 时携带的路径不可用信号。
	errRetiredForRetry = errors.New("failover: the stream retired its connection for retry")
	// errClosed 由关闭后的 Open 返回：关闭后再惰性建出的 h3 传输永远不会被回收。
	errClosed = errors.New("failover: transport is closed")
)
