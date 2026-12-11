package failover

import "errors"

// errH3Unavailable 表示 h3 已被判定不可用（失败一次后进程内不再重试）。
var errH3Unavailable = errors.New("failover: h3 transport is unavailable")
