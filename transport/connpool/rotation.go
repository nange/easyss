package connpool

import (
	"math/rand/v2"
	"time"
)

// rotator 是"这条连接用多久该换"的共享判定：时间预算与字节预算，任一到期即换。
type rotator struct {
	connLifetime time.Duration
	// connMaxBytes 为 0 表示不吃字节预算（h3 只按时间轮换）。
	connMaxBytes int64
}

func (r rotator) due(s *transportSlot, now time.Time) bool {
	if r.connLifetime > 0 {
		if expireAt := s.expireAt.Load(); expireAt > 0 && now.UnixNano() >= expireAt {
			return true
		}
	}
	if r.connMaxBytes > 0 {
		used := s.connBytes.Load()
		if conn := s.connIdentity(); conn != nil {
			if n, ok := conn.BytesUsed(); ok {
				used = n
			}
		}
		if used >= r.connMaxBytes {
			return true
		}
	}
	return false
}

// 加 ±30% 抖动：同时拨号的槽位因此在不同周期过期，轮换与握手不会聚成可被指纹识别的突发。
func rotationLifetime(base time.Duration) time.Duration {
	span := int64(base) * 3 / 10
	if span <= 0 {
		return base
	}
	return base - time.Duration(span) + time.Duration(rand.Int64N(2*span+1))
}
