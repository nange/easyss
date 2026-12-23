package handler

import (
	"math/rand"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSaltCache_MarkSeen(t *testing.T) {
	c := newSaltCache()

	salt := make([]byte, 16)
	const endpoint = "/v3/tcp"

	require.False(t, c.MarkSeen(endpoint, salt), "first MarkSeen should report not-seen")
	require.True(t, c.MarkSeen(endpoint, salt), "second MarkSeen of the same salt should report seen (replay)")

	// 同一 salt 出现在不同端点上时不能视为重放：
	// 按端点区分的 AAD 使该记录无法解密，而烧掉该条目会让攻击者逐出另一端点的防护。
	require.False(t, c.MarkSeen("/v3/udp", salt), "the same salt on a different endpoint should report not-seen")

	other := make([]byte, 16)
	for i := range other {
		other[i] = byte(i + 1)
	}
	require.False(t, c.MarkSeen(endpoint, other), "a different salt should report not-seen")
}

func TestSaltCache_DistinctSalts(t *testing.T) {
	c := newSaltCache()
	rng := rand.New(rand.NewSource(42))
	for range 1000 {
		buf := make([]byte, 16)
		_, _ = rng.Read(buf)
		require.False(t, c.MarkSeen("/v3/tcp", buf), "salt %x reported as seen on first use", buf)
	}
}

// TestSaltCache_ConcurrentMarkSeen 验证检查并标记的原子性：
// 携带同一 salt 的并发请求必须恰好观察到一次 not-seen 结果。
func TestSaltCache_ConcurrentMarkSeen(t *testing.T) {
	c := newSaltCache()
	salt := make([]byte, 16)
	const goroutines = 32

	start := make(chan struct{})
	results := make(chan bool, goroutines)
	for range goroutines {
		go func() {
			<-start
			results <- c.MarkSeen("/v3/tcp", salt)
		}()
	}
	close(start)

	seen := 0
	for range goroutines {
		if <-results {
			seen++
		}
	}
	require.Equal(t, goroutines-1, seen, "seen = %d, want %d (exactly one not-seen result)", seen, goroutines-1)
}

func TestIPRateLimiter_BurstThenReject(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := newIPRateLimiter()
	l.now = func() time.Time { return now }

	for i := range handshakeBurst {
		require.True(t, l.Allow("1.2.3.4"), "request %d within burst should be allowed", i)
	}
	require.False(t, l.Allow("1.2.3.4"), "request beyond burst should be rejected")
}

func TestIPRateLimiter_Refill(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := newIPRateLimiter()
	l.now = func() time.Time { return now }

	for range handshakeBurst {
		l.Allow("1.2.3.4")
	}

	// 前进 1 秒：恰好补充 handshakeRate 个令牌。
	now = now.Add(time.Second)
	allowed := 0
	for range int(handshakeRate) {
		if l.Allow("1.2.3.4") {
			allowed++
		}
	}
	require.Equal(t, int(handshakeRate), allowed, "allowed = %d, want %d", allowed, int(handshakeRate))
	require.False(t, l.Allow("1.2.3.4"), "request after consuming refilled tokens should be rejected")
}

func TestIPRateLimiter_PerIPIsolation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := newIPRateLimiter()
	l.now = func() time.Time { return now }

	for range handshakeBurst {
		l.Allow("1.2.3.4")
	}
	require.False(t, l.Allow("1.2.3.4"), "exhausted IP should be rejected")
	require.True(t, l.Allow("5.6.7.8"), "a fresh IP should be allowed independently")
}
