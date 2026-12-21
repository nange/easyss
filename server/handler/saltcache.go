package handler

import (
	"time"

	"github.com/coocood/freecache"
)

const (
	// saltCacheSize 是 freecache 的容量（字节数，约 8MB，可容纳数万个条目）。
	saltCacheSize = 8 * 1024 * 1024

	// 必须远大于任何流的生命周期：复用同一 salt 会复用相同的会话密钥与 nonce 计数器
	// （DeriveSessionKeys 不含 endpoint），导致 GCM 密钥流复用；实际窗口还受 LRU 驻留限制。
	saltCacheTTL = 24 * time.Hour
)

// saltCache 记录已证明持有主密钥的 bootstrap salt（首个记录解出后才写入）：每条流都用全新的
// 随机 salt，重放的记录必然携带已见过的 salt。键把 salt 绑定到 endpoint，同一 salt 出现在不同
// endpoint 上不会误判为重放。
type saltCache struct {
	cache *freecache.Cache
}

func newSaltCache() *saltCache {
	return &saltCache{cache: freecache.NewCache(saltCacheSize)}
}

// MarkSeen 记录 endpoint+salt，返回 true 表示重放、必须拒绝。键必须用解码后的 salt：同一 16
// 字节 salt 有 16 种合法 base64url 写法，用原始 header 做键会让它被接受 16 次、复用同一套密钥。
// GetOrSet 在缓存的分段锁内原子完成检查与写入。
func (c *saltCache) MarkSeen(endpoint string, salt []byte) bool {
	key := make([]byte, 0, len(endpoint)+len(salt))
	key = append(key, endpoint...)
	key = append(key, salt...)
	seen, _ := c.cache.GetOrSet(key, []byte{1}, int(saltCacheTTL.Seconds()))
	return seen != nil
}
