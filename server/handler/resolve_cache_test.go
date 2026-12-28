package handler

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestResolveCache 固定测试用的 TTL；需要断言过期的用例再覆写 c.ttl。
func newTestResolveCache(resolve func(context.Context, string) ([]netip.Addr, error)) *resolveCache {
	return newResolveCache(resolve, time.Minute)
}

func TestResolveCacheReusesResult(t *testing.T) {
	t.Parallel()

	var calls atomic.Int64
	c := newTestResolveCache(func(context.Context, string) ([]netip.Addr, error) {
		calls.Add(1)
		return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
	})

	for range 3 {
		addrs, err := c.lookup(context.Background(), "example.com:443")
		require.NoError(t, err, "lookup")
		require.Len(t, addrs, 1, "addrs = %v, want one address", addrs)
	}
	{
		got := calls.Load()
		assert.EqualValues(t, 1, got, "resolve calls = %d, want 1 (cached)", got)
	}
}

func TestResolveCacheExpires(t *testing.T) {
	t.Parallel()

	var calls atomic.Int64
	c := newTestResolveCache(func(context.Context, string) ([]netip.Addr, error) {
		calls.Add(1)
		return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
	})
	now := time.Unix(1_700_000_000, 0)
	c.now = func() time.Time { return now }
	c.ttl = 5 * time.Millisecond

	{
		_, err := c.lookup(context.Background(), "example.com:443")
		require.NoError(t, err, "first lookup")
	}
	now = now.Add(c.ttl + time.Nanosecond)
	{
		_, err := c.lookup(context.Background(), "example.com:443")
		require.NoError(t, err, "second lookup")
	}
	{
		got := calls.Load()
		assert.EqualValues(t, 2, got, "resolve calls = %d, want 2 (entry expired)", got)
	}
}

func TestResolveCacheSkipsLiteralIP(t *testing.T) {
	t.Parallel()

	var calls atomic.Int64
	c := newTestResolveCache(func(context.Context, string) ([]netip.Addr, error) {
		calls.Add(1)
		return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
	})

	for range 2 {
		{
			_, err := c.lookup(context.Background(), "1.1.1.1:443")
			require.NoError(t, err, "lookup")
		}
	}
	{
		got := calls.Load()
		assert.EqualValues(t, 2, got, "resolve calls = %d, want 2 (literal IPs bypass the cache)", got)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	assert.Empty(t, c.entries, "cache entries = %d, want 0", len(c.entries))
}

func TestResolveCacheDoesNotCacheErrors(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("resolve failed")
	var calls atomic.Int64
	c := newTestResolveCache(func(context.Context, string) ([]netip.Addr, error) {
		if calls.Add(1) == 1 {
			return nil, wantErr
		}
		return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
	})

	{
		_, err := c.lookup(context.Background(), "example.com:443")
		require.ErrorIs(t, err, wantErr, "first lookup error = %v, want %v", err, wantErr)
	}
	addrs, err := c.lookup(context.Background(), "example.com:443")
	require.NoError(t, err, "second lookup")
	require.Len(t, addrs, 1, "addrs = %v, want one address", addrs)
	{
		got := calls.Load()
		assert.EqualValues(t, 2, got, "resolve calls = %d, want 2 (errors are not cached)", got)
	}
}

// lookupReachedContext 在 lookup 执行到等待 singleflight 结果的 select 时关闭 reached：
// lookup 在 DoChan 注册完成后才求值 Done，因此可据此确认调用方已经进入并发等待。
type lookupReachedContext struct {
	context.Context
	reached chan struct{}
	once    sync.Once
}

func newLookupReachedContext(parent context.Context) *lookupReachedContext {
	return &lookupReachedContext{Context: parent, reached: make(chan struct{})}
}

func (c *lookupReachedContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.reached) })
	return c.Context.Done()
}

func TestResolveCacheCoalescesConcurrentMisses(t *testing.T) {
	t.Parallel()

	const callers = 8
	var calls atomic.Int64
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseResolver := func() { releaseOnce.Do(func() { close(release) }) }
	c := newTestResolveCache(func(context.Context, string) ([]netip.Addr, error) {
		calls.Add(1)
		<-release
		return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
	})

	var wg sync.WaitGroup
	t.Cleanup(func() {
		releaseResolver()
		wg.Wait()
	})
	waiters := make([]*lookupReachedContext, callers)
	for i := range callers {
		ctx := newLookupReachedContext(context.Background())
		waiters[i] = ctx
		wg.Go(func() {
			_, err := c.lookup(ctx, "example.com:443")
			assert.NoError(t, err, "lookup")
		})
	}
	for _, ctx := range waiters {
		select {
		case <-ctx.reached:
		case <-time.After(5 * time.Second):
			require.FailNow(t, "a concurrent caller never reached the singleflight wait")
		}
	}
	releaseResolver()
	wg.Wait()

	{
		got := calls.Load()
		assert.EqualValues(t, 1, got, "resolve calls = %d, want 1 (concurrent misses coalesced)", got)
	}
}

func TestResolveCacheBoundsEntries(t *testing.T) {
	t.Parallel()

	c := newTestResolveCache(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
	})
	c.max = 4

	for i := range 10 {
		{
			_, err := c.lookup(context.Background(), fmt.Sprintf("host%d.example.com:443", i))
			require.NoError(t, err, "lookup %d", i)
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	assert.LessOrEqual(t, len(c.entries), c.max, "cache entries = %d, want <= %d", len(c.entries), c.max)
}

// TestResolveCacheEvictsExpiredFirst 固定容量满时先清过期条目：过期的解析结果不该把
// 仍在生效的条目挤掉。
func TestResolveCacheEvictsExpiredFirst(t *testing.T) {
	t.Parallel()

	c := newTestResolveCache(func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("unexpected resolve")
	})
	c.max = 2
	past := time.Now().Add(-time.Minute)
	c.mu.Lock()
	c.entries["a.example.com"] = resolveEntry{expires: past}
	c.entries["b.example.com"] = resolveEntry{expires: past}
	c.mu.Unlock()

	c.store("c.example.com", []netip.Addr{netip.MustParseAddr("1.1.1.1")})

	c.mu.Lock()
	defer c.mu.Unlock()
	require.Len(t, c.entries, 1, "entries = %d, want 1 (expired entries purged)", len(c.entries))
	{
		_, ok := c.entries["c.example.com"]
		assert.True(t, ok, "new entry was not stored")
	}
}

// TestResolveCacheEvictsSoonestExpiring 固定无过期条目时淘汰最早到期的一条：满容量下
// 先放弃最没有价值的结果，而不是随机删掉一个还在生效的。
func TestResolveCacheEvictsSoonestExpiring(t *testing.T) {
	t.Parallel()

	c := newTestResolveCache(func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("unexpected resolve")
	})
	c.max = 2
	now := time.Now()
	c.mu.Lock()
	c.entries["a.example.com"] = resolveEntry{expires: now.Add(time.Minute)}
	c.entries["b.example.com"] = resolveEntry{expires: now.Add(2 * time.Minute)}
	c.mu.Unlock()

	c.store("c.example.com", []netip.Addr{netip.MustParseAddr("1.1.1.1")})

	c.mu.Lock()
	defer c.mu.Unlock()
	require.Len(t, c.entries, 2, "entries = %d, want 2", len(c.entries))
	{
		_, ok := c.entries["a.example.com"]
		assert.False(t, ok, "the soonest-expiring entry must be evicted")
	}
	for _, key := range []string{"b.example.com", "c.example.com"} {
		{
			_, ok := c.entries[key]
			assert.True(t, ok, "entry %q was evicted", key)
		}
	}
}

func TestResolveCacheKey(t *testing.T) {
	t.Parallel()

	tests := []struct {
		target string
		key    string
		ok     bool
	}{
		{"example.com:443", "example.com", true},
		{"example.com", "example.com", true},
		{"1.1.1.1:443", "", false},
		{"1.1.1.1", "", false},
		{"[2001:db8::1]:443", "", false},
		{"2001:db8::1", "", false},
		{"", "", false},
	}
	for _, tt := range tests {
		key, ok := resolveCacheKey(tt.target)
		assert.Equal(t, tt.key, key, "resolveCacheKey(%q) = (%q, %v), want (%q, %v)", tt.target, key, ok, tt.key, tt.ok)
		assert.Equal(t, tt.ok, ok, "resolveCacheKey(%q) = (%q, %v), want (%q, %v)", tt.target, key, ok, tt.key, tt.ok)
	}
}

// TestNewProxyHandlerResolveCacheTTL 固定缓存时长跟随服务端配置的基础超时（4×base），
// 未配置时用默认超时，而不是某个写死的秒数。
func TestNewProxyHandlerResolveCacheTTL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		base time.Duration
		want time.Duration
	}{
		{"显式基础超时", 7 * time.Second, 28 * time.Second},
		{"未配置用默认超时", 0, 4 * time.Duration(config.DefaultTimeout) * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			h := mustNewProxyHandler(t, ProxyHandlerConfig{Timeouts: config.Timeouts{Base: tt.base}})
			require.NotNil(t, h.deps.resolveCache, "expected a resolve cache")
			{
				got := h.deps.resolveCache.ttl
				assert.Equal(t, tt.want, got, "resolve cache TTL = %v, want %v", got, tt.want)
			}
		})
	}
}
