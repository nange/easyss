package nextproxy

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/nange/easyss/v3/rule"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNew(t *testing.T) {
	t.Run("正常 URL", func(t *testing.T) {
		np, err := New("socks5://proxy.example.com:1080", true, true)
		require.NoError(t, err, "unexpected error")
		require.NotNil(t, np, "expected non-nil NextProxy")
		{
			got := np.Host()
			assert.Equal(t, "proxy.example.com:1080", got, "Host = %q", got)
		}
		assert.True(t, np.EnableUDP(), "EnableUDP should be true")
	})

	t.Run("空 URL 返回 nil", func(t *testing.T) {
		np, err := New("", false, false)
		require.NoError(t, err, "unexpected error")
		assert.Nil(t, np, "expected nil for empty URL")
	})

	t.Run("无效 URL 返回错误", func(t *testing.T) {
		_, err := New("://invalid", false, false)
		require.Error(t, err, "expected error for invalid URL")
	})

	t.Run("不支持的 scheme 返回错误", func(t *testing.T) {
		_, err := New("http://proxy.example.com:8080", false, false)
		require.ErrorContains(t, err, "unsupported next proxy scheme", "expected unsupported scheme error, got %v", err)
	})

	t.Run("SOCKS5 URL", func(t *testing.T) {
		np, err := New("socks5://user:pass@proxy.example.com:1080", true, false)
		require.NoError(t, err, "unexpected error")
		assert.Equal(t, "socks5", np.url.Scheme, "scheme = %q", np.url.Scheme)
		assert.Equal(t, "proxy.example.com:1080", np.url.Host, "host = %q", np.url.Host)
	})
}

// newTestProxy 构造一个只带规则集合的 NextProxy（不拨号、不读文件），
// 规则行按生产路径解析，使测试覆盖的语义与运行时完全一致。
func newTestProxy(t *testing.T, lines ...string) *NextProxy {
	t.Helper()
	set, errs := rule.ParseLines(lines)
	require.Empty(t, errs, "parse rules: %v", errs)
	np := &NextProxy{}
	np.rules.Store(set)
	return np
}

// newEmptyTestProxy 构造一个规则集合为空、可直接学习的 NextProxy。
func newEmptyTestProxy() *NextProxy {
	np := &NextProxy{}
	np.rules.Store(rule.New())
	return np
}

func TestShouldProxy(t *testing.T) {
	t.Run("nil receiver", func(t *testing.T) {
		var np *NextProxy
		assert.False(t, np.ShouldProxy("example.com"), "nil receiver should return false")
	})

	t.Run("allHost=true", func(t *testing.T) {
		np := &NextProxy{allHost: true}
		assert.True(t, np.ShouldProxy("any-host.com"), "allHost should proxy everything")
	})

	t.Run("IP 精确匹配", func(t *testing.T) {
		np := newTestProxy(t, "10.0.0.1")
		assert.True(t, np.ShouldProxy("10.0.0.1"), "should proxy matching IP")
		assert.False(t, np.ShouldProxy("10.0.0.2"), "should not proxy non-matching IP")
	})

	t.Run("CIDR 匹配", func(t *testing.T) {
		np := newTestProxy(t, "192.168.0.0/16")
		assert.True(t, np.ShouldProxy("192.168.1.1"), "should proxy CIDR-matching IP")
		assert.False(t, np.ShouldProxy("10.0.0.1"), "should not proxy non-CIDR-matching IP")
	})

	t.Run("域名匹配", func(t *testing.T) {
		np := newTestProxy(t, "example.com")
		assert.True(t, np.ShouldProxy("example.com"), "should proxy matching domain")
		assert.False(t, np.ShouldProxy("other.com"), "should not proxy non-matching domain")
	})

	t.Run("子域名匹配", func(t *testing.T) {
		np := newTestProxy(t, "example.com")
		assert.True(t, np.ShouldProxy("www.example.com"), "should proxy subdomain")
		assert.True(t, np.ShouldProxy("api.example.com"), "should proxy subdomain")
		assert.False(t, np.ShouldProxy("not-example.com"), "should not proxy unrelated domain")
	})

	t.Run("带端口的 host", func(t *testing.T) {
		np := newTestProxy(t, "10.0.0.1", "example.com")
		assert.True(t, np.ShouldProxy("10.0.0.1:8080"), "should proxy IP:port")
		assert.True(t, np.ShouldProxy("example.com:443"), "should proxy domain:port")
	})

	t.Run("glob 模式匹配", func(t *testing.T) {
		np := newTestProxy(t, "*google*")
		assert.True(t, np.ShouldProxy("www.google.com"), "should proxy glob-matching domain")
		assert.True(t, np.ShouldProxy("googleapis.com"), "should proxy glob-matching domain")
		assert.False(t, np.ShouldProxy("facebook.com"), "should not proxy non-matching domain")
	})

	t.Run("regexp 模式匹配", func(t *testing.T) {
		np := newTestProxy(t, `regexp:^.*\.youtube\..*$`)
		assert.True(t, np.ShouldProxy("www.youtube.com"), "should proxy regexp-matching domain")
		assert.False(t, np.ShouldProxy("youtube-not.com"), "should not proxy non-matching domain")
	})

	// 大小写不敏感：DNS 名本身不区分大小写，规则匹配必须与之一致。
	t.Run("大小写不敏感", func(t *testing.T) {
		np := newTestProxy(t, "Example.COM", "*Google*")
		for _, host := range []string{"example.com", "EXAMPLE.COM", "www.Google.com"} {
			assert.True(t, np.ShouldProxy(host), "ShouldProxy(%q) = false, want true", host)
		}
	})
}

func TestHost(t *testing.T) {
	t.Run("nil receiver", func(t *testing.T) {
		var np *NextProxy
		{
			got := np.Host()
			assert.Empty(t, got, "expected empty, got %q", got)
		}
	})

	t.Run("正常返回", func(t *testing.T) {
		np, err := New("socks5://proxy.example.com:1080", false, false)
		require.NoError(t, err)
		{
			got := np.Host()
			assert.Equal(t, "proxy.example.com:1080", got, "Host = %q", got)
		}
	})
}

func TestEnableUDP(t *testing.T) {
	t.Run("nil receiver", func(t *testing.T) {
		var np *NextProxy
		assert.False(t, np.EnableUDP(), "nil receiver should return false")
	})

	t.Run("正常返回", func(t *testing.T) {
		np, err := New("socks5://proxy:1080", true, false)
		require.NoError(t, err)
		assert.True(t, np.EnableUDP(), "EnableUDP should be true")
	})
}

func TestLoadProxyFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "proxy.txt")
	content := `# comment
10.0.0.1
192.168.0.0/16
example.com
*google*
regexp:^.*\.youtube\..*$
`
	{
		err := os.WriteFile(file, []byte(content), 0o644)
		require.NoError(t, err)
	}

	np, err := New("socks5://proxy:1080", false, false)
	require.NoError(t, err)
	{
		err := np.LoadProxyFile(file)
		require.NoError(t, err)
	}

	assert.True(t, np.ShouldProxy("10.0.0.1"), "should proxy exact IP")
	assert.True(t, np.ShouldProxy("192.168.1.1"), "should proxy CIDR")
	assert.True(t, np.ShouldProxy("example.com"), "should proxy exact domain")
	assert.True(t, np.ShouldProxy("www.google.com"), "should proxy glob-matching domain")
	assert.True(t, np.ShouldProxy("www.youtube.com"), "should proxy regexp-matching domain")
	assert.False(t, np.ShouldProxy("facebook.com"), "should not proxy unrelated domain")
}

// TestLoadProxyFileCommentOnly 固定 next_proxy_file 的注释契约：只有注释与空行的文件是
// 合法的（服务端不会因为注释行拒绝启动），且不产生任何代理规则。
func TestLoadProxyFileCommentOnly(t *testing.T) {
	file := filepath.Join(t.TempDir(), "next_proxy.txt")
	content := "# 走下一级代理的域名\n\n   # example.com\n"
	{
		err := os.WriteFile(file, []byte(content), 0o644)
		require.NoError(t, err)
	}

	np, err := New("socks5://proxy:1080", false, false)
	require.NoError(t, err)
	{
		err := np.LoadProxyFile(file)
		require.NoError(t, err, "comments must not fail the load")
	}
	assert.False(t, np.ShouldProxy("example.com") || np.ShouldProxy("# 走下一级代理的域名"), "a comment-only file must not produce any proxy rule")
}

func TestIsCustomDomain(t *testing.T) {
	t.Run("nil receiver", func(t *testing.T) {
		var np *NextProxy
		assert.False(t, np.IsCustomDomain("example.com"), "nil receiver should return false")
	})

	t.Run("精确匹配", func(t *testing.T) {
		np := newTestProxy(t, "example.com")
		assert.True(t, np.IsCustomDomain("example.com"), "should match exact domain")
	})

	t.Run("子域名匹配", func(t *testing.T) {
		np := newTestProxy(t, "example.com")
		assert.True(t, np.IsCustomDomain("www.example.com"), "should match subdomain")
		assert.True(t, np.IsCustomDomain("api.example.com"), "should match subdomain")
	})

	t.Run("不匹配", func(t *testing.T) {
		np := newTestProxy(t, "example.com")
		assert.False(t, np.IsCustomDomain("other.com"), "should not match unrelated domain")
		assert.False(t, np.IsCustomDomain("not-example.com"), "should not match domain with different suffix")
	})

	t.Run("glob 模式匹配", func(t *testing.T) {
		np := newTestProxy(t, "*google*")
		assert.True(t, np.IsCustomDomain("www.google.com"), "should match glob pattern")
		assert.False(t, np.IsCustomDomain("facebook.com"), "should not match unrelated domain")
	})

	t.Run("regexp 模式匹配", func(t *testing.T) {
		np := newTestProxy(t, `regexp:^.*\.baidu\.com$`)
		assert.True(t, np.IsCustomDomain("www.baidu.com"), "should match regexp pattern")
		assert.False(t, np.IsCustomDomain("baidu.org"), "should not match unrelated domain")
	})
}

func TestAddIP(t *testing.T) {
	t.Run("nil receiver", func(t *testing.T) {
		var np *NextProxy
		np.AddIP("1.2.3.4") // 不应 panic
	})

	t.Run("添加 IP", func(t *testing.T) {
		np := newEmptyTestProxy()
		np.AddIP("1.2.3.4")
		assert.True(t, np.ShouldProxy("1.2.3.4"), "should proxy after AddIP")
	})

	t.Run("去重", func(t *testing.T) {
		np := newEmptyTestProxy()
		np.AddIP("1.2.3.4")
		np.AddIP("1.2.3.4")
		{
			got := np.rules.Load().Len()
			assert.Equal(t, 1, got, "expected 1 IP, got %d", got)
		}
	})

	t.Run("IPv6", func(t *testing.T) {
		np := newEmptyTestProxy()
		np.AddIP("::1")
		assert.True(t, np.ShouldProxy("::1"), "should proxy IPv6 after AddIP")
	})

	// 学习路径写入 IPv4-mapped 形式时必须与拨号目标的 IPv4 字面量匹配
	// （两边的归一化必须对称）。
	t.Run("IPv4-mapped 归一化", func(t *testing.T) {
		np := newEmptyTestProxy()
		np.AddIP("::ffff:1.2.3.4")
		assert.True(t, np.ShouldProxy("1.2.3.4"), "IPv4-mapped learned IP should match the plain IPv4 target")
	})

	// 学习预算必须有界：超过 maxLearnedEntries 后不再增长。
	t.Run("学习预算有界", func(t *testing.T) {
		np := newEmptyTestProxy()
		for i := range maxLearnedEntries + 10 {
			np.AddIP(fmt.Sprintf("10.%d.%d.%d", i>>16&0xff, i>>8&0xff, i&0xff))
		}
		{
			got := np.learnedIPs
			assert.Equal(t, maxLearnedEntries, got, "learnedIPs = %d, want %d", got, maxLearnedEntries)
		}
	})
}

func TestAddDomain(t *testing.T) {
	t.Run("nil receiver", func(t *testing.T) {
		var np *NextProxy
		np.AddDomain("example.com") // 不应 panic
	})

	t.Run("添加域名", func(t *testing.T) {
		np := newEmptyTestProxy()
		np.AddDomain("cdn.example.com")
		assert.True(t, np.ShouldProxy("cdn.example.com"), "should proxy after AddDomain")
		// 子域名匹配也应生效
		assert.True(t, np.ShouldProxy("www.cdn.example.com"), "subdomain should also proxy after AddDomain")
	})

	t.Run("去重", func(t *testing.T) {
		np := newEmptyTestProxy()
		np.AddDomain("cdn.example.com")
		np.AddDomain("cdn.example.com")
		{
			got := np.rules.Load().Len()
			assert.Equal(t, 1, got, "expected 1 domain, got %d", got)
		}
	})

	t.Run("大小写归一化", func(t *testing.T) {
		np := newEmptyTestProxy()
		np.AddDomain("CDN.Example.COM")
		assert.True(t, np.ShouldProxy("cdn.example.com"), "learned domain should be normalized to lower case")
	})
}

func TestConcurrentAddIP(t *testing.T) {
	np := newEmptyTestProxy()
	done := make(chan struct{})
	go func() {
		for range 100 {
			np.AddIP("10.0.0.1")
			np.ShouldProxy("10.0.0.1")
		}
		done <- struct{}{}
	}()
	go func() {
		for range 100 {
			np.AddIP("10.0.0.2")
			np.ShouldProxy("10.0.0.2")
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}
