package handler

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServeFallback_DifferentPathsDifferentContent(t *testing.T) {
	fb := newTestFallback(t)
	paths := []string{"/", "/about", "/contact", "/services", "/blog"}
	seen := make(map[string]string)

	for _, path := range paths {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		fb.Serve(rec, req)

		body := rec.Body.String()
		assert.NotEmpty(t, body, "empty body for path %q", path)
		prev := seen[body]
		assert.NotContains(t, seen, body, "path %q returned same content as %q", path, prev)
		seen[body] = path
	}
}

func TestServeFallback_SamePathSameContent(t *testing.T) {
	fb := newTestFallback(t)
	req1 := httptest.NewRequest(http.MethodGet, "/about", nil)
	rec1 := httptest.NewRecorder()
	fb.Serve(rec1, req1)

	req2 := httptest.NewRequest(http.MethodGet, "/about", nil)
	rec2 := httptest.NewRecorder()
	fb.Serve(rec2, req2)

	assert.Equal(t, rec1.Body.String(), rec2.Body.String(), "same path returned different content")
}

// 未认证客户端可以用任意唯一路径填充生成页缓存：路径不设上限时，320 条请求行上限（32KB）
// 量级的 key 仍能让进程常驻约 10MB。
func TestServeFallback_LongPathDoesNotAmplifyCache(t *testing.T) {
	fb := newTestFallback(t)
	filler := strings.Repeat("z", 8192)
	for i := range maxCachedFallbackPages {
		path := "/" + strconv.Itoa(i) + filler
		fb.Serve(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}

	fb.cacheMu.Lock()
	defer fb.cacheMu.Unlock()
	require.Len(t, fb.cache, maxCachedFallbackPages, "cache entries = %d, want %d", len(fb.cache), maxCachedFallbackPages)
	for path := range fb.cache {
		require.LessOrEqual(t, len(path), maxFallbackPathLen, "cache key len = %d, want <= %d", len(path), maxFallbackPathLen)
	}
}

// 截断必须另起分配：只切片不复制时，key 会经底层数组让整条请求行一直存活。
func TestCleanPathTruncationDoesNotAlias(t *testing.T) {
	long := "/" + strings.Repeat("z", 4096)
	path := cleanPath(long)

	require.Len(t, path, maxFallbackPathLen, "cleanPath 长度 = %d，want %d 且为原路径前缀", len(path), maxFallbackPathLen)
	require.True(t, strings.HasPrefix(long, path), "cleanPath 长度 = %d，want %d 且为原路径前缀", len(path), maxFallbackPathLen)
	require.NotEqual(t, reflect.ValueOf(long).Pointer(), reflect.ValueOf(path).Pointer(), "截断后仍与原路径共享底层数组")
}

func TestServeFallback_CustomHTML(t *testing.T) {
	fb := newTestFallback(t)
	custom := []byte("<html><body>custom</body></html>")
	fb.setHTML(custom)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	assert.Equal(t, string(custom), rec.Body.String(), "expected custom HTML, got %q", rec.Body.String())
	assert.Equal(t, "Caddy", rec.Header().Get("Server"), "Server = %q, want Caddy", rec.Header().Get("Server"))
}

func TestResolveTitle(t *testing.T) {
	assert.Equal(t, "Hello", resolveTitle("Hello", "Site"), "expected Hello")
	assert.Equal(t, "Site", resolveTitle(" ", "Site"), "expected Site for whitespace")
	assert.Equal(t, "Site", resolveTitle("", "Site"), "expected Site for empty")
}

func TestDetectPageType(t *testing.T) {
	tests := []struct{ path, want string }{
		{"/", "home"},
		{"/about", "about"},
		{"/about/team", "about"},
		{"/contact", "contact"},
		{"/support", "contact"},
		{"/help", "contact"},
		{"/services", "services"},
		{"/services/consulting", "services"},
		{"/blog", "blog"},
		{"/blog/article", "blog"},
		{"/news", "blog"},
		{"/articles", "blog"},
		{"/random-path", "generic"},
		{"/api/v1", "generic"},
	}

	for _, tt := range tests {
		got := detectPageType(tt.path)
		assert.Equal(t, tt.want, got, "detectPageType(%q) = %q, want %q", tt.path, got, tt.want)
	}
}

func makeFallbackDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		full := filepath.Join(dir, name)
		{
			err := os.MkdirAll(filepath.Dir(full), 0700)
			require.NoError(t, err, "mkdir")
		}
		{
			err := os.WriteFile(full, []byte(content), 0600)
			require.NoError(t, err, "write %s", name)
		}
	}
	return dir
}

func TestSetFallbackDir_ExactPathMatch(t *testing.T) {
	fb := newTestFallback(t)
	dir := makeFallbackDir(t, map[string]string{
		"index.html":   "<h1>Home</h1>",
		"about.html":   "<h1>About</h1>",
		"contact.html": "<h1>Contact</h1>",
	})
	{
		err := fb.setDir(dir)
		require.NoError(t, err)
	}

	for _, tt := range []struct{ path, want string }{
		{"/", "<h1>Home</h1>"},
		{"/about", "<h1>About</h1>"},
		{"/contact", "<h1>Contact</h1>"},
		{"/about/", "<h1>About</h1>"},
	} {
		req := httptest.NewRequest(http.MethodGet, tt.path, nil)
		rec := httptest.NewRecorder()
		fb.Serve(rec, req)
		assert.Equal(t, tt.want, rec.Body.String(), "path %q: got %q, want %q", tt.path, rec.Body.String(), tt.want)
	}
}

func TestSetFallbackDir_IndexMapping(t *testing.T) {
	fb := newTestFallback(t)
	dir := makeFallbackDir(t, map[string]string{
		"index.html": "<h1>Root</h1>",
	})
	{
		err := fb.setDir(dir)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)
	assert.Equal(t, "<h1>Root</h1>", rec.Body.String(), "got %q, want %q", rec.Body.String(), "<h1>Root</h1>")
}

func TestSetFallbackDir_404Fallback(t *testing.T) {
	fb := newTestFallback(t)
	dir := makeFallbackDir(t, map[string]string{
		"index.html": "<h1>Home</h1>",
		"404.html":   "<h1>Not Found</h1>",
	})
	{
		err := fb.setDir(dir)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/nonexistent", nil)
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)
	assert.Equal(t, "<h1>Not Found</h1>", rec.Body.String(), "got %q, want %q", rec.Body.String(), "<h1>Not Found</h1>")
}

func TestSetFallbackDir_No404FallbackToIndex(t *testing.T) {
	fb := newTestFallback(t)
	dir := makeFallbackDir(t, map[string]string{
		"index.html": "<h1>Home</h1>",
	})
	{
		err := fb.setDir(dir)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/nonexistent", nil)
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)
	assert.Equal(t, "<h1>Home</h1>", rec.Body.String(), "got %q, want %q", rec.Body.String(), "<h1>Home</h1>")
}

func TestSetFallbackDir_NestedSubdirs(t *testing.T) {
	fb := newTestFallback(t)
	dir := makeFallbackDir(t, map[string]string{
		"index.html":      "<h1>Home</h1>",
		"blog/post1.html": "<h1>Post 1</h1>",
		"blog/post2.html": "<h1>Post 2</h1>",
	})
	{
		err := fb.setDir(dir)
		require.NoError(t, err)
	}

	for _, tt := range []struct{ path, want string }{
		{"/", "<h1>Home</h1>"},
		{"/blog/post1", "<h1>Post 1</h1>"},
		{"/blog/post2", "<h1>Post 2</h1>"},
	} {
		req := httptest.NewRequest(http.MethodGet, tt.path, nil)
		rec := httptest.NewRecorder()
		fb.Serve(rec, req)
		assert.Equal(t, tt.want, rec.Body.String(), "path %q: got %q, want %q", tt.path, rec.Body.String(), tt.want)
	}
}

func TestSetFallbackDir_ImplicitIndex(t *testing.T) {
	fb := newTestFallback(t)
	dir := makeFallbackDir(t, map[string]string{
		"index.html":      "<h1>Home</h1>",
		"blog/index.html": "<h1>Blog Home</h1>",
		"blog/post1.html": "<h1>Post 1</h1>",
	})
	{
		err := fb.setDir(dir)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/blog", nil)
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)
	assert.Equal(t, "<h1>Blog Home</h1>", rec.Body.String(), "got %q, want %q", rec.Body.String(), "<h1>Blog Home</h1>")

	req2 := httptest.NewRequest(http.MethodGet, "/blog/", nil)
	rec2 := httptest.NewRecorder()
	fb.Serve(rec2, req2)
	assert.Equal(t, "<h1>Blog Home</h1>", rec2.Body.String(), "got %q, want %q", rec2.Body.String(), "<h1>Blog Home</h1>")
}

func TestSetFallbackDir_IgnoresNonHTML(t *testing.T) {
	fb := newTestFallback(t)
	dir := makeFallbackDir(t, map[string]string{
		"index.html": "<h1>Home</h1>",
		"style.css":  "body { color: red; }",
		"readme.txt": "hello",
	})
	{
		err := fb.setDir(dir)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/style", nil)
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)
	assert.Equal(t, "<h1>Home</h1>", rec.Body.String(), "got %q, want index fallback %q", rec.Body.String(), "<h1>Home</h1>")
}

func TestSetFallbackDir_EmptyDir(t *testing.T) {
	fb := newTestFallback(t)
	dir := makeFallbackDir(t, map[string]string{})
	{
		err := fb.setDir(dir)
		require.NoError(t, err)
	}

	// 空目录回落到自动生成的页面。
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)
	assert.Positive(t, rec.Body.Len(), "expected non-empty body from auto-generated fallback")
}

func TestServeFallback_DirPriorityOverCustomHTML(t *testing.T) {
	fb := newTestFallback(t)
	dir := makeFallbackDir(t, map[string]string{
		"index.html": "<h1>Dir Home</h1>",
	})
	{
		err := fb.setDir(dir)
		require.NoError(t, err)
	}
	fb.setHTML([]byte("<h1>Custom</h1>"))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)
	assert.Equal(t, "<h1>Dir Home</h1>", rec.Body.String(), "got %q, want dir mode %q", rec.Body.String(), "<h1>Dir Home</h1>")
}

func TestSetFallbackProxy_EmptyURL(t *testing.T) {
	fb := newTestFallback(t)
	{
		err := fb.setProxy("", false, nil)
		require.NoError(t, err, "unexpected error for empty URL")
	}
	assert.Nil(t, fb.proxy, "expected fb.proxy to be nil after empty URL")
}

func TestSetFallbackProxy_InvalidURL(t *testing.T) {
	fb := newTestFallback(t)
	{
		err := fb.setProxy("://invalid", false, nil)
		require.Error(t, err, "expected error for invalid URL")
	}
}

func TestServeFallback_ProxyForwardsRequest(t *testing.T) {
	fb := newTestFallback(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream", "true")
		w.Write([]byte("from-upstream:" + r.URL.Path)) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/some/path", nil)
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	assert.Equal(t, "from-upstream:/some/path", rec.Body.String(), "got %q, want %q", rec.Body.String(), "from-upstream:/some/path")
	assert.Equal(t, "true", rec.Header().Get("X-Upstream"), "expected X-Upstream header from upstream server")
}

func TestServeFallback_ProxyHighestPriority(t *testing.T) {
	fb := newTestFallback(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("proxy-response")) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	dir := makeFallbackDir(t, map[string]string{
		"index.html": "<h1>Dir Home</h1>",
	})
	{
		err := fb.setDir(dir)
		require.NoError(t, err)
	}
	fb.setHTML([]byte("<h1>Custom</h1>"))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	assert.Equal(t, "proxy-response", rec.Body.String(), "got %q, want %q", rec.Body.String(), "proxy-response")
}

func TestSetFallbackTarget_Empty(t *testing.T) {
	fb := newTestFallback(t)
	{
		err := fb.SetTarget("http://127.0.0.1:8080", true, []string{"cdn.example.com"})
		require.NoError(t, err)
	}

	{
		err := fb.SetTarget("", false, nil)
		require.NoError(t, err)
	}

	assert.Nil(t, fb.proxy, "fb.proxy should be nil after reset")
	assert.Nil(t, fb.cdnHosts, "fb.cdnHosts should be nil after reset")
	assert.Nil(t, fb.pages, "fb.pages should be nil after reset")
	assert.Nil(t, fb.page404, "fb.page404 should be nil after reset")
	assert.Nil(t, fb.custom, "fb.custom should be nil after reset")

	// 重置后必须回到内置生成页（带 ETag 等真实性头）。
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code, "status = %d, want 200", rec.Code)
	assert.NotEmpty(t, rec.Header().Get("ETag"), "reset target should serve the generated page with its HTTP realism headers")
}

func TestSetFallbackTarget_HTTPURL(t *testing.T) {
	fb := newTestFallback(t)

	{
		err := fb.SetTarget("http://127.0.0.1:8080", false, nil)
		require.NoError(t, err)
	}
	assert.NotNil(t, fb.proxy, "expected fb.proxy to be set for HTTP URL")
}

func TestSetFallbackTarget_HTTPSURL(t *testing.T) {
	fb := newTestFallback(t)

	{
		err := fb.SetTarget("https://example.com", false, nil)
		require.NoError(t, err)
	}
	assert.NotNil(t, fb.proxy, "expected fb.proxy to be set for HTTPS URL")
}

func TestSetFallbackTarget_Directory(t *testing.T) {
	fb := newTestFallback(t)
	dir := makeFallbackDir(t, map[string]string{
		"index.html": "<h1>Home</h1>",
	})

	{
		err := fb.SetTarget(dir, false, nil)
		require.NoError(t, err)
	}
	assert.NotEmpty(t, fb.pages, "expected fb.pages to be populated for directory")
}

func TestSetFallbackTarget_File(t *testing.T) {
	fb := newTestFallback(t)
	dir := makeFallbackDir(t, map[string]string{
		"custom.html": "<h1>Custom</h1>",
	})
	filePath := filepath.Join(dir, "custom.html")

	{
		err := fb.SetTarget(filePath, false, nil)
		require.NoError(t, err)
	}
	assert.Equal(t, "<h1>Custom</h1>", string(fb.custom), "got %q, want %q", string(fb.custom), "<h1>Custom</h1>")
}

func TestSetFallbackTarget_InvalidPath(t *testing.T) {
	fb := newTestFallback(t)
	{
		err := fb.SetTarget("/nonexistent/path", false, nil)
		require.Error(t, err, "expected error for nonexistent path")
	}
}

func TestSetFallbackTarget_ProxyEndToEnd(t *testing.T) {
	fb := newTestFallback(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("upstream:" + r.URL.Path)) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.SetTarget(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/hello", nil)
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	assert.Equal(t, "upstream:/hello", rec.Body.String(), "got %q, want %q", rec.Body.String(), "upstream:/hello")
}

// 转发给上游的 Host 必须是上游自己的：否则 GitHub 这类上游会 301 到它的规范域名。
func TestSetFallbackProxy_HostHeader(t *testing.T) {
	fb := newTestFallback(t)
	var gotHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		w.Write([]byte("ok")) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	want := upstream.Listener.Addr().String()
	assert.Equal(t, want, gotHost, "upstream received Host %q, want %q", gotHost, want)
}

// 指向上游 host 的 3xx Location 要重写回客户端的 host。
func TestSetFallbackProxy_RewriteLocation(t *testing.T) {
	fb := newTestFallback(t)
	var upstreamHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://"+upstreamHost+"/some/path")
		w.WriteHeader(http.StatusMovedPermanently)
	}))
	defer upstream.Close()
	upstreamHost = upstream.Listener.Addr().String()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	// httptest.NewRequest 的 TLS 为 nil，因此面向客户端的 scheme 是 "http"。
	{
		got := rec.Header().Get("Location")
		assert.Equal(t, "http://my-site.com/some/path", got, "Location = %q, want %q", got, "http://my-site.com/some/path")
	}
}

func TestSetFallbackProxy_RelativeLocationUnchanged(t *testing.T) {
	fb := newTestFallback(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/login")
		w.WriteHeader(http.StatusFound)
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	{
		got := rec.Header().Get("Location")
		assert.Equal(t, "/login", got, "Location = %q, want %q", got, "/login")
	}
}

func TestSetFallbackProxy_OtherHostLocationUnchanged(t *testing.T) {
	fb := newTestFallback(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://other.example.com/x")
		w.WriteHeader(http.StatusFound)
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	{
		got := rec.Header().Get("Location")
		assert.Equal(t, "https://other.example.com/x", got, "Location = %q, want %q", got, "https://other.example.com/x")
	}
}

// preserveHost 时原样转发客户端的 Host，本地 nginx 靠 server_name 做虚拟主机路由。
func TestSetFallbackProxy_PreserveHost(t *testing.T) {
	fb := newTestFallback(t)
	var gotHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		w.Write([]byte("ok")) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, true, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	assert.Equal(t, "my-site.com", gotHost, "upstream received Host %q, want %q (preserveHost=true)", gotHost, "my-site.com")
}

// preserveHost 下上游按 $host 重定向到自身监听地址时，Location 仍要改写成客户端 host。
func TestSetFallbackProxy_PreserveHostLocationRewrite(t *testing.T) {
	fb := newTestFallback(t)
	var upstreamHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://"+upstreamHost+"/login")
		w.WriteHeader(http.StatusFound)
	}))
	defer upstream.Close()
	upstreamHost = upstream.Listener.Addr().String()

	{
		err := fb.setProxy(upstream.URL, true, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	{
		got := rec.Header().Get("Location")
		assert.Equal(t, "http://my-site.com/login", got, "Location = %q, want %q", got, "http://my-site.com/login")
	}
}

// Domain 带端口时浏览器会拒收 cookie，所以要整条移除。
func TestSetFallbackProxy_RewriteSetCookieDomain(t *testing.T) {
	fb := newTestFallback(t)
	var upstreamHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// 用原始 Set-Cookie 头：http.SetCookie 会丢弃 Domain 里带端口的属性。
		w.Header().Add("Set-Cookie",
			"_gh_sess=abc123; Domain="+upstreamHost+"; Path=/; HttpOnly; Secure")
		w.Write([]byte("<html></html>")) //nolint:errcheck //nolint:errcheck
	}))
	defer upstream.Close()
	upstreamHost = upstream.Listener.Addr().String()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	rawCookies := rec.Result().Header["Set-Cookie"]
	require.Len(t, rawCookies, 1, "expected 1 Set-Cookie header, got %d", len(rawCookies))
	assert.NotContains(t, rawCookies[0], "Domain=", "Set-Cookie should not contain Domain attribute\nraw: %s", rawCookies[0])
	cookies := rec.Result().Cookies()
	require.Len(t, cookies, 1, "expected 1 parsed cookie, got %d", len(cookies))
	assert.Equal(t, "_gh_sess", cookies[0].Name, "cookie = %q=%q, want %q=%q", cookies[0].Name, cookies[0].Value, "_gh_sess", "abc123")
	assert.Equal(t, "abc123", cookies[0].Value, "cookie = %q=%q, want %q=%q", cookies[0].Name, cookies[0].Value, "_gh_sess", "abc123")
	assert.True(t, cookies[0].HttpOnly, "cookie HttpOnly should be preserved")
	assert.True(t, cookies[0].Secure, "cookie Secure should be preserved")
}

func TestSetFallbackProxy_RewriteSetCookieDomainWithDot(t *testing.T) {
	fb := newTestFallback(t)
	var upstreamHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Add("Set-Cookie", "test=val; Domain=."+upstreamHost+"; Path=/; Secure")
		w.Write([]byte("<html></html>")) //nolint:errcheck
	}))
	defer upstream.Close()
	upstreamHost = upstream.Listener.Addr().String()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	cookies := rec.Result().Cookies()
	require.Len(t, cookies, 1, "expected 1 cookie, got %d", len(cookies))
	assert.Empty(t, cookies[0].Domain, "cookie Domain = %q, want empty (removed)", cookies[0].Domain)
}

func TestSetFallbackProxy_SetCookieOtherDomainUnchanged(t *testing.T) {
	fb := newTestFallback(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Add("Set-Cookie", "test=val; Domain=other.example.com; Path=/")
		w.Write([]byte("<html></html>")) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	cookies := rec.Result().Cookies()
	require.Len(t, cookies, 1, "expected 1 cookie, got %d", len(cookies))
	assert.Equal(t, "other.example.com", cookies[0].Domain, "cookie Domain = %q, want %q (unchanged)", cookies[0].Domain, "other.example.com")
}

func TestSetFallbackProxy_SetCookieNoDomainUnchanged(t *testing.T) {
	fb := newTestFallback(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		http.SetCookie(w, &http.Cookie{
			Name:  "test",
			Value: "val",
			Path:  "/",
		})
		w.Write([]byte("<html></html>")) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	cookies := rec.Result().Cookies()
	require.Len(t, cookies, 1, "expected 1 cookie, got %d", len(cookies))
	assert.Empty(t, cookies[0].Domain, "cookie Domain = %q, want empty (already empty)", cookies[0].Domain)
	assert.Equal(t, "val", cookies[0].Value, "cookie Value = %q, want %q", cookies[0].Value, "val")
}

// HTML 里指向上游 host 的绝对 URL 要改写成客户端 origin，否则子资源越过回退代理直连上游。
func TestSetFallbackProxy_RewriteContent(t *testing.T) {
	fb := newTestFallback(t)
	var upstreamHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(`<html><a href="https://` + upstreamHost + `/repo">link</a>` + //nolint:errcheck
			`<turbo-frame src="https://` + upstreamHost + `/repo/releases/expanded_assets/v1">` +
			`</turbo-frame></html>`))
	}))
	defer upstream.Close()
	upstreamHost = upstream.Listener.Addr().String()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/repo/releases", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	// httptest.NewRequest 的 TLS 为 nil，因此 origScheme 默认为 "http"。
	body := rec.Body.String()
	want := "http://my-site.com/repo"
	assert.Contains(t, body, want, "body does not contain %q\nbody: %s", want, body)
	assert.NotContains(t, body, upstreamHost, "body should not contain upstream host %q\nbody: %s", upstreamHost, body)
}

func TestSetFallbackProxy_RewriteContentCSP(t *testing.T) {
	fb := newTestFallback(t)
	var upstreamHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; connect-src 'self' https://"+upstreamHost+" api."+upstreamHost)
		w.Write([]byte("<html></html>")) //nolint:errcheck
	}))
	defer upstream.Close()
	upstreamHost = upstream.Listener.Addr().String()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	csp := rec.Header().Get("Content-Security-Policy")
	assert.NotContains(t, csp, "https://"+upstreamHost, "CSP should not contain https://%s\ncsp: %s", upstreamHost, csp)
	// httptest.NewRequest 的 TLS 为 nil → origScheme = "http"。
	assert.Contains(t, csp, "http://my-site.com", "CSP should contain http://my-site.com\ncsp: %s", csp)
	assert.Contains(t, csp, "api."+upstreamHost, "CSP should still contain api.%s\ncsp: %s", upstreamHost, csp)
}

// CSP 里不带 scheme 的裸主机源（GitHub 的 worker-src 就是这种）同样要重写。
func TestSetFallbackProxy_RewriteCSPBareHost(t *testing.T) {
	fb := newTestFallback(t)
	var upstreamHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy",
			"worker-src "+upstreamHost+"/assets-cdn/worker/ "+upstreamHost+"/assets/ gist."+upstreamHost+"/assets-cdn/worker/")
		w.Write([]byte("<html></html>")) //nolint:errcheck
	}))
	defer upstream.Close()
	upstreamHost = upstream.Listener.Addr().String()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	csp := rec.Header().Get("Content-Security-Policy")
	// 用空格前缀限定独立 token，避免命中 gist.<host> 的子串。
	assert.NotContains(t, csp, " "+upstreamHost+"/assets-cdn/worker/", "CSP should not contain bare %q/assets-cdn/worker/\ncsp: %s", upstreamHost, csp)
	assert.Contains(t, csp, "my-site.com/assets-cdn/worker/", "CSP should contain my-site.com/assets-cdn/worker/\ncsp: %s", csp)
	assert.Contains(t, csp, "my-site.com/assets/", "CSP should contain my-site.com/assets/\ncsp: %s", csp)
	assert.Contains(t, csp, "gist."+upstreamHost, "CSP should still contain gist.%s\ncsp: %s", upstreamHost, csp)
}

func TestSetFallbackProxy_RewriteCSPMixed(t *testing.T) {
	fb := newTestFallback(t)
	var upstreamHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy",
			"connect-src 'self' https://"+upstreamHost+" "+upstreamHost+"/api "+
				"api."+upstreamHost+" https://other.example.com")
		w.Write([]byte("<html></html>")) //nolint:errcheck
	}))
	defer upstream.Close()
	upstreamHost = upstream.Listener.Addr().String()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	csp := rec.Header().Get("Content-Security-Policy")
	assert.NotContains(t, csp, "https://"+upstreamHost, "CSP should not contain https://%s\ncsp: %s", upstreamHost, csp)
	assert.NotContains(t, csp, " "+upstreamHost+"/", "CSP should not contain bare %q/\ncsp: %s", upstreamHost, csp)
	assert.Contains(t, csp, "my-site.com", "CSP should contain my-site.com\ncsp: %s", csp)
	assert.Contains(t, csp, "api."+upstreamHost, "CSP should still contain api.%s\ncsp: %s", upstreamHost, csp)
	assert.Contains(t, csp, "other.example.com", "CSP should still contain other.example.com\ncsp: %s", csp)
}

func TestSetFallbackProxy_RewriteContentGzip(t *testing.T) {
	fb := newTestFallback(t)
	var upstreamHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 上游忽略 identity、照旧发 gzip 时也必须能解压重写。
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Encoding", "gzip")
		gw := gzip.NewWriter(w)
		gw.Write([]byte(`<html><a href="https://` + upstreamHost + `/test">link</a></html>`)) //nolint:errcheck
		gw.Close()                                                                            //nolint:errcheck
	}))
	defer upstream.Close()
	upstreamHost = upstream.Listener.Addr().String()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	{
		ce := rec.Header().Get("Content-Encoding")
		assert.Empty(t, ce, "Content-Encoding = %q, want empty", ce)
	}
	body := rec.Body.String()
	// httptest.NewRequest 的 TLS 为 nil → origScheme = "http"。
	assert.Contains(t, body, "http://my-site.com/test", "body should contain rewritten URL\nbody: %s", body)
	assert.NotContains(t, body, upstreamHost, "body should not contain upstream host %q\nbody: %s", upstreamHost, body)
}

func TestSetFallbackProxy_RewriteContentNonHTML(t *testing.T) {
	fb := newTestFallback(t)
	var upstreamHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"url":"https://` + upstreamHost + `/api"}`)) //nolint:errcheck
	}))
	defer upstream.Close()
	upstreamHost = upstream.Listener.Addr().String()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	assert.NotContains(t, rec.Body.String(), "my-site.com", "non-HTML body should not be rewritten\nbody: %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), upstreamHost, "non-HTML body should contain upstream host\nbody: %s", rec.Body.String())
}

func TestSetFallbackProxy_RewriteContentAcceptEncoding_ClientGzip(t *testing.T) {
	fb := newTestFallback(t)
	var gotAE string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAE = r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html></html>")) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	assert.Equal(t, "identity, gzip", gotAE, "upstream received Accept-Encoding %q, want %q", gotAE, "identity, gzip")
}

func TestSetFallbackProxy_RewriteContentAcceptEncoding_ClientNoGzip(t *testing.T) {
	fb := newTestFallback(t)
	var gotAE string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAE = r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html></html>")) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	assert.Equal(t, "identity", gotAE, "upstream received Accept-Encoding %q, want %q", gotAE, "identity")
}

// 重写后按客户端的 Accept-Encoding 决定是否重新压缩。
func TestSetFallbackProxy_RewriteContent_RecompressGzip(t *testing.T) {
	fb := newTestFallback(t)
	var upstreamHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><a href="https://` + upstreamHost + `/test">link</a></html>`)) //nolint:errcheck
	}))
	defer upstream.Close()
	upstreamHost = upstream.Listener.Addr().String()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	{
		ce := rec.Header().Get("Content-Encoding")
		assert.Equal(t, "gzip", ce, "Content-Encoding = %q, want %q", ce, "gzip")
	}

	gr, err := gzip.NewReader(rec.Body)
	require.NoError(t, err, "gzip reader")
	body, _ := io.ReadAll(gr)
	gr.Close() //nolint:errcheck
	assert.Contains(t, string(body), "http://my-site.com/test", "decompressed body should contain rewritten URL\nbody: %s", body)
	assert.NotContains(t, string(body), upstreamHost, "body should not contain upstream host %q\nbody: %s", upstreamHost, body)
}

// 客户端没要 gzip 就不能回 gzip，否则浏览器解不开。
func TestSetFallbackProxy_RewriteContent_NoRecompressWhenClientNoGzip(t *testing.T) {
	fb := newTestFallback(t)
	var upstreamHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Encoding", "gzip")
		gw := gzip.NewWriter(w)
		gw.Write([]byte(`<html><a href="https://` + upstreamHost + `/test">link</a></html>`)) //nolint:errcheck
		gw.Close()                                                                            //nolint:errcheck
	}))
	defer upstream.Close()
	upstreamHost = upstream.Listener.Addr().String()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	{
		ce := rec.Header().Get("Content-Encoding")
		assert.Empty(t, ce, "Content-Encoding = %q, want empty (client does not accept gzip)", ce)
	}
	body := rec.Body.String()
	assert.Contains(t, body, "http://my-site.com/test", "body should contain rewritten URL\nbody: %s", body)
}

func TestClientAcceptsGzip(t *testing.T) {
	tests := []struct {
		ae   string
		want bool
	}{
		{"", false},
		{"identity", false},
		{"gzip", true},
		{"gzip, deflate", true},
		{"deflate, gzip", true},
		{"gzip;q=0", false},
		{"gzip;q=0.0", false},
		{"gzip;q=0.1", true},
		{"gzip;q=1", true},
		{"gzip;q=1.0", true},
		{"*", true},
		{"*;q=0", false},
		{"br", false},
		{"deflate", false},
		{"  gzip  ", true},
	}
	for _, tt := range tests {
		{
			got := clientAcceptsGzip(tt.ae)
			assert.Equal(t, tt.want, got, "clientAcceptsGzip(%q) = %v, want %v", tt.ae, got, tt.want)
		}
	}
}

// Origin 必须改写成上游 host，否则 Rails 的 CSRF 防护会拒绝该请求。
func TestSetFallbackProxy_RewriteOrigin(t *testing.T) {
	fb := newTestFallback(t)
	var gotOrigin string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotOrigin = r.Header.Get("Origin")
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html></html>")) //nolint:errcheck
	}))
	defer upstream.Close()
	upstreamHost := upstream.Listener.Addr().String()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodPost, "/session", nil)
	req.Host = "my-site.com"
	req.Header.Set("Origin", "http://my-site.com")
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	want := "http://" + upstreamHost
	assert.Equal(t, want, gotOrigin, "upstream received Origin %q, want %q", gotOrigin, want)
}

func TestSetFallbackProxy_RewriteReferer(t *testing.T) {
	fb := newTestFallback(t)
	var gotReferer string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotReferer = r.Header.Get("Referer")
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html></html>")) //nolint:errcheck
	}))
	defer upstream.Close()
	upstreamHost := upstream.Listener.Addr().String()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodPost, "/session", nil)
	req.Host = "my-site.com"
	req.Header.Set("Referer", "http://my-site.com/login")
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	want := "http://" + upstreamHost + "/login"
	assert.Equal(t, want, gotReferer, "upstream received Referer %q, want %q", gotReferer, want)
}

func TestSetFallbackProxy_OtherHostOriginUnchanged(t *testing.T) {
	fb := newTestFallback(t)
	var gotOrigin string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotOrigin = r.Header.Get("Origin")
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html></html>")) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodPost, "/session", nil)
	req.Host = "my-site.com"
	req.Header.Set("Origin", "http://other.example.com")
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	assert.Equal(t, "http://other.example.com", gotOrigin, "upstream received Origin %q, want %q (unchanged)", gotOrigin, "http://other.example.com")
}

func TestSetFallbackProxy_NoOriginNoError(t *testing.T) {
	fb := newTestFallback(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html></html>")) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodPost, "/session", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code, "status = %d, want %d", rec.Code, http.StatusOK)
}

// /__cdn__/<host>/<path> 的请求以路径里的 host 为目标，而不是主上游。
func TestSetFallbackProxy_CDNRoute(t *testing.T) {
	fb := newTestFallback(t)
	var gotHost, gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("upstream")) //nolint:errcheck
	}))
	defer upstream.Close()

	cdnServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		gotPath = r.URL.Path
		w.Write([]byte("cdn-content")) //nolint:errcheck
	}))
	defer cdnServer.Close()
	cdnHost := cdnServer.Listener.Addr().String()

	{
		err := fb.setProxy(upstream.URL, false, []string{cdnHost})
		require.NoError(t, err)
	}

	// 实例是测试私有的，跳过自签名证书校验无需还原。
	fb.proxy.Transport = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}

	req := httptest.NewRequest(http.MethodGet, cdnPathPrefix+cdnHost+"/assets/foo.css", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	assert.Equal(t, cdnHost, gotHost, "CDN received Host %q, want %q", gotHost, cdnHost)
	assert.Equal(t, "/assets/foo.css", gotPath, "CDN received Path %q, want %q", gotPath, "/assets/foo.css")
}

// 不在允许列表的 host 必须落回主上游，否则 /__cdn__/ 就成了开放代理。
func TestSetFallbackProxy_CDNRouteDisallowedHost(t *testing.T) {
	fb := newTestFallback(t)
	var gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Write([]byte("upstream")) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, []string{"allowed.cdn.com"})
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, cdnPathPrefix+"evil.cdn.com/assets/foo.css", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	assert.Equal(t, cdnPathPrefix+"evil.cdn.com/assets/foo.css", gotPath, "upstream received Path %q, want %q (passed through)", gotPath, cdnPathPrefix+"evil.cdn.com/assets/foo.css")
}

func TestSetFallbackProxy_CDNHTMLRewrite(t *testing.T) {
	fb := newTestFallback(t)
	var upstreamHost string
	cdnHost := "cdn.example.com"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><link rel="stylesheet" href="https://` + cdnHost + `/assets/foo.css">` + //nolint:errcheck
			`<script src="https://` + cdnHost + `/assets/bar.js"></script></html>`))
	}))
	defer upstream.Close()
	upstreamHost = upstream.Listener.Addr().String()
	_ = upstreamHost

	{
		err := fb.setProxy(upstream.URL, false, []string{cdnHost})
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	body := rec.Body.String()
	wantPrefix := "http://my-site.com" + cdnPathPrefix + cdnHost
	assert.Contains(t, body, wantPrefix+"/assets/foo.css", "body should contain %q/assets/foo.css\nbody: %s", wantPrefix, body)
	assert.Contains(t, body, wantPrefix+"/assets/bar.js", "body should contain %q/assets/bar.js\nbody: %s", wantPrefix, body)
	assert.NotContains(t, body, "https://"+cdnHost, "body should not contain https://%s\nbody: %s", cdnHost, body)
}

func TestSetFallbackProxy_CDNCSPRewrite(t *testing.T) {
	fb := newTestFallback(t)
	cdnHost := "cdn.example.com"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; style-src 'self' https://"+cdnHost+" "+cdnHost+"/assets/; script-src "+cdnHost)
		w.Write([]byte("<html></html>")) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, []string{cdnHost})
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	csp := rec.Header().Get("Content-Security-Policy")
	wantCSPHost := "my-site.com" + cdnPathPrefix + cdnHost
	assert.Contains(t, csp, "http://"+wantCSPHost, "CSP should contain http://%s\ncsp: %s", wantCSPHost, csp)
	// 原始 CDN 主机与重写形式并存，JS 动态构造的 CDN URL 才不会被 CSP 拦下。
}

// 未配置的域名留在原地，不当作 CDN。
func TestSetFallbackProxy_CDNNotConfigured(t *testing.T) {
	fb := newTestFallback(t)
	cdnHost := "cdn.example.com"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><link href="https://` + cdnHost + `/foo.css"></html>`)) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	body := rec.Body.String()
	assert.Contains(t, body, "https://"+cdnHost+"/foo.css", "body should contain unchanged CDN URL\nbody: %s", body)
}

// 子域的 /__cdn__/ 请求以子域主机为目标，不折叠到父域。
func TestSetFallbackProxy_CDNSubdomainRoute(t *testing.T) {
	fb := newTestFallback(t)
	cdnParent := "githubassets.com"
	cdnSub := "github.githubassets.com"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("upstream")) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, []string{cdnParent})
		require.NoError(t, err)
	}

	// 子域在测试环境解析不了，用自定义 Transport 只捕获目标主机。
	var capturedHost string
	fb.proxy.Transport = &roundTripFunc{
		fn: func(req *http.Request) (*http.Response, error) {
			capturedHost = req.URL.Host
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/html"}},
				Body:       io.NopCloser(bytes.NewReader([]byte("<html></html>"))),
				Request:    req,
			}, nil
		},
	}

	req := httptest.NewRequest(http.MethodGet, cdnPathPrefix+cdnSub+"/assets/foo.css", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	assert.Equal(t, cdnSub, capturedHost, "upstream host = %q, want %q (subdomain)", capturedHost, cdnSub)
}

// x-es 头必须在转发前剥掉，否则代理协议痕迹会漏给回退站点。
func TestServeFallbackProxyStripsXESHeader(t *testing.T) {
	fb := newTestFallback(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, nil)
		require.NoError(t, err)
	}

	var captured *http.Request
	fb.proxy.Transport = &roundTripFunc{
		fn: func(req *http.Request) (*http.Response, error) {
			captured = req
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/html"}},
				Body:       io.NopCloser(bytes.NewReader([]byte("<html></html>"))),
				Request:    req,
			}, nil
		},
	}

	req := httptest.NewRequest(http.MethodGet, "/v3/tcp", nil)
	req.Host = "my-site.com"
	req.Header.Set("x-es", "UQ8k8i0v8JX5m6pQ2lC1AQ") // 22 字符的 base64url salt
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0")
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	require.NotNil(t, captured, "expected upstream request to be captured")
	{
		got := captured.Header.Get("x-es")
		assert.Empty(t, got, "x-es header leaked to upstream: %q", got)
	}
	{
		got := captured.Header.Get("User-Agent")
		assert.NotEmpty(t, got, "non-proxy headers should be preserved")
	}
}

// roundTripFunc 只捕获请求，不建立真实连接。
type roundTripFunc struct {
	fn func(*http.Request) (*http.Response, error)
}

func (rt *roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return rt.fn(req)
}

func TestSetFallbackProxy_CDNSubdomainHTMLRewrite(t *testing.T) {
	fb := newTestFallback(t)
	cdnParent := "githubassets.com"
	cdnSub := "github.githubassets.com"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><link rel="stylesheet" href="https://` + cdnSub + `/assets/foo.css">` + //nolint:errcheck
			`<link rel="stylesheet" href="https://` + cdnParent + `/assets/bar.css"></html>`))
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, []string{cdnParent})
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	body := rec.Body.String()
	wantSub := "http://my-site.com" + cdnPathPrefix + cdnSub + "/assets/foo.css"
	assert.Contains(t, body, wantSub, "body should contain %q\nbody: %s", wantSub, body)
	wantParent := "http://my-site.com" + cdnPathPrefix + cdnParent + "/assets/bar.css"
	assert.Contains(t, body, wantParent, "body should contain %q\nbody: %s", wantParent, body)
	assert.NotContains(t, body, "https://"+cdnSub, "body should not contain https://%s\nbody: %s", cdnSub, body)
	assert.NotContains(t, body, "https://"+cdnParent, "body should not contain https://%s\nbody: %s", cdnParent, body)
}

// 只按字符串后缀判断子域，会把 notgithubassets.com 误判成 githubassets.com 的子域。
func TestSetFallbackProxy_CDNNonMatchingSubdomain(t *testing.T) {
	fb := newTestFallback(t)
	cdnParent := "githubassets.com"
	fakeHost := "notgithubassets.com"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><link href="https://` + fakeHost + `/foo.css"></html>`)) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, []string{cdnParent})
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	body := rec.Body.String()
	assert.Contains(t, body, "https://"+fakeHost+"/foo.css", "body should contain unchanged %q URL\nbody: %s", fakeHost, body)
	assert.NotContains(t, body, cdnPathPrefix+fakeHost, "body should not contain /__cdn__/%s\nbody: %s", fakeHost, body)
}

func TestSetFallbackProxy_CDNCSPSubdomainRewrite(t *testing.T) {
	fb := newTestFallback(t)
	cdnParent := "githubassets.com"
	cdnSub := "github.githubassets.com"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; style-src 'self' https://"+cdnSub+" "+cdnSub+"/assets/ "+
				cdnSub+" https://"+cdnParent+" "+cdnParent+"/assets/")
		w.Write([]byte("<html></html>")) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, []string{cdnParent})
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	csp := rec.Header().Get("Content-Security-Policy")
	wantSubScheme := "http://my-site.com" + cdnPathPrefix + cdnSub
	assert.Contains(t, csp, wantSubScheme, "CSP should contain %q\ncsp: %s", wantSubScheme, csp)
	wantSubBare := "my-site.com" + cdnPathPrefix + cdnSub
	assert.Contains(t, csp, wantSubBare+"/assets/", "CSP should contain %q/assets/\ncsp: %s", wantSubBare, csp)
	wantParentScheme := "http://my-site.com" + cdnPathPrefix + cdnParent
	assert.Contains(t, csp, wantParentScheme, "CSP should contain %q\ncsp: %s", wantParentScheme, csp)
}

// 响应体读不出来（不支持的 br 编码）时 CSP 仍必须重写，否则 /__cdn__/ 路径被 CSP 拦掉。
func TestSetFallbackProxy_CSPRewrittenEvenWhenBodyUnreadable(t *testing.T) {
	fb := newTestFallback(t)
	cdnParent := "githubassets.com"
	cdnSub := "github.githubassets.com"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// 返回无法解压的 br，让响应体重写走跳过分支。
		w.Header().Set("Content-Encoding", "br")
		w.Header().Set("Content-Security-Policy",
			"default-src 'none'; style-src 'unsafe-inline' "+cdnSub+" https://"+cdnSub+
				"; script-src "+cdnSub)
		w.Write([]byte("some brotli content that cannot be decompressed")) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, []string{cdnParent})
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	csp := rec.Header().Get("Content-Security-Policy")
	assert.Contains(t, csp, "my-site.com"+cdnPathPrefix+cdnSub, "CSP should contain my-site.com%s%s\ncsp: %s", cdnPathPrefix, cdnSub, csp)
}

// 裸主机的 CSP 源重写后必须带末尾 /，否则只精确匹配该路径、子资源被拦。
func TestSetFallbackProxy_CDNCSPTrailingSlash(t *testing.T) {
	fb := newTestFallback(t)
	cdnParent := "githubassets.com"
	cdnSub := "github.githubassets.com"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy",
			"style-src 'unsafe-inline' "+cdnSub+"; script-src https://"+cdnSub)
		w.Write([]byte("<html></html>")) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, []string{cdnParent})
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	csp := rec.Header().Get("Content-Security-Policy")
	wantBare := "my-site.com" + cdnPathPrefix + cdnSub + "/"
	assert.Contains(t, csp, wantBare, "CSP should contain %q (with trailing /)\ncsp: %s", wantBare, csp)
	wantScheme := "http://my-site.com" + cdnPathPrefix + cdnSub + "/"
	assert.Contains(t, csp, wantScheme, "CSP should contain %q (with trailing /)\ncsp: %s", wantScheme, csp)
}

// 只扫 HTML：JS 的 URL 是动态拼的，扫不可靠还白费 CPU。
func TestSetFallbackProxy_NonRewritableContentType(t *testing.T) {
	fb := newTestFallback(t)
	cdnHost := "github.githubassets.com"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		w.Write([]byte(`fetch("https://` + cdnHost + `/data.js");`)) //nolint:errcheck
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, []string{"githubassets.com"})
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	body := rec.Body.String()
	assert.Contains(t, body, "https://"+cdnHost, "JS body should preserve original URL (not rewritten)\nbody: %s", body)
}

// 指向 CDN 域名的 3xx 要改写成 /__cdn__/，浏览器才能通过回退代理跟随。
func TestSetFallbackProxy_CDNLocationRewrite(t *testing.T) {
	fb := newTestFallback(t)
	cdnHost := "raw.githubusercontent.com"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://"+cdnHost+"/nange/easyss/master/assets/img/tray2.png")
		w.WriteHeader(http.StatusMovedPermanently)
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, []string{"githubusercontent.com"})
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/nange/easyss/raw/master/assets/img/tray2.png", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	want := "http://my-site.com" + cdnPathPrefix + cdnHost + "/nange/easyss/master/assets/img/tray2.png"
	{
		got := rec.Header().Get("Location")
		assert.Equal(t, want, got, "Location = %q, want %q", got, want)
	}
}

func TestSetFallbackProxy_CDNLocationNotRewrittenWhenNotConfigured(t *testing.T) {
	fb := newTestFallback(t)
	cdnHost := "raw.githubusercontent.com"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://"+cdnHost+"/some/path")
		w.WriteHeader(http.StatusFound)
	}))
	defer upstream.Close()

	{
		err := fb.setProxy(upstream.URL, false, []string{"githubassets.com"})
		require.NoError(t, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "my-site.com"
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)

	want := "https://" + cdnHost + "/some/path"
	{
		got := rec.Header().Get("Location")
		assert.Equal(t, want, got, "Location = %q, want %q (unchanged)", got, want)
	}
}
