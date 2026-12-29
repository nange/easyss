package handler

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/crypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// depState 是 withDeployment 最近构造出的实例的部署身份，仅用于断言。
var depState *deployment

// withDeployment 用固定种子/主题构造独立实例并设为包级内置实例
// （serveProbe 与零值 ProxyHandler 也拿到同一套身份），测试结束清空。
func withDeployment(t *testing.T, seed []byte, theme string) *Fallback {
	t.Helper()
	fb, err := NewFallback(FallbackConfig{}, WithSeed(seed), WithTheme(theme))
	require.NoError(t, err, "NewFallback")
	setBuiltinFallbackForTest(fb)
	depState = fb.dep
	t.Cleanup(func() {
		setBuiltinFallbackForTest(nil)
		depState = nil
	})
	return fb
}

func seedOf(n int) []byte {
	s := seed32(n)
	return s[:]
}

func seed32(n int) [32]byte {
	return sha256.Sum256([]byte(fmt.Sprintf("test-seed-%d", n)))
}

func TestInitFallback_Deterministic(t *testing.T) {
	first := renderAll(t, seedOf(1))
	second := renderAll(t, seedOf(1))

	for path, body := range first {
		assert.Equal(t, body, second[path], "path %q: same seed produced different bytes", path)
	}
}

func TestFallbackInstance_Isolated(t *testing.T) {
	first := withDeployment(t, seedOf(2), "")
	firstHome := first.renderPage("/")

	second := withDeployment(t, seedOf(3), "")
	secondHome := second.renderPage("/")

	assert.NotEqual(t, firstHome, secondHome, "two instances produced the same home page")
	assert.NotEqual(t, first.dep.site.Name, second.dep.site.Name, "two instances produced the same site name %q", first.dep.site.Name)
	assert.Equal(t, firstHome, first.renderPage("/"), "an instance changed its own rendering after another instance was constructed")
}

// 包级内置实例的惰性构造在并发下安全，且所有调用者拿到同一个实例。
func TestBuiltinFallback_ConcurrentInit(t *testing.T) {
	fb, err := NewFallback(FallbackConfig{}, WithSeed(seedOf(4)))
	require.NoError(t, err, "NewFallback")
	setBuiltinFallbackForTest(fb)
	t.Cleanup(func() { setBuiltinFallbackForTest(nil) })

	var wg sync.WaitGroup
	results := make([]*Fallback, 50)
	for i := range 50 {
		wg.Go(func() { results[i] = builtinFallback() })
	}
	wg.Wait()

	require.NotNil(t, results[0], "deployment not initialized")
	for i, got := range results {
		require.Same(t, results[0], got, "call %d got a different builtin instance", i)
	}
	require.NotNil(t, results[0].dep, "builtin instance has no deployment identity")
}

// 不同部署的首页字节差异率要足够高，站点名与 Last-Modified 也要不同。
func TestInitFallback_DifferentSeedsDiffer(t *testing.T) {
	a := renderAll(t, seedOf(10))
	depA := depState.site.Name
	modA := depState.lastModified

	b := renderAll(t, seedOf(11))

	bodyA, bodyB := a["/"], b["/"]
	require.NotEqual(t, bodyA, bodyB, "two seeds produced identical home pages")
	assert.NotEqual(t, depA, depState.site.Name, "two seeds produced the same site name %q", depA)
	assert.False(t, modA.Equal(depState.lastModified), "two seeds produced the same Last-Modified")

	diff := byteDiffRatio(bodyA, bodyB)
	assert.GreaterOrEqual(t, diff, 0.30, "home page byte difference ratio = %.3f, want >= 0.30", diff)
}

func TestInitFallback_DeploymentSpace(t *testing.T) {
	palettes := make(map[string]int)
	homes := make(map[string]int)
	for i := range 50 {
		fb := withDeployment(t, seedOf(100+i), "")
		palettes[string(fb.dep.theme.CSS)]++
		homes[string(fb.renderPage("/"))]++
	}

	{
		distinct := len(palettes)
		assert.GreaterOrEqual(t, distinct, 45, "only %d distinct palettes out of 50 seeds", distinct)
	}
	{
		distinct := len(homes)
		assert.GreaterOrEqual(t, distinct, 50, "only %d distinct home pages out of 50 seeds", distinct)
	}
}

// 首页可见组合空间（跨部署）必须远大于固定主题与文案的乘积。
// 用各池实际规模相乘得到下界：任何一个池被改小，这条断言就会失败。
func TestVisibleCombinationSpace(t *testing.T) {
	withDeployment(t, seedOf(900), "")

	const (
		hues        = 360 // 基准色相
		saturations = 26  // 30-55%
		radii       = 4
		widths      = 6
		lineHeights = 4
		headSizes   = 4
		opacities   = 4
		textSats    = 12
	)
	themesN := len(themes)
	fonts := len(fontStacks)
	siteNames := len(siteNouns) * len(siteSuffixes)
	taglinesN := len(taglines)
	navSpace := combinationCount(len(navCandidates), 2) + combinationCount(len(navCandidates), 3)

	frag := contentPools.fragments("home")
	contentSpace := len(frag.Titles) * len(frag.Headings) * len(frag.Intros) *
		len(frag.Bodies) * (len(frag.Extras) + 1)

	space := hues * saturations * radii * widths * lineHeights * headSizes * opacities *
		textSats * themesN * fonts * siteNames * taglinesN * navSpace * contentSpace

	t.Logf("visible combination space = %.3g (themes=%d fonts=%d siteNames=%d nav=%d content=%d)",
		float64(space), themesN, fonts, siteNames, navSpace, contentSpace)

	const wantSpace = 1_000_000
	assert.GreaterOrEqual(t, space, wantSpace, "visible combination space = %d, want >= %d", space, wantSpace)
	assert.GreaterOrEqual(t, siteNames, 100, "site name space = %d, want >= 100", siteNames)
}

func combinationCount(n, k int) int {
	if k > n {
		return 0
	}
	result := 1
	for i := range k {
		result = result * (n - i) / (i + 1)
	}
	return result
}

func TestNewSiteIdentity_PoolCoverage(t *testing.T) {
	names := make(map[string]bool)
	for i := range 200 {
		names[newSiteIdentity(seed32(200+i)).Name] = true
	}
	assert.GreaterOrEqual(t, len(names), 100, "only %d distinct site names out of 200 seeds", len(names))
}

var placeholderRe = regexp.MustCompile(`\{\{\w+\}\}`)

// 任何一次派生都不得把 {{token}} 占位符发给扫描器。
func TestThemeCSSTokensResolved(t *testing.T) {
	for i := range 20 {
		fb := withDeployment(t, seedOf(300+i), "")

		css := string(fb.dep.theme.CSS)
		{
			m := placeholderRe.FindString(css)
			require.Empty(t, m, "seed %d: unreplaced token %s in theme CSS", i, m)
		}
		require.NotContains(t, css, "{{", "seed %d: leftover braces in theme CSS", i)
		require.NotContains(t, css, "}}", "seed %d: leftover braces in theme CSS", i)
		require.False(t, strings.Contains(css, "#") && strings.Contains(css, "{{"), "seed %d: mixed tokens and literals", i)
	}
}

// 任意一次派生都要得到可读配色：主题 CSS 里的 token 已被替换，只能直接校验调色板。
func TestThemeCSS_Contrast(t *testing.T) {
	for i := range 40 {
		fb := withDeployment(t, seedOf(400+i), "")
		for _, check := range validatePalette(themePalette(fb.dep.seed, fb.dep.theme)) {
			assert.GreaterOrEqual(t, check.Got, check.Min-0.01, "seed %d: %s contrast = %.2f, want >= %.2f", i, check.Name, check.Got, check.Min)
		}
	}
}

// 拼错的 token 会原样出现在发给扫描器的 CSS 里。
func TestThemesJSON_TokenWhitelist(t *testing.T) {
	allowed := map[string]bool{
		"font_body": true, "bg": true, "surface": true, "text": true, "text_muted": true,
		"border": true, "accent": true, "accent_dark": true, "accent_text": true,
		"heading_color": true, "header_bg": true, "header_fg": true, "nav_bg": true,
		"nav_fg": true, "nav_fg_hover": true, "shadow": true, "tagline_opacity": true,
		"radius": true, "max_width": true, "line_height": true, "heading_size": true,
	}

	tokenRe := regexp.MustCompile(`\{\{(\w+)\}\}`)
	seen := make(map[string]bool)
	for _, theme := range themes {
		for _, m := range tokenRe.FindAllStringSubmatch(string(theme.CSS), -1) {
			assert.True(t, allowed[m[1]], "theme %q: unknown CSS token %q", theme.Name, m[1])
			seen[m[1]] = true
		}
	}
	for name := range allowed {
		assert.True(t, seen[name], "token %q is declared but never used in themes.json", name)
	}
	for _, theme := range themes {
		assert.Contains(t, []string{"light", "dark"}, theme.Mode, "theme %q: Mode = %q, want light|dark", theme.Name, theme.Mode)
	}
}

func TestComposeContent_Shape(t *testing.T) {
	fb := withDeployment(t, seedOf(500), "")

	for _, path := range []string{"/", "/about", "/services", "/blog", "/contact", "/random"} {
		content := composeContent(fb.dep, path, detectPageType(path))
		{
			n := len(content.Paragraphs)
			assert.GreaterOrEqual(t, n, 2, "path %q: %d paragraphs, want 2-6", path, n)
			assert.LessOrEqual(t, n, 6, "path %q: %d paragraphs, want 2-6", path, n)
		}
		assert.NotEmpty(t, strings.TrimSpace(content.Heading), "path %q: empty heading", path)
		assert.NotEmpty(t, strings.TrimSpace(content.Footer), "path %q: empty footer", path)
		// 页脚的 {site}/{year} 未解析就会把字面占位符发给扫描器。
		assert.False(t, strings.ContainsAny(content.Footer, "{}"), "path %q: footer %q has unresolved placeholders", path, content.Footer)
		for _, p := range content.Paragraphs {
			assert.NotEmpty(t, strings.TrimSpace(p), "path %q: empty paragraph", path)
		}
	}
}

// 资源文件缺字段时不能 panic：rand.IntN(0) 会 panic，空池必须有守卫。
func TestComposeContent_EmptyPools(t *testing.T) {
	fb := withDeployment(t, seedOf(501), "")

	saved := contentPools
	contentPools = contentPool{}
	t.Cleanup(func() { contentPools = saved })

	content := composeContent(fb.dep, "/", "home")
	assert.NotEmpty(t, content.Paragraphs, "empty pools should still produce a fallback paragraph")
	assert.NotEmpty(t, strings.TrimSpace(content.Footer), "empty pools should still produce a footer")

	for i := range 10 {
		_ = pickRand(gen(seed32(i), "empty"), []string(nil))
		_ = pickRand(gen(seed32(i), "empty"), []int{})
	}
}

func TestLegacyContentPool(t *testing.T) {
	fb := withDeployment(t, seedOf(502), "")

	saved := contentPools
	contentPools = contentPool{Pages: legacyPool{
		"home": {{Title: "Legacy Home", Heading: "Legacy Heading", Paragraphs: []string{"Legacy paragraph."}}},
	}}
	t.Cleanup(func() { contentPools = saved })

	content := composeContent(fb.dep, "/", "home")
	assert.Equal(t, "Legacy Heading", content.Heading, "legacy heading = %q", content.Heading)
	if assert.Len(t, content.Paragraphs, 1, "legacy paragraphs = %v", content.Paragraphs) {
		assert.Equal(t, "Legacy paragraph.", content.Paragraphs[0], "legacy paragraphs = %v", content.Paragraphs)
	}
}

func TestNavItems_LinksResolve(t *testing.T) {
	for i := range 50 {
		fb := withDeployment(t, seedOf(600+i), "")
		nav := fb.dep.nav

		require.GreaterOrEqual(t, len(nav), 3, "seed %d: %d nav items, want 3-4", i, len(nav))
		require.LessOrEqual(t, len(nav), 4, "seed %d: %d nav items, want 3-4", i, len(nav))
		assert.Equal(t, "/", nav[0].Href, "seed %d: first nav item href = %q, want /", i, nav[0].Href)
		seen := map[string]bool{}
		for _, item := range nav {
			assert.False(t, seen[item.Href], "seed %d: duplicate nav href %q", i, item.Href)
			seen[item.Href] = true
			assert.NotEmpty(t, item.Label, "seed %d: empty nav label for %q", i, item.Href)
		}
	}
}

func TestNavItems_SpaceCoversAliases(t *testing.T) {
	combos := make(map[string]bool)
	for i := range 50 {
		fb := withDeployment(t, seedOf(700+i), "")
		var labels []string
		for _, item := range fb.dep.nav {
			labels = append(labels, item.Label+"@"+item.Href)
		}
		combos[strings.Join(labels, "|")] = true
	}
	assert.GreaterOrEqual(t, len(combos), 30, "only %d distinct nav combinations out of 50 seeds", len(combos))
}

func doFallback(fb *Fallback, target string, headers map[string]string, method string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	fb.Serve(rec, req)
	return rec
}

func TestServeFallback_ContentHeaders(t *testing.T) {
	fb := withDeployment(t, seedOf(800), "")

	rec := doFallback(fb, "/", nil, http.MethodGet)
	require.Equal(t, http.StatusOK, rec.Code, "status = %d, want 200", rec.Code)
	for _, header := range []string{"ETag", "Last-Modified", "Content-Length", "Accept-Ranges", "Vary"} {
		assert.NotEmpty(t, rec.Header().Get(header), "missing %s header", header)
	}
	{
		got := rec.Header().Get("Content-Length")
		assert.Equal(t, fmt.Sprint(rec.Body.Len()), got, "Content-Length = %s, body length = %d", got, rec.Body.Len())
	}
	assert.Empty(t, rec.Header().Get("Server"), "fallback handler must not set the server-level Server header")
	{
		_, err := http.ParseTime(rec.Header().Get("Last-Modified"))
		require.NoError(t, err, "Last-Modified not parseable")
	}
}

// 静态文件不存在时，Accept 不改变状态；404 沿用 Caddy 默认的空正文。
func TestServeFallback_UnknownPathStatus(t *testing.T) {
	fb := withDeployment(t, seedOf(801), "")

	browser := map[string]string{"Accept": "text/html,application/xhtml+xml;q=0.9"}
	for _, headers := range []map[string]string{browser, nil} {
		rec := doFallback(fb, "/x9f2ab", headers, http.MethodGet)
		assert.Equal(t, http.StatusNotFound, rec.Code, "unknown path: status = %d, want 404", rec.Code)
		assert.Zero(t, rec.Body.Len(), "404 body = %q, want empty", rec.Body.String())
	}
	for _, path := range []string{"/", "/about", "/services", "/blog", "/contact"} {
		{
			rec := doFallback(fb, path, browser, http.MethodGet)
			assert.Equal(t, http.StatusOK, rec.Code, "known path %q: status = %d, want 200", path, rec.Code)
		}
	}
	// 超长路径按普通未知路径处理：长度上限不得引入可探测的状态码差异。
	long := "/" + strings.Repeat("a", 4096)
	{
		rec := doFallback(fb, long, browser, http.MethodGet)
		assert.Equal(t, http.StatusNotFound, rec.Code, "over-long path with Accept: text/html: status = %d, want 404", rec.Code)
	}
	// 资源存在性先于方法检查：不存在的 POST 仍是 404，不会变成 405。
	{
		rec := doFallback(fb, "/x9f2ab", nil, http.MethodPost)
		assert.Equal(t, http.StatusNotFound, rec.Code, "unknown POST: status = %d, want 404", rec.Code)
	}
}

// 客户端打开的流不带 Accept 头；未知端点现在与浏览器一样得到 Caddy 的空 404。
func clientStreamHeaders(salt string) map[string]string {
	h := map[string]string{
		"User-Agent":    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"Content-Type":  "application/octet-stream",
		"Cache-Control": "no-store",
	}
	if salt != "" {
		h["x-es"] = salt
	}
	return h
}

func masterKeyForTest() []byte {
	key, err := crypto.DeriveMasterKey("test-password")
	if err != nil {
		panic(err)
	}
	return key
}

func serveProbe(t *testing.T, seed []byte, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	fb := withDeployment(t, seed, "")
	h, err := NewProbeHandler(masterKeyForTest(), make([]byte, 64), fb)
	if err != nil {
		panic(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v3/probe", nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// 客户端请求不存在的端点时得到与浏览器相同的空 404；探针据非 200 判定端点不存在。
func TestClientRequestShapes_UnknownEndpoints404(t *testing.T) {
	for _, tt := range []struct {
		name    string
		headers map[string]string
	}{
		{"probe no token", clientStreamHeaders("")},
		{"probe bad base64", clientStreamHeaders("not-base64!!")},
		{"probe wrong token", clientStreamHeaders("d3Jvbmd0b2tlbg")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rec := serveProbe(t, seedOf(810), tt.headers)
			assert.Equal(t, http.StatusNotFound, rec.Code, "status = %d, want 404", rec.Code)
			assert.Empty(t, rec.Header().Get("Content-Type"), "404 Content-Type = %q, want none", rec.Header().Get("Content-Type"))
			assert.Zero(t, rec.Body.Len(), "404 body = %q, want empty", rec.Body.String())
		})
	}

	// 带有效 x-es 的解密失败路径由 reject_test.go 覆盖（同样断言空 404）。
	h := NewProxyHandler(ProxyHandlerConfig{
		MasterKey: masterKeyForTest(),
		Timeouts:  config.NewTimeouts(time.Second),
	})
	for _, tt := range []struct {
		name    string
		method  string
		body    []byte
		headers map[string]string
	}{
		{"get on tcp endpoint", http.MethodGet, []byte("x"), clientStreamHeaders("")},
		{"post without x-es", http.MethodPost, []byte("x"), clientStreamHeaders("")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, "/v3/tcp", bytes.NewReader(tt.body))
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			req.Header.Del("Accept")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			assert.Equal(t, http.StatusNotFound, rec.Code, "status = %d, want 404", rec.Code)
			assert.Zero(t, rec.Body.Len(), "404 body = %q, want empty", rec.Body.String())
		})
	}
}

// /v3/* 四个端点都必须命中各自 handler，绝不掉进 "/" 的 fallback；
// 这四个 Handle 调用与 server/server.go 的注册模式必须一致。
func TestEndpointRoutingContract(t *testing.T) {
	const probeStub = "/v3/probe-stub"

	fb := withDeployment(t, seedOf(812), "")

	mux := http.NewServeMux()
	proxy := &ProxyHandler{} // 非 HTTP/2 请求会走内置 fallback，不解引用任何字段
	mux.Handle("/v3/tcp", proxy)
	mux.Handle("/v3/udp", proxy)
	mux.Handle("/v3/icmp", proxy)
	mux.Handle(probeStub, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !r.ProtoAtLeast(2, 0) {
			fb.Serve(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fb.Serve(w, r)
	})

	for _, endpoint := range []string{"/v3/tcp", "/v3/udp", "/v3/icmp", probeStub} {
		req := httptest.NewRequest(http.MethodPost, endpoint, nil)
		_, pattern := mux.Handler(req)
		assert.Equal(t, endpoint, pattern, "%s: routed to %q, want the endpoint handler", endpoint, pattern)
	}

	req := httptest.NewRequest(http.MethodGet, "/x9f2ab", nil)
	req.Header.Set("User-Agent", clientStreamHeaders("")["User-Agent"])
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code, "client-shaped unknown path: status = %d, want 404", rec.Code)
	assert.Zero(t, rec.Body.Len(), "client-shaped unknown path body = %q, want empty", rec.Body.String())

	req = httptest.NewRequest(http.MethodGet, "/x9f2ab", nil)
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code, "browser-shaped unknown path: status = %d, want 404", rec.Code)
}

func TestServeFallback_NotModified(t *testing.T) {
	fb := withDeployment(t, seedOf(802), "")

	first := doFallback(fb, "/about", nil, http.MethodGet)
	etag := first.Header().Get("ETag")
	lastModified := first.Header().Get("Last-Modified")
	lm, err := http.ParseTime(lastModified)
	require.NoError(t, err, "parse Last-Modified")

	tests := []struct {
		name    string
		headers map[string]string
		want    int
	}{
		{"no conditional headers", nil, http.StatusOK},
		{"matching etag", map[string]string{"If-None-Match": etag}, http.StatusNotModified},
		{"etag list", map[string]string{"If-None-Match": `"other", ` + etag}, http.StatusNotModified},
		{"weak etag", map[string]string{"If-None-Match": "W/" + etag}, http.StatusNotModified},
		{"wildcard etag", map[string]string{"If-None-Match": "*"}, http.StatusNotModified},
		{"stale etag", map[string]string{"If-None-Match": `"deadbeef"`}, http.StatusOK},
		{
			"same second ims",
			map[string]string{"If-Modified-Since": lm.Format(http.TimeFormat)},
			http.StatusNotModified,
		},
		{
			"later ims",
			map[string]string{"If-Modified-Since": lm.Add(time.Hour).Format(http.TimeFormat)},
			http.StatusNotModified,
		},
		{
			"earlier ims",
			map[string]string{"If-Modified-Since": lm.Add(-time.Hour).Format(http.TimeFormat)},
			http.StatusOK,
		},
		{
			"etag wins over stale ims",
			map[string]string{
				"If-None-Match":     etag,
				"If-Modified-Since": lm.Add(-time.Hour).Format(http.TimeFormat),
			},
			http.StatusNotModified,
		},
		{
			"etag wins over fresh ims",
			map[string]string{
				"If-None-Match":     `"deadbeef"`,
				"If-Modified-Since": lm.Add(time.Hour).Format(http.TimeFormat),
			},
			http.StatusOK,
		},
		{
			"malformed ims ignored",
			map[string]string{"If-Modified-Since": "not-a-date"},
			http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := doFallback(fb, "/about", tt.headers, http.MethodGet)
			assert.Equal(t, tt.want, rec.Code, "status = %d, want %d", rec.Code, tt.want)
			if tt.want == http.StatusNotModified {
				assert.Zero(t, rec.Body.Len(), "304 response carried %d body bytes", rec.Body.Len())
			}
			if tt.want == http.StatusNotModified {
				{
					got := rec.Header().Get("ETag")
					assert.Equal(t, etag, got, "304 ETag = %q, want %q", got, etag)
				}
			}
		})
	}
}

func TestServeFallback_Head(t *testing.T) {
	fb := withDeployment(t, seedOf(803), "")

	get := doFallback(fb, "/services", nil, http.MethodGet)
	head := doFallback(fb, "/services", nil, http.MethodHead)

	assert.Equal(t, get.Header().Get("Content-Length"), head.Header().Get("Content-Length"), "HEAD Content-Length = %q, GET = %q", head.Header().Get("Content-Length"), get.Header().Get("Content-Length"))
	// ResponseRecorder 不做 HEAD 去体（那是 net/http.Server 的职责），只断言长度契约。
	assert.NotEmpty(t, head.Header().Get("Content-Length"), "HEAD response lacks Content-Length")
}

// Caddy 用 "<纳秒时间戳 base36>-<长度 base36>" 的强验证器。
func TestServeFallback_ETagShape(t *testing.T) {
	fb := withDeployment(t, seedOf(804), "")

	first := doFallback(fb, "/about", nil, http.MethodGet)
	want := `"` + strconv.FormatInt(fb.dep.lastModified.UnixNano(), 36) + "-" +
		strconv.FormatInt(int64(first.Body.Len()), 36) + `"`
	{
		got := first.Header().Get("ETag")
		assert.Equal(t, want, got, "ETag = %q, want %q", got, want)
	}
	// ETag 的 mtime 与 Last-Modified 必须同源，否则两个验证器互相矛盾。
	lm, err := http.ParseTime(first.Header().Get("Last-Modified"))
	require.NoError(t, err, "parse Last-Modified")
	assert.Equal(t, fb.dep.lastModified.Unix(), lm.Unix(), "Last-Modified = %v, want %v", lm, fb.dep.lastModified)

	second := doFallback(fb, "/about", nil, http.MethodGet).Header().Get("ETag")
	assert.Equal(t, first.Header().Get("ETag"), second, "ETag changed within a deployment: %q -> %q", first.Header().Get("ETag"), second)

	// ServeContent 在 304 带 ETag 时省略 Last-Modified，但 ETag 保持不变。
	notModified := doFallback(fb, "/about",
		map[string]string{"If-None-Match": first.Header().Get("ETag")}, http.MethodGet)
	require.Equal(t, http.StatusNotModified, notModified.Code, "status = %d, want 304", notModified.Code)
	{
		got := notModified.Header().Get("Last-Modified")
		assert.Empty(t, got, "304 Last-Modified = %q, want none when ETag is present", got)
	}
	assert.Equal(t, first.Header().Get("ETag"), notModified.Header().Get("ETag"), "304 ETag changed")
}

// 声明了 Accept-Ranges: bytes 就必须真的实现 Range：对 10 字节区间回整份 200 是最容易
// 复现的"不是真实静态服务器"证据，越界区间则必须是 416 而不是整份内容。
func TestServeFallback_Range(t *testing.T) {
	fb := withDeployment(t, seedOf(807), "")
	full := doFallback(fb, "/about", nil, http.MethodGet)
	size := full.Body.Len()

	tests := []struct {
		name       string
		spec       string
		wantStatus int
		wantLen    int
		wantRange  string
	}{
		{"前缀区间", "bytes=0-9", http.StatusPartialContent, 10, fmt.Sprintf("bytes 0-9/%d", size)},
		{"开区间", "bytes=10-", http.StatusPartialContent, size - 10, fmt.Sprintf("bytes 10-%d/%d", size-1, size)},
		{"后缀区间", "bytes=-10", http.StatusPartialContent, 10, fmt.Sprintf("bytes %d-%d/%d", size-10, size-1, size)},
		{"末尾越界按长度截断", fmt.Sprintf("bytes=%d-", size-3), http.StatusPartialContent, 3,
			fmt.Sprintf("bytes %d-%d/%d", size-3, size-1, size)},
		{"完全越界", fmt.Sprintf("bytes=%d-", size), http.StatusRequestedRangeNotSatisfiable, -1,
			fmt.Sprintf("bytes */%d", size)},
		{"非 bytes 单位", "items=0-1", http.StatusRequestedRangeNotSatisfiable, -1, ""},
		// 标准库只接受小写 bytes=；start > end 与语法错误都回 416。
		{"大写单位", "BYTES=0-9", http.StatusRequestedRangeNotSatisfiable, -1, ""},
		{"start 大于 end", "bytes=9-3", http.StatusRequestedRangeNotSatisfiable, -1, ""},
		{"缺少短横线", "bytes=0", http.StatusRequestedRangeNotSatisfiable, -1, ""},
		{"非数字语法错误", "bytes=abc-1", http.StatusRequestedRangeNotSatisfiable, -1, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := doFallback(fb, "/about", map[string]string{"Range": tt.spec}, http.MethodGet)
			require.Equal(t, tt.wantStatus, rec.Code, "status = %d, want %d", rec.Code, tt.wantStatus)
			if tt.wantLen >= 0 {
				assert.Len(t, rec.Body.Bytes(), tt.wantLen, "body = %d bytes, want %d", rec.Body.Len(), tt.wantLen)
			}
			{
				got := rec.Header().Get("Content-Range")
				assert.Equal(t, tt.wantRange, got, "Content-Range = %q, want %q", got, tt.wantRange)
			}
			if rec.Code == http.StatusPartialContent {
				assert.Equal(t, "bytes", rec.Header().Get("Accept-Ranges"), "206 Accept-Ranges")
			}
			if tt.wantStatus == http.StatusPartialContent {
				assert.Contains(t, full.Body.String(), rec.Body.String(), "partial body is not a slice of the full page")
			}
		})
	}

	// 416 由 ServeContent 直接写出，保留标准库的文本错误，而不是 Caddy 默认空错误页。
	out := doFallback(fb, "/about", map[string]string{"Range": fmt.Sprintf("bytes=%d-", size)}, http.MethodGet)
	assert.Equal(t, "invalid range: failed to overlap\n", out.Body.String(), "416 body")
	{
		got := out.Header().Get("Content-Type")
		assert.Equal(t, "text/plain; charset=utf-8", got, "416 Content-Type = %q, want text/plain", got)
	}
	assert.Equal(t, "nosniff", out.Header().Get("X-Content-Type-Options"), "416 X-Content-Type-Options")
	assert.Equal(t, fmt.Sprintf("bytes */%d", size), out.Header().Get("Content-Range"), "416 Content-Range")
	assert.Empty(t, out.Header().Get("ETag"), "ServeContent strips ETag from its 416 error")

	// 前缀区间逐字节核对，避免上面只比较长度。
	prefix := doFallback(fb, "/about", map[string]string{"Range": "bytes=0-9"}, http.MethodGet)
	assert.Equal(t, full.Body.Bytes()[:10], prefix.Body.Bytes(), "range body does not match the page prefix")

	// If-Range 不匹配时回整份内容；匹配当前验证器时仍按区间处理（RFC 9110 §13.1.5）。
	stale := doFallback(fb, "/about", map[string]string{
		"Range": "bytes=0-9", "If-Range": `"stale"`,
	}, http.MethodGet)
	assert.Equal(t, http.StatusOK, stale.Code, "stale If-Range: status = %d, body = %d, want 200 and %d bytes", stale.Code, stale.Body.Len(), size)
	assert.Len(t, stale.Body.Bytes(), size, "stale If-Range: status = %d, body = %d, want 200 and %d bytes", stale.Code, stale.Body.Len(), size)
	weak := doFallback(fb, "/about", map[string]string{
		"Range": "bytes=0-9", "If-Range": "W/" + full.Header().Get("ETag"),
	}, http.MethodGet)
	assert.Equal(t, http.StatusOK, weak.Code, "weak If-Range: status = %d, want 200", weak.Code)
	fresh := doFallback(fb, "/about", map[string]string{
		"Range": "bytes=0-9", "If-Range": full.Header().Get("ETag"),
	}, http.MethodGet)
	assert.Equal(t, http.StatusPartialContent, fresh.Code, "matching If-Range: status = %d, want 206", fresh.Code)

	// Go 的 ServeContent 要求日期验证器与 Last-Modified 精确相等，晚于当前值仍不匹配。
	later := doFallback(fb, "/about", map[string]string{
		"Range":    "bytes=0-9",
		"If-Range": time.Now().Add(24 * time.Hour).UTC().Format(http.TimeFormat),
	}, http.MethodGet)
	assert.Equal(t, http.StatusOK, later.Code, "future If-Range: status = %d, body = %d, want 200 and %d bytes", later.Code, later.Body.Len(), size)
	assert.Len(t, later.Body.Bytes(), size, "future If-Range: status = %d, body = %d, want 200 and %d bytes", later.Code, later.Body.Len(), size)
	exact := doFallback(fb, "/about", map[string]string{
		"Range": "bytes=0-9", "If-Range": full.Header().Get("Last-Modified"),
	}, http.MethodGet)
	assert.Equal(t, http.StatusPartialContent, exact.Code, "exact If-Range date: status = %d, want 206", exact.Code)
}

// 多区间由标准库写 multipart/byteranges；boundary 每次随机生成，内容按段解析。
func TestServeFallback_MultiRange(t *testing.T) {
	fb := withDeployment(t, seedOf(813), "")
	full := doFallback(fb, "/about", nil, http.MethodGet)
	page := full.Body.Bytes()

	rec := doFallback(fb, "/about", map[string]string{"Range": "bytes=0-1, 3-4"}, http.MethodGet)
	require.Equal(t, http.StatusPartialContent, rec.Code, "status = %d, want 206", rec.Code)
	ct, params, err := mime.ParseMediaType(rec.Header().Get("Content-Type"))
	require.NoError(t, err, "parse multipart Content-Type")
	assert.Equal(t, "multipart/byteranges", ct, "Content-Type media type")
	boundary := params["boundary"]
	require.NotEmpty(t, boundary, "multipart boundary is missing")
	assert.Equal(t, "bytes", rec.Header().Get("Accept-Ranges"), "multipart 206 Accept-Ranges")
	{
		got := rec.Header().Get("Content-Length")
		assert.Equal(t, strconv.Itoa(rec.Body.Len()), got, "Content-Length = %s, want %d", got, rec.Body.Len())
	}

	mr := multipart.NewReader(bytes.NewReader(rec.Body.Bytes()), boundary)
	for _, rg := range []struct{ start, end int }{{0, 1}, {3, 4}} {
		part, err := mr.NextPart()
		require.NoError(t, err, "next multipart part")
		assert.Equal(t, "text/html; charset=utf-8", part.Header.Get("Content-Type"), "part Content-Type")
		assert.Equal(t, fmt.Sprintf("bytes %d-%d/%d", rg.start, rg.end, len(page)), part.Header.Get("Content-Range"), "part Content-Range")
		got, err := io.ReadAll(part)
		require.NoError(t, err, "read multipart part")
		assert.Equal(t, page[rg.start:rg.end+1], got, "part body")
	}
	_, err = mr.NextPart()
	require.ErrorIs(t, err, io.EOF, "multipart reader should be exhausted")

	// 重叠区间总量不超过整份内容时，标准库仍生成 multipart。
	many := make([]string, 0, 64)
	for range 64 {
		many = append(many, "0-1")
	}
	{
		got := doFallback(fb, "/about", map[string]string{"Range": "bytes=" + strings.Join(many, ",")}, http.MethodGet)
		assert.Equal(t, http.StatusPartialContent, got.Code, "overlapping multi-range status = %d, want 206", got.Code)
	}

	// 区间总量超过整份内容时忽略 Range，回完整 200。
	{
		got := doFallback(fb, "/about", map[string]string{"Range": "bytes=0-,0-"}, http.MethodGet)
		assert.Equal(t, http.StatusOK, got.Code, "overlapping full ranges status = %d, want 200", got.Code)
		assert.Equal(t, page, got.Body.Bytes(), "ignored Range must return the full page")
	}

	// 超过标准库默认 200 个区间时整体忽略 Range。
	tooMany := make([]string, 0, 201)
	for range 201 {
		tooMany = append(tooMany, "0-0")
	}
	{
		got := doFallback(fb, "/about", map[string]string{"Range": "bytes=" + strings.Join(tooMany, ",")}, http.MethodGet)
		assert.Equal(t, http.StatusOK, got.Code, "too many ranges status = %d, want 200", got.Code)
		assert.Equal(t, page, got.Body.Bytes(), "too many ranges must return the full page")
	}
}

// 文件存在时先过方法检查：POST 不进入条件请求与 Range，而是 Caddy 的空 405。
func TestServeFallback_ConditionalAndRangeScope(t *testing.T) {
	fb := withDeployment(t, seedOf(811), "")
	page := doFallback(fb, "/about", nil, http.MethodGet)
	etag := page.Header().Get("ETag")

	tests := []struct {
		name    string
		method  string
		headers map[string]string
		want    int
	}{
		{"GET 条件请求命中", http.MethodGet, map[string]string{"If-None-Match": etag}, http.StatusNotModified},
		{"HEAD 条件请求命中", http.MethodHead, map[string]string{"If-None-Match": etag}, http.StatusNotModified},
		{"POST 不得回 304", http.MethodPost, map[string]string{"If-None-Match": etag}, http.StatusMethodNotAllowed},
		{"POST 不得回 206", http.MethodPost, map[string]string{"Range": "bytes=0-9"}, http.StatusMethodNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := doFallback(fb, "/about", tt.headers, tt.method)
			require.Equal(t, tt.want, rec.Code, "status = %d, want %d", rec.Code, tt.want)
			if tt.method == http.MethodPost {
				assert.Zero(t, rec.Body.Len(), "405 body = %q, want empty", rec.Body.String())
				assert.Equal(t, "GET, HEAD", rec.Header().Get("Allow"), "405 Allow")
				assert.Equal(t, "Accept-Encoding", rec.Header().Get("Vary"), "405 Vary")
			}
		})
	}

	// 304 只在请求会得到 200 时才有意义：未知路径的 404 不能因为条件请求变成 304。
	miss := doFallback(fb, "/missing-page", map[string]string{"Accept": "text/html"}, http.MethodGet)
	require.Equal(t, http.StatusNotFound, miss.Code, "unknown path status = %d, want 404", miss.Code)
	// 404 在文件头与 Range 处理之前返回，没有实体头。
	for _, header := range []string{"ETag", "Last-Modified", "Accept-Ranges"} {
		{
			got := miss.Header().Get(header)
			assert.Empty(t, got, "404 %s = %q, want none", header, got)
		}
	}
	again := doFallback(fb, "/missing-page", map[string]string{
		"Accept":        "text/html",
		"If-None-Match": etag,
	}, http.MethodGet)
	assert.Equal(t, http.StatusNotFound, again.Code, "conditional 404 status = %d, want 404", again.Code)
}

// Caddy file_server 只接受 GET/HEAD；其余方法对已存在资源返回空 405 与 Allow。
func TestServeFallback_OtherMethods405(t *testing.T) {
	fb := withDeployment(t, seedOf(812), "")

	for _, method := range []string{
		http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodOptions, http.MethodPatch, http.MethodTrace,
	} {
		t.Run(method, func(t *testing.T) {
			rec := doFallback(fb, "/", nil, method)
			require.Equal(t, http.StatusMethodNotAllowed, rec.Code, "status = %d, want 405", rec.Code)
			assert.Empty(t, rec.Header().Get("Server"), "fallback handler must not set Server")
			assert.Equal(t, "GET, HEAD", rec.Header().Get("Allow"), "405 Allow")
			assert.Equal(t, "Accept-Encoding", rec.Header().Get("Vary"), "405 Vary")
			assert.Zero(t, rec.Body.Len(), "405 body = %q, want empty", rec.Body.String())
		})
	}

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		{
			rec := doFallback(fb, "/", nil, method)
			assert.Equal(t, http.StatusOK, rec.Code, "%s /: status = %d, want 200", method, rec.Code)
		}
	}
}

// 页面头部声明的图标必须是一张合法 ICO（而不是回退页），并且与 /favicon.ico 同一份内容：
// 被引用却不存在的静态资源是最直白的"本站没有资源目录"证据。
func TestServeFallback_Favicon(t *testing.T) {
	fb := withDeployment(t, seedOf(808), "")

	home := doFallback(fb, "/", nil, http.MethodGet).Body.String()
	require.Contains(t, home, `href="`+fb.dep.faviconPath+`"`, "home page does not reference %q", fb.dep.faviconPath)

	icon := doFallback(fb, fb.dep.faviconPath, nil, http.MethodGet)
	require.Equal(t, http.StatusOK, icon.Code, "favicon status = %d, want 200", icon.Code)
	{
		got := icon.Header().Get("Content-Type")
		assert.Equal(t, mime.TypeByExtension(".ico"), got, "Content-Type = %q, want the MIME table's .ico type", got)
	}
	for _, header := range []string{"ETag", "Last-Modified", "Content-Length", "Vary"} {
		assert.NotEmpty(t, icon.Header().Get(header), "missing %s header", header)
	}

	body := icon.Body.Bytes()
	require.GreaterOrEqual(t, len(body), faviconHeaderLen, "icon is %d bytes, too short for an ICO header", len(body))
	{
		got := binary.LittleEndian.Uint16(body[2:])
		assert.Equal(t, uint16(1), got, "ICO type = %d, want 1", got)
	}
	{
		got := binary.LittleEndian.Uint16(body[4:])
		assert.Equal(t, uint16(1), got, "ICO image count = %d, want 1", got)
	}
	assert.Equal(t, byte(faviconSize), body[6], "ICO size = %dx%d, want %dx%d", body[6], body[7], faviconSize, faviconSize)
	assert.Equal(t, byte(faviconSize), body[7], "ICO size = %dx%d, want %dx%d", body[6], body[7], faviconSize, faviconSize)
	{
		got := binary.LittleEndian.Uint16(body[12:])
		assert.Equal(t, uint16(32), got, "ICO bit depth = %d, want 32", got)
	}
	imageLen := binary.LittleEndian.Uint32(body[14:])
	imageOff := binary.LittleEndian.Uint32(body[18:])
	assert.Equal(t, faviconHeaderLen, int(imageOff), "ICO image segment = offset %d len %d, want offset %d and total %d", imageOff, imageLen, faviconHeaderLen, len(body))
	assert.Equal(t, len(body), int(imageOff)+int(imageLen), "ICO image segment = offset %d len %d, want offset %d and total %d", imageOff, imageLen, faviconHeaderLen, len(body))
	// BMP 图像段：BITMAPINFOHEADER + 16×16×4 的 BGRA 像素 + 每行 4 字节对齐的 AND 掩码。
	wantImageLen := faviconBitmapInfoLen + faviconSize*faviconSize*4 + faviconSize*4
	assert.Equal(t, wantImageLen, int(imageLen), "ICO image length = %d, want %d", imageLen, wantImageLen)

	// 浏览器直接请求的 /favicon.ico 必须是同一张图。
	direct := doFallback(fb, "/favicon.ico", nil, http.MethodGet)
	assert.Equal(t, body, direct.Body.Bytes(), "/favicon.ico differs from the declared icon")

	// 图标与页面共用同一层 HTTP 语义：条件请求回 304。
	notModified := doFallback(fb, fb.dep.faviconPath,
		map[string]string{"If-None-Match": icon.Header().Get("ETag")}, http.MethodGet)
	assert.Equal(t, http.StatusNotModified, notModified.Code, "conditional favicon status = %d, want 304", notModified.Code)
}

// 图标按部署种子生成：不同部署的内容与配色不同，同一部署内稳定可复现。
func TestFavicon_PerDeployment(t *testing.T) {
	first := withDeployment(t, seedOf(809), "").dep.favicon
	again := withDeployment(t, seedOf(809), "").dep.favicon
	assert.Equal(t, first, again, "favicon is not reproducible for the same seed")

	other := withDeployment(t, seedOf(810), "").dep.favicon
	assert.NotEqual(t, first, other, "favicon identical across deployments")
}

func TestServeFallback_CustomModesUnchanged(t *testing.T) {
	fb := withDeployment(t, seedOf(806), "")

	dir := makeFallbackDir(t, map[string]string{
		"index.html": "<h1>Home</h1>",
		"404.html":   "<h1>Not Found</h1>",
	})
	{
		err := fb.setDir(dir)
		require.NoError(t, err)
	}

	browser := map[string]string{"Accept": "text/html"}
	rec := doFallback(fb, "/does-not-exist", browser, http.MethodGet)
	assert.Equal(t, http.StatusOK, rec.Code, "dir mode status = %d, want 200 (unchanged)", rec.Code)
	assert.Empty(t, rec.Header().Get("ETag"), "dir mode must not get generated-page caching headers")
	assert.Equal(t, "<h1>Not Found</h1>", rec.Body.String(), "dir mode body = %q", rec.Body.String())
}

// token 必须落在模板里真实存在的元素上，主题不能与模板脱节。
func TestThemesJSON_Structure(t *testing.T) {
	body := string(mustReadFallback("assets/fallback/template.html"))
	for _, want := range []string{
		`<p><span>{{.Tagline}}</span></p>`,
		"{{.HeadExtras}}",
		"{{.FooterNotice}}",
		"{{.BodyClass}}",
		"{{.Analytics}}",
		"{{.Description}}",
	} {
		assert.Contains(t, body, want, "template is missing %q", want)
	}

	for _, theme := range themes {
		assert.Contains(t, string(theme.CSS), "header p span{opacity:{{tagline_opacity}}}", "theme %q: tagline opacity is not scoped to the template's <span>", theme.Name)
		assert.Contains(t, string(theme.CSS), "main a{color:{{accent_text}}}", "theme %q: accent_text token is not applied to a real element", theme.Name)
	}
}

func renderAll(t *testing.T, seed []byte) map[string][]byte {
	t.Helper()
	fb := withDeployment(t, seed, "")
	out := make(map[string][]byte)
	for _, path := range []string{"/", "/about", "/services", "/blog", "/contact", "/random"} {
		out[path] = fb.renderPage(path)
	}
	return out
}

func byteDiffRatio(a, b []byte) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	diff := 0
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			diff++
		}
	}
	diff += abs(len(a) - len(b))
	return float64(diff) / float64(max(len(a), len(b)))
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
