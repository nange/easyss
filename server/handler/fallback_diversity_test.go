package handler

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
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
	for _, header := range []string{"ETag", "Last-Modified", "Content-Length", "Accept-Ranges", "Server"} {
		assert.NotEmpty(t, rec.Header().Get(header), "missing %s header", header)
	}
	{
		got := rec.Header().Get("Content-Length")
		assert.Equal(t, fmt.Sprint(rec.Body.Len()), got, "Content-Length = %s, body length = %d", got, rec.Body.Len())
	}
	{
		got := rec.Header().Get("Server")
		assert.Equal(t, "Caddy", got, "Server = %q, want Caddy", got)
	}
	{
		_, err := http.ParseTime(rec.Header().Get("Last-Modified"))
		require.NoError(t, err, "Last-Modified not parseable")
	}
}

// 浏览器式请求（Accept 含 text/html）对未知路径返回 404，客户端探测仍保持 200。
func TestServeFallback_UnknownPathStatus(t *testing.T) {
	fb := withDeployment(t, seedOf(801), "")

	browser := map[string]string{"Accept": "text/html,application/xhtml+xml;q=0.9"}
	{
		rec := doFallback(fb, "/x9f2ab", browser, http.MethodGet)
		assert.Equal(t, http.StatusNotFound, rec.Code, "unknown path with Accept: text/html: status = %d, want 404", rec.Code)
	}
	for _, path := range []string{"/", "/about", "/services", "/blog", "/contact"} {
		{
			rec := doFallback(fb, path, browser, http.MethodGet)
			assert.Equal(t, http.StatusOK, rec.Code, "known path %q: status = %d, want 200", path, rec.Code)
		}
	}
	// 客户端探测不带 text/html，保持 200 以维持既有响应形状。
	{
		rec := doFallback(fb, "/x9f2ab", nil, http.MethodGet)
		assert.Equal(t, http.StatusOK, rec.Code, "unknown path without Accept: status = %d, want 200", rec.Code)
	}
	// 超长路径按普通未知路径处理：长度上限不得引入可探测的状态码差异。
	long := "/" + strings.Repeat("a", 4096)
	{
		rec := doFallback(fb, long, browser, http.MethodGet)
		assert.Equal(t, http.StatusNotFound, rec.Code, "over-long path with Accept: text/html: status = %d, want 404", rec.Code)
	}
}

// 客户端打开的流不带 Accept 头，服务端的 404 判定只看 Accept 是否含 text/html，
// 因此客户端的请求永远不会拿到 404。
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

// 客户端会遇到的每个 fallback 触发点都必须保持 200 + 页面正文：
// 非 200 会让会话读取报 HandshakeRejectedError、让探测判成 probeInconclusive
// （对不提供 /v3/probe 的老服务端的降级判定永远无法完成）。
func TestClientRequestShapes_Always200(t *testing.T) {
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
			assert.Equal(t, http.StatusOK, rec.Code, "status = %d, want 200 (client contract)", rec.Code)
			{
				ct := rec.Header().Get("Content-Type")
				assert.True(t, strings.HasPrefix(ct, "text/html"), "Content-Type = %q, want text/html", ct)
			}
			assert.Positive(t, rec.Body.Len(), "empty fallback body")
		})
	}

	// 带有效 x-es 的解密失败路径由 reject_test.go 覆盖（同样断言 200）。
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

			assert.Equal(t, http.StatusOK, rec.Code, "status = %d, want 200 (client contract)", rec.Code)
			assert.Positive(t, rec.Body.Len(), "empty fallback body")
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
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		assert.NotEmpty(t, rec.Header().Get("Content-Type"), "%s: no handler matched", endpoint)
	}

	req := httptest.NewRequest(http.MethodGet, "/x9f2ab", nil)
	req.Header.Set("User-Agent", clientStreamHeaders("")["User-Agent"])
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code, "client-shaped unknown path: status = %d, want 200", rec.Code)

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

// ETag 必须是 nginx 对静态文件的 "<十六进制 mtime>-<十六进制长度>" 形态且稳定可复现：
// 十六进制内容摘要的形态是构建工具/框架的特征，与静态站身份不符。
func TestServeFallback_ETagShape(t *testing.T) {
	fb := withDeployment(t, seedOf(804), "")

	first := doFallback(fb, "/about", nil, http.MethodGet)
	want := fmt.Sprintf(`"%x-%x"`, fb.dep.lastModified.Unix(), first.Body.Len())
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

	// 304 必须同时回 ETag 与 Last-Modified：nginx 的静态 304 两者都带，单独回 ETag 与 mtime 不同源。
	notModified := doFallback(fb, "/about",
		map[string]string{"If-None-Match": first.Header().Get("ETag")}, http.MethodGet)
	require.Equal(t, http.StatusNotModified, notModified.Code, "status = %d, want 304", notModified.Code)
	{
		got := notModified.Header().Get("Last-Modified")
		assert.Equal(t, first.Header().Get("Last-Modified"), got, "304 Last-Modified = %q, want %q", got, first.Header().Get("Last-Modified"))
	}
	{
		got := notModified.Header().Get("Server")
		assert.Equal(t, "Caddy", got, "304 Server = %q, want Caddy", got)
	}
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
		{"非 bytes 单位忽略", "items=0-1", http.StatusOK, size, ""},
		// nginx 的解析器对单位大小写不敏感，start > end 与语法错误都回 416 而不是忽略。
		{"大写单位", "BYTES=0-9", http.StatusPartialContent, 10, fmt.Sprintf("bytes 0-9/%d", size)},
		{"start 大于 end", "bytes=9-3", http.StatusRequestedRangeNotSatisfiable, -1,
			fmt.Sprintf("bytes */%d", size)},
		{"缺少短横线", "bytes=0", http.StatusRequestedRangeNotSatisfiable, -1,
			fmt.Sprintf("bytes */%d", size)},
		{"非数字语法错误", "bytes=abc-1", http.StatusRequestedRangeNotSatisfiable, -1,
			fmt.Sprintf("bytes */%d", size)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := doFallback(fb, "/about", map[string]string{"Range": tt.spec}, http.MethodGet)
			require.Equal(t, tt.wantStatus, rec.Code, "status = %d, want %d", rec.Code, tt.wantStatus)
			{
				got := rec.Header().Get("Server")
				assert.Equal(t, "Caddy", got, "Server = %q, want Caddy", got)
			}
			if tt.wantLen >= 0 {
				assert.Len(t, rec.Body.Bytes(), tt.wantLen, "body = %d bytes, want %d", rec.Body.Len(), tt.wantLen)
			}
			{
				got := rec.Header().Get("Content-Range")
				assert.Equal(t, tt.wantRange, got, "Content-Range = %q, want %q", got, tt.wantRange)
			}
			// nginx 的 206 走区间过滤器提前返回，不带 Accept-Ranges（它只出现在忽略 Range 的 200 上）。
			if rec.Code == http.StatusPartialContent {
				assert.Empty(t, rec.Header().Get("Accept-Ranges"), "206 must not carry Accept-Ranges, nginx does not send it")
			}
			if tt.wantStatus == http.StatusPartialContent {
				assert.Contains(t, full.Body.String(), rec.Body.String(), "partial body is not a slice of the full page")
			}
		})
	}

	// 416 走默认错误页：空 body、缺 Server/Content-Type 本身就是可观测特征。
	out := doFallback(fb, "/about", map[string]string{"Range": fmt.Sprintf("bytes=%d-", size)}, http.MethodGet)
	assert.Contains(t, out.Body.String(), "416 Requested Range Not Satisfiable", "416 body = %q, want the Caddy error page", out.Body.String())
	{
		got := out.Header().Get("Server")
		assert.Equal(t, "Caddy", got, "416 Server = %q, want Caddy", got)
	}
	{
		got := out.Header().Get("Content-Type")
		assert.Equal(t, "text/html", got, "416 Content-Type = %q, want text/html", got)
	}
	{
		body := out.Body.String()
		assert.Contains(t, body, "<center>Caddy</center>", "416 error page must identify as Caddy, body = %q", body)
		assert.NotContains(t, body, "nginx", "416 error page must not carry the nginx brand, body = %q", body)
	}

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

	// 日期验证器必须与 Last-Modified 精确相等：nginx 直接比较 if_range_time != last_modified_time，
	// 比 RFC 允许的"晚于即视为未修改"更严格。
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

// 多区间必须回 nginx 的 multipart/byteranges：默认配置下 nginx 收集全部区间后走 multipart 头，
// 回 200 整页是单请求即可区分的偏差。分隔串复刻 nginx 的递增临时编号。
func TestServeFallback_MultiRange(t *testing.T) {
	fb := withDeployment(t, seedOf(813), "")
	full := doFallback(fb, "/about", nil, http.MethodGet)
	page := full.Body.Bytes()

	rec := doFallback(fb, "/about", map[string]string{"Range": "bytes=0-1, 3-4"}, http.MethodGet)
	require.Equal(t, http.StatusPartialContent, rec.Code, "status = %d, want 206", rec.Code)
	{
		got := rec.Header().Get("Server")
		assert.Equal(t, "Caddy", got, "multipart Server = %q, want Caddy", got)
	}
	const boundaryPrefix = "multipart/byteranges; boundary="
	ct := rec.Header().Get("Content-Type")
	require.True(t, strings.HasPrefix(ct, boundaryPrefix), "Content-Type = %q, want %q...", ct, boundaryPrefix)
	boundary := strings.TrimPrefix(ct, boundaryPrefix)
	assert.GreaterOrEqual(t, len(boundary), 11, "boundary = %q, want at least 11 digits", boundary)
	for _, c := range boundary {
		if !assert.True(t, c >= '0' && c <= '9', "boundary = %q, want digits only", boundary) {
			break
		}
	}
	assert.Empty(t, rec.Header().Get("Accept-Ranges"), "multipart 206 must not carry Accept-Ranges")
	{
		got := rec.Header().Get("Content-Length")
		assert.Equal(t, strconv.Itoa(rec.Body.Len()), got, "Content-Length = %s, want %d", got, rec.Body.Len())
	}

	want := new(bytes.Buffer)
	for _, rg := range []struct{ start, end int }{{0, 1}, {3, 4}} {
		fmt.Fprintf(want, "\r\n--%s\r\nContent-Type: text/html; charset=utf-8\r\nContent-Range: bytes %d-%d/%d\r\n\r\n",
			boundary, rg.start, rg.end, len(page))
		want.Write(page[rg.start : rg.end+1])
	}
	fmt.Fprintf(want, "\r\n--%s--\r\n", boundary)
	assert.Equal(t, want.Bytes(), rec.Body.Bytes(), "multipart body = %q, want %q", rec.Body.String(), want.String())

	// 分隔串每次响应递增，与 nginx 的临时编号一致：相同请求不能复用同一个分隔串。
	again := doFallback(fb, "/about", map[string]string{"Range": "bytes=0-1,3-4"}, http.MethodGet)
	assert.NotEqual(t, ct, again.Header().Get("Content-Type"), "boundary must change between responses, as nginx's temp number does")

	// 区间总量超过整份内容 + 4KB 时 nginx 退回整份内容而不是拼 multipart。
	many := make([]string, 0, 64)
	for range 64 {
		many = append(many, "0-1")
	}
	{
		got := doFallback(fb, "/about", map[string]string{"Range": "bytes=" + strings.Join(many, ",")}, http.MethodGet)
		assert.Equal(t, http.StatusOK, got.Code, "oversized multi-range status = %d, want 200 (nginx declines)", got.Code)
	}
}

// 条件请求与 Range 只对 GET/HEAD 且会得到 200 的请求生效：对 POST 回 304/206 既违反 RFC 9110
// §15.4.5，也是真实静态站不会给出的应答，属于"两个请求即可识别"的同类特征。
func TestServeFallback_ConditionalAndRangeScope(t *testing.T) {
	fb := withDeployment(t, seedOf(811), "")
	page := doFallback(fb, "/about", nil, http.MethodGet)
	etag, size := page.Header().Get("ETag"), page.Body.Len()

	tests := []struct {
		name    string
		method  string
		headers map[string]string
		want    int
	}{
		{"GET 条件请求命中", http.MethodGet, map[string]string{"If-None-Match": etag}, http.StatusNotModified},
		{"HEAD 条件请求命中", http.MethodHead, map[string]string{"If-None-Match": etag}, http.StatusNotModified},
		{"POST 不得回 304", http.MethodPost, map[string]string{"If-None-Match": etag}, http.StatusOK},
		{"POST 不得回 206", http.MethodPost, map[string]string{"Range": "bytes=0-9"}, http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := doFallback(fb, "/about", tt.headers, tt.method)
			require.Equal(t, tt.want, rec.Code, "status = %d, want %d", rec.Code, tt.want)
			if tt.method == http.MethodPost {
				assert.Len(t, rec.Body.Bytes(), size, "body = %d bytes, want the full %d", rec.Body.Len(), size)
			}
		})
	}

	// 304 只在请求会得到 200 时才有意义：未知路径的 404 不能因为条件请求变成 304。
	miss := doFallback(fb, "/missing-page", map[string]string{"Accept": "text/html"}, http.MethodGet)
	require.Equal(t, http.StatusNotFound, miss.Code, "unknown path status = %d, want 404", miss.Code)
	// nginx 的 range/条件过滤器对非 200 直接返回：404 没有实体头，只带错误页自己的头。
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

// GET/HEAD/POST 之外的方法对静态站一律 405：所有方法都回整页是最短的单请求特征之一，
// 统一处理不会让任何端点显得特殊。
func TestServeFallback_OtherMethods405(t *testing.T) {
	fb := withDeployment(t, seedOf(812), "")

	for _, method := range []string{
		http.MethodPut, http.MethodDelete, http.MethodOptions, http.MethodPatch, http.MethodTrace,
	} {
		t.Run(method, func(t *testing.T) {
			rec := doFallback(fb, "/", nil, method)
			require.Equal(t, http.StatusMethodNotAllowed, rec.Code, "status = %d, want 405", rec.Code)
			{
				got := rec.Header().Get("Server")
				assert.Equal(t, "Caddy", got, "Server = %q, want Caddy", got)
			}
			assert.Contains(t, rec.Body.String(), "405 Not Allowed", "body = %q, want the Caddy error page", rec.Body.String())
			assert.Contains(t, rec.Body.String(), "<center>Caddy</center>", "405 error page must identify as Caddy, body = %q", rec.Body.String())
			assert.NotContains(t, rec.Body.String(), "nginx", "405 error page must not carry the nginx brand, body = %q", rec.Body.String())
		})
	}

	// 协议只用 POST，GET/HEAD 是静态站的基本方法，三者必须继续返回页面。
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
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
		assert.Equal(t, "image/x-icon", got, "Content-Type = %q, want image/x-icon", got)
	}
	for _, header := range []string{"ETag", "Last-Modified", "Content-Length"} {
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
