package handler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 本文件的基准是 Caddy v2.11.9 的 clean-URL try_files 站点与 Go 1.27.5 的 http.ServeContent。
func TestServeFallback_CaddyPaths(t *testing.T) {
	fb := withDeployment(t, seedOf(820), "")

	home := doFallback(fb, "/", nil, http.MethodGet)
	require.Equal(t, http.StatusOK, home.Code)
	assert.NotContains(t, home.Body.String(), `href="/about.html"`, "internal .html name leaked into a page link")
	assert.NotContains(t, home.Body.String(), `href="/index.html"`, "internal .html name leaked into a page link")
	assert.Equal(t, "text/html; charset=utf-8", home.Header().Get("Content-Type"))

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		rec := doFallback(fb, "/about/?ref=1", nil, method)
		assert.Equal(t, http.StatusNotFound, rec.Code, "%s trailing slash status = %d, want 404", method, rec.Code)
		assert.Zero(t, rec.Body.Len(), "%s trailing slash body = %q, want empty", method, rec.Body.String())
		assert.Empty(t, rec.Header().Get("Location"), "%s must not redirect", method)
		assert.NotContains(t, rec.Header().Get("Location"), ".html", "internal name leaked into Location")
	}

	miss := doFallback(fb, "/missing/", nil, http.MethodGet)
	assert.Equal(t, http.StatusNotFound, miss.Code, "unknown trailing-slash path status = %d, want 404", miss.Code)
	assert.Empty(t, miss.Header().Get("Location"), "unknown path must not redirect")

	root := doFallback(fb, "/", nil, http.MethodGet)
	assert.Equal(t, http.StatusOK, root.Code, "root path must serve the home page")
}

func TestServeFallback_CaddyPreconditions(t *testing.T) {
	fb := withDeployment(t, seedOf(821), "")
	full := doFallback(fb, "/about", nil, http.MethodGet)
	require.Equal(t, http.StatusOK, full.Code)
	etag := full.Header().Get("ETag")
	lm, err := http.ParseTime(full.Header().Get("Last-Modified"))
	require.NoError(t, err)

	tests := []struct {
		name    string
		headers map[string]string
		want    int
	}{
		{"if-match current", map[string]string{"If-Match": etag}, http.StatusOK},
		{"if-match stale", map[string]string{"If-Match": `"stale"`}, http.StatusPreconditionFailed},
		{"if-match weak", map[string]string{"If-Match": "W/" + etag}, http.StatusPreconditionFailed},
		{"if-unmodified-since earlier", map[string]string{"If-Unmodified-Since": lm.Add(-time.Hour).Format(http.TimeFormat)}, http.StatusPreconditionFailed},
		{"if-unmodified-since current", map[string]string{"If-Unmodified-Since": lm.Format(http.TimeFormat)}, http.StatusOK},
		{"if-match wins over if-unmodified-since", map[string]string{
			"If-Match":            etag,
			"If-Unmodified-Since": lm.Add(-time.Hour).Format(http.TimeFormat),
		}, http.StatusOK},
		{"stale if-none-match wins over future if-modified-since", map[string]string{
			"If-None-Match":     `"stale"`,
			"If-Modified-Since": lm.Add(time.Hour).Format(http.TimeFormat),
		}, http.StatusOK},
		{"wildcard if-none-match", map[string]string{"If-None-Match": "*"}, http.StatusNotModified},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := doFallback(fb, "/about", tt.headers, http.MethodGet)
			assert.Equal(t, tt.want, rec.Code, "status = %d, want %d", rec.Code, tt.want)
			if tt.want == http.StatusPreconditionFailed {
				assert.Zero(t, rec.Body.Len(), "412 body = %q, want empty", rec.Body.String())
			}
		})
	}
}

func TestServeReject_CaddyEmptyBody(t *testing.T) {
	for _, code := range []int{
		http.StatusBadRequest,
		http.StatusNotFound,
		http.StatusMethodNotAllowed,
		http.StatusRequestTimeout,
		http.StatusTooManyRequests,
		http.StatusInternalServerError,
	} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			rec := httptest.NewRecorder()
			serveReject(rec, code)
			assert.Equal(t, code, rec.Code)
			assert.Empty(t, rec.Body.String(), "body = %q, want empty", rec.Body.String())
			assert.Empty(t, rec.Header().Get("Content-Type"), "Content-Type")
			assert.Empty(t, rec.Header().Get("Server"), "handler must not set Server")
			assert.Empty(t, rec.Header().Get("Content-Length"), "Content-Length")
		})
	}
}
