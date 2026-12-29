package handler

import (
	"bytes"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/crypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// h2Request 构建一个 HTTP/2 请求；httptest.NewRequest 默认生成 HTTP/1.1 请求，
// probe handler（与 proxy handler 一样）会以 fallback 页面拒绝它。
func h2Request(method, target string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	req.Proto = "HTTP/2.0"
	req.ProtoMajor = 2
	req.ProtoMinor = 0
	return req
}

func newTestProbeHandler(t *testing.T) (*ProbeHandler, string, []byte) {
	t.Helper()
	masterKey, err := crypto.DeriveMasterKey("test-password")
	require.NoError(t, err)
	token, err := crypto.ProbeToken(masterKey)
	require.NoError(t, err)
	payload := make([]byte, 4096)
	{
		_, err := io.ReadFull(rand.Reader, payload)
		require.NoError(t, err)
	}
	h, err := NewProbeHandler(masterKey, payload, nil)
	require.NoError(t, err)
	return h, token, payload
}

func TestProbeHandlerValidToken(t *testing.T) {
	h, token, payload := newTestProbeHandler(t)

	req := h2Request(http.MethodGet, "/v3/probe")
	req.Header.Set("x-es", token)
	rr := httptest.NewRecorder()

	h.ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code, "status = %d, want 200", rr.Code)
	{
		ct := rr.Header().Get("Content-Type")
		require.Equal(t, "application/octet-stream", ct, "Content-Type = %q, want application/octet-stream", ct)
	}
	{
		cc := rr.Header().Get("Cache-Control")
		require.Equal(t, "no-store", cc, "Cache-Control = %q, want no-store", cc)
	}
	{
		cl := rr.Header().Get("Content-Length")
		require.Equal(t, "4096", cl, "Content-Length = %q, want 4096", cl)
	}
	require.Equal(t, payload, rr.Body.Bytes(), "body differs from the pre-generated payload")

	// 第二个请求必须返回同一缓冲区内容。
	req2 := h2Request(http.MethodGet, "/v3/probe")
	req2.Header.Set("x-es", token)
	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, req2)
	require.Equal(t, payload, rr2.Body.Bytes(), "second response differs from the pre-generated payload")
}

func TestProbeHandlerMultiplier(t *testing.T) {
	h, token, payload := newTestProbeHandler(t)
	cases := []struct {
		name  string
		query string
		want  int
	}{
		{"default", "", 1},
		{"explicit", "?mult=3", 3},
		{"invalid falls back to 1", "?mult=abc", 1},
		{"non-positive falls back to 1", "?mult=0", 1},
		{"capped", "?mult=" + strconv.Itoa(config.ProbeMaxMultiplier+1), config.ProbeMaxMultiplier},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := h2Request(http.MethodGet, "/v3/probe"+tc.query)
			req.Header.Set("x-es", token)
			rr := httptest.NewRecorder()

			h.ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code, "status = %d, want 200", rr.Code)
			want := bytes.Repeat(payload, tc.want)
			require.Equal(t, want, rr.Body.Bytes(), "body length = %d, want %d (%dx payload)", rr.Body.Len(), len(want), tc.want)
			{
				cl := rr.Header().Get("Content-Length")
				require.Equal(t, strconv.Itoa(len(want)), cl, "Content-Length = %q, want %d", cl, len(want))
			}
		})
	}
}

func TestProbeHandlerRejectsInvalidToken(t *testing.T) {
	h, _, _ := newTestProbeHandler(t)

	cases := []struct {
		name  string
		token string
	}{
		{"missing token", ""},
		{"garbage token", "not-a-valid-token"},
		{"wrong token", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := h2Request(http.MethodGet, "/v3/probe")
			if tc.token != "" {
				req.Header.Set("x-es", tc.token)
			}
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			require.Equal(t, http.StatusOK, rr.Code, "status = %d, want 200 fallback", rr.Code)
			{
				ct := rr.Header().Get("Content-Type")
				require.True(t, strings.HasPrefix(ct, "text/html"), "Content-Type = %q, want fallback HTML", ct)
			}
			require.NotEqual(t, 4096, rr.Body.Len(), "fallback response must not contain the probe payload")
		})
	}
}

func TestProbeHandlerRejectsHTTP1(t *testing.T) {
	h, token, _ := newTestProbeHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/v3/probe", nil) // HTTP/1.1
	req.Header.Set("x-es", token)
	rr := httptest.NewRecorder()

	h.ServeHTTP(rr, req)

	{
		ct := rr.Header().Get("Content-Type")
		require.True(t, strings.HasPrefix(ct, "text/html"), "Content-Type = %q, want fallback HTML for HTTP/1.1", ct)
	}
}

func TestProbeHandlerRateLimit(t *testing.T) {
	h, token, _ := newTestProbeHandler(t)

	// 耗尽按 IP 计数的令牌桶（容量 100），随后下一个请求被 429 拒绝。
	ip := "203.0.113.7"
	for i := range 100 {
		require.True(t, h.limiter.Allow(ip), "bucket drained earlier than expected at request %d", i+1)
	}

	req := h2Request(http.MethodGet, "/v3/probe")
	req.Header.Set("x-es", token)
	req.RemoteAddr = ip + ":12345"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	require.Equal(t, http.StatusTooManyRequests, rr.Code, "status = %d, want 429", rr.Code)
	// 错误响应必须带 Server 头与 HTML 错误页：空 body 或缺 Server 头本身就是可观测特征。
	{
		got := rr.Header().Get("Server")
		assert.Equal(t, "Caddy", got, "Server = %q, want Caddy", got)
	}
	assert.Contains(t, rr.Body.String(), "429 Too Many Requests", "body = %q, want the Caddy error page", rr.Body.String())
	assert.Contains(t, rr.Body.String(), "<center>Caddy</center>", "429 error page must identify as Caddy, body = %q", rr.Body.String())
	assert.NotContains(t, rr.Body.String(), "nginx", "429 error page must not carry the nginx brand, body = %q", rr.Body.String())
}
