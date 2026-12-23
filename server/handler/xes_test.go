package handler

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/crypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 超长输入仍是合法 base64：长度预检查一旦挪到解码之后，超长头会先被解码（1MB 头约 750KB 缓冲）。
// 返回值看不出解码是否发生，顺序由下面的分配断言守住。
func TestDecodeXESRejectsBeforeDecoding(t *testing.T) {
	huge := strings.Repeat("A", 1<<20)
	for _, s := range []string{
		"",
		strings.Repeat("A", xesSaltB64Len-1),
		strings.Repeat("A", xesSaltB64Len+1),
		strings.Repeat("A", 64<<10),
		huge,
	} {
		{
			_, err := decodeXES(s)
			require.Error(t, err, "decodeXES(%d chars) succeeded, want rejection by length", len(s))
		}
	}

	// 只断言返回 error 抓不到顺序倒退：先解码再按解码长度校验同样报错，分配才是可观测差异。
	{
		n := testing.AllocsPerRun(10, func() { _, _ = decodeXES(huge) })
		assert.Zero(t, n, "length-rejected header decoded anyway: %v allocs/op", n)
	}

	want := bytes.Repeat([]byte{0x5a}, 16)
	b, err := decodeXES(base64.RawURLEncoding.EncodeToString(want))
	require.NoError(t, err, "valid 22-char header: bytes=%d err=%v", len(b), err)
	require.Equal(t, want, b, "valid 22-char header: bytes=%d err=%v", len(b), err)
	{
		_, err := decodeXES(strings.Repeat("!", xesSaltB64Len))
		require.Error(t, err, "22 invalid base64url characters decoded without error")
	}
}

// 上限（MaxHeaderBytes）量级的 x-es 在握手与探测路径上都只算畸形头：得到伪装首页，而不是
// 进入握手等待（408）或限流（429）。
func TestOversizedXESHeaderFallsBack(t *testing.T) {
	huge := strings.Repeat("A", config.ServerMaxHeaderBytes)

	proxy := NewProxyHandler(ProxyHandlerConfig{
		MasterKey: masterKeyForTest(),
		Timeouts:  config.NewTimeouts(time.Second),
	})
	req := h2Request(http.MethodPost, config.EndpointTCP)
	req.Header.Set("x-es", huge)
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)
	requireFallbackHTML(t, rec)

	probe, _, _ := newTestProbeHandler(t)
	probeReq := h2Request(http.MethodGet, "/v3/probe")
	probeReq.Header.Set("x-es", huge)
	probeRec := httptest.NewRecorder()
	probe.ServeHTTP(probeRec, probeReq)
	requireFallbackHTML(t, probeRec)
}

// 22 与 crypto 层的 salt / 能力令牌编码长度同源：那边一改，长度预检查会把所有合法握手
// 拒成伪装页，这里失败比线上全量回落更早暴露。
func TestXESLengthMatchesCryptoSalt(t *testing.T) {
	salt, err := crypto.GenerateSalt()
	require.NoError(t, err)
	{
		got := base64.RawURLEncoding.EncodedLen(len(salt))
		require.Equal(t, xesSaltB64Len, got, "crypto salt encodes to %d chars, x-es precheck expects %d", got, xesSaltB64Len)
	}
	token, err := crypto.ProbeToken(masterKeyForTest())
	require.NoError(t, err)
	require.Len(t, token, xesSaltB64Len, "probe token is %d chars, x-es precheck expects %d", len(token), xesSaltB64Len)
}

func requireFallbackHTML(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, "status = %d, want 200 fallback", rec.Code)
	{
		ct := rec.Header().Get("Content-Type")
		require.True(t, strings.HasPrefix(ct, "text/html"), "Content-Type = %q, want text/html fallback", ct)
	}
}
