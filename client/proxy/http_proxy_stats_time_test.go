package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/shaper"
	"github.com/nange/easyss/v3/stats"
	"github.com/stretchr/testify/require"
)

// /stats 的 start_time 必须固定输出 +08:00，不能随进程 time.Local 变成 Z。
// 该测试改写共享的 stats 起始时间，需保持串行。
func TestStatsEndpointReturnsChinaStandardTime(t *testing.T) {
	stats.ResetStartTime()
	t.Cleanup(stats.ResetStartTime)

	s := &HTTPProxyServer{
		listenAddr: "127.0.0.1:4321",
		handler:    NewStreamHandler(&mockTransport{}, nil, shaper.Config{}, config.Timeouts{}),
	}
	r := httptest.NewRequest(http.MethodGet, "/stats", nil)
	r.RemoteAddr = "127.0.0.1:4321"
	r.Host = "127.0.0.1:4321"
	w := httptest.NewRecorder()

	s.ServeHTTP(w, r)

	require.Equal(t, http.StatusOK, w.Code, "loopback /stats = %d, want %d", w.Code, http.StatusOK)
	var body struct {
		StartTime string `json:"start_time"`
	}
	{
		err := json.Unmarshal(w.Body.Bytes(), &body)
		require.NoError(t, err, "decode /stats")
	}
	require.True(t, strings.HasSuffix(body.StartTime, "+08:00"), "start_time = %q, want +08:00 offset", body.StartTime)
	{
		_, err := time.Parse(time.RFC3339Nano, body.StartTime)
		require.NoError(t, err, "parse start_time %q", body.StartTime)
	}
}
