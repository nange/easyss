package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/shaper"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/diag"
	"github.com/stretchr/testify/require"
)

// /stats 默认省略 recent_grow_events，只有 detail 为真时才返回。
func TestStatsRecentGrowEventsRequireDetail(t *testing.T) {
	t.Parallel()

	event := diag.GrowEvent{
		Time:     time.Now(),
		Pool:     "h3",
		Live:     2,
		Reason:   "rotation",
		Endpoint: config.EndpointTCP,
		Target:   "example.com:443",
	}
	for _, tc := range []struct {
		name  string
		query string
		want  bool
	}{
		{name: "omitted by default"},
		{name: "detail without value", query: "?detail"},
		{name: "detail one", query: "?detail=1", want: true},
		{name: "detail true", query: "?detail=true", want: true},
		{name: "detail zero", query: "?detail=0"},
		{name: "detail invalid", query: "?detail=yes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := &HTTPProxyServer{
				listenAddr: "127.0.0.1:4321",
				handler: NewStreamHandler(&mockTransport{transportStats: transport.TransportStats{
					GrowEvents: []diag.GrowEvent{event},
				}}, nil, shaper.Config{}, config.Timeouts{}),
			}
			r := httptest.NewRequest(http.MethodGet, "/stats"+tc.query, nil)
			r.RemoteAddr = "127.0.0.1:4321"
			r.Host = "127.0.0.1:4321"
			w := httptest.NewRecorder()

			s.ServeHTTP(w, r)

			require.Equal(t, http.StatusOK, w.Code, "loopback /stats = %d, want %d", w.Code, http.StatusOK)
			var body map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), "decode /stats")
			raw, ok := body["recent_grow_events"]
			require.Equal(t, tc.want, ok, "recent_grow_events present = %t, want %t", ok, tc.want)
			if !tc.want {
				return
			}
			var got []diag.GrowEvent
			require.NoError(t, json.Unmarshal(raw, &got), "decode recent_grow_events")
			require.Len(t, got, 1, "recent_grow_events = %+v, want one event", got)
			require.Equal(t, event.Target, got[0].Target, "recent_grow_events[0] = %+v", got[0])
		})
	}
}
