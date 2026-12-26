package connpool

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUTLSDialUsesHTTP2(t *testing.T) {
	protoCh := make(chan string, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		protoCh <- r.Proto
		w.WriteHeader(http.StatusOK)
	}))
	srv.EnableHTTP2 = true
	srv.Config.Protocols = &http.Protocols{}
	srv.Config.Protocols.SetHTTP2(true)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	slot := newSlot(realFactory{tlsCfg: &tls.Config{InsecureSkipVerify: true}}, config.NewTimeouts(time.Second))
	t.Cleanup(func() { _ = slot.pool().Close() })

	req, err := http.NewRequest(http.MethodPost, srv.URL, nil)
	require.NoError(t, err)
	resp, err := slot.pool().RoundTrip(req)
	require.NoError(t, err)
	defer resp.Body.Close() //nolint:errcheck
	_, _ = io.Copy(io.Discard, resp.Body)

	{
		got := <-protoCh
		require.Equal(t, "HTTP/2.0", got, "server got %s, want HTTP/2.0", got)
	}
}

// TestHTTP2Transport_Non200StatusIsRejected 验证握手以非 200 状态应答
// （例如 408 Request Timeout）时会快速失败并返回 HandshakeRejectedError，
// 而不是把拒绝正文暴露给记录读取器。
func TestHTTP2Transport_Non200StatusIsRejected(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusRequestTimeout)
	}))
	srv.EnableHTTP2 = true
	srv.Config.Protocols = &http.Protocols{}
	srv.Config.Protocols.SetHTTP2(true)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	tr, err := newH2(Config{
		ServerURL: srv.URL,
		Factory:   realFactory{tlsCfg: &tls.Config{InsecureSkipVerify: true}},
		Timeouts:  config.Timeouts{Base: time.Second},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
		HighPriority: true,
	})
	require.NoError(t, err)
	defer stream.Close() //nolint:errcheck

	buf := make([]byte, 16)
	_, err = stream.Read(buf)
	require.Error(t, err, "expected a rejection error, got nil")
	require.True(t, transport.IsHandshakeRejected(err), "expected HandshakeRejectedError, got: %v", err)
}

// TestHTTP2Transport_200StatusReadsBody 验证 200 响应会作为普通的可读正文呈现。
func TestHTTP2Transport_200StatusReadsBody(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello"))
	}))
	srv.EnableHTTP2 = true
	srv.Config.Protocols = &http.Protocols{}
	srv.Config.Protocols.SetHTTP2(true)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	tr, err := newH2(Config{
		ServerURL: srv.URL,
		Factory:   realFactory{tlsCfg: &tls.Config{InsecureSkipVerify: true}},
		Timeouts:  config.Timeouts{Base: time.Second},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
		HighPriority: true,
	})
	require.NoError(t, err)
	defer stream.Close() //nolint:errcheck

	body, err := io.ReadAll(stream)
	require.NoError(t, err)
	require.Equal(t, "hello", string(body), "got %q, want %q", body, "hello")
}

// TestHTTP2Transport_200PageIsRejected 验证 200 + 网页在响应头阶段就被识别：口令不匹配
// 时服务端回落的正是伪装首页，不能让记录读取器把 HTML 误解析成密文。
func TestHTTP2Transport_200PageIsRejected(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>fallback</body></html>"))
	}))
	srv.EnableHTTP2 = true
	srv.Config.Protocols = &http.Protocols{}
	srv.Config.Protocols.SetHTTP2(true)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	tr, err := newH2(Config{
		ServerURL: srv.URL,
		Factory:   realFactory{tlsCfg: &tls.Config{InsecureSkipVerify: true}},
		Timeouts:  config.Timeouts{Base: time.Second},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
		HighPriority: true,
	})
	require.NoError(t, err)
	defer stream.Close() //nolint:errcheck

	_, err = stream.Read(make([]byte, 16))
	require.True(t, transport.IsServerAnsweredWithPage(err), "expected ServerAnsweredWithPageError, got: %v", err)
}

func TestIsWebPageResponse(t *testing.T) {
	t.Parallel()

	tests := []struct {
		ct   string
		want bool
	}{
		{ct: "", want: false},
		{ct: "application/octet-stream", want: false},
		{ct: "text/plain; charset=utf-8", want: false},
		{ct: "application/json", want: false},
		{ct: "text/html", want: true},
		{ct: "text/html; charset=utf-8", want: true},
		{ct: "application/xhtml+xml", want: true},
	}
	for _, tt := range tests {
		{
			got := isWebPageResponse(tt.ct)
			assert.Equal(t, tt.want, got, "isWebPageResponse(%q) = %v, want %v", tt.ct, got, tt.want)
		}
	}
}

// GotConn 是流的连接身份来源：它必须在本传输上触发，回报的 self 就是这一代登记的身份，
// 复用同一连接的流拿到同一个身份。标准库若不再把 DialTLSContext 的返回值原样交回，
// 这条测试会先失败，而不是让失效静默退化成空操作。
// TestHTTP2Transport_GrowEventAttribution 验证槽位扩容归因于触发它的请求：
// 全新 transport 上的首次 Open 激活 priority 池（首次激活 2 个槽位），
// 并恰好记录一条携带该请求 endpoint 与 target 的 GrowEvent；
// 随后仍有层级容量时的 Open 不再记录。
func TestHTTP2Transport_GrowEventAttribution(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.EnableHTTP2 = true
	srv.Config.Protocols = &http.Protocols{}
	srv.Config.Protocols.SetHTTP2(true)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	tr, err := newH2(Config{
		ServerURL: srv.URL,
		Factory:   realFactory{tlsCfg: &tls.Config{InsecureSkipVerify: true}},
		Timeouts:  config.Timeouts{Base: time.Second},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	open := func(target string) {
		t.Helper()
		stream, err := tr.Open(context.Background(), transport.OpenRequest{
			Endpoint:     config.EndpointTCP,
			Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
			HighPriority: true,
			Target:       target,
		})
		require.NoError(t, err)
		_, _ = io.Copy(io.Discard, stream)
		stream.Close() //nolint:errcheck
	}

	// 首条流：触发 priority 池的首次激活（+2）。
	open("example.com:443")
	evs := tr.Stats().GrowEvents
	require.Len(t, evs, 1, "GrowEvents = %d, want 1 after the triggering Open", len(evs))
	ev := evs[0]
	require.Equal(t, "priority", ev.Pool, "event pool = %q, want priority", ev.Pool)
	require.Equal(t, 2, ev.Live, "event live = %d, want 2 (first activation)", ev.Live)
	require.Equal(t, config.EndpointTCP, ev.Endpoint, "event endpoint = %q, want %q", ev.Endpoint, config.EndpointTCP)
	require.Equal(t, "example.com:443", ev.Target, "event target = %q, want example.com:443", ev.Target)

	// 第二条流：池有空闲容量，无生长，无新事件。
	open("example.org:443")
	{
		got := len(tr.Stats().GrowEvents)
		require.Equal(t, 1, got, "GrowEvents = %d, want 1 (no growth for the second Open)", got)
	}
}

func TestTrackReadMarksSlotHeavy(t *testing.T) {
	// 快路径：大传输一旦越过累计大小阈值即被标记。
	t.Run("fast large transfer marks at size threshold", func(t *testing.T) {
		slot := &transportSlot{}
		stream := &poolStream{slot: slot, startTime: time.Now()}

		// 低于快阈值且对慢路径而言太年轻：不标记。
		stream.trackRead(config.HeavyStreamThresholdBytes - 1)
		require.False(t, slot.heavy.Load() != 0 || stream.heavyState.Load() != heavyIdle, "marked heavy before threshold: slot.heavy=%d state=%d", slot.heavy.Load(), stream.heavyState.Load())

		// 越过快阈值：恰好标记一次。
		stream.trackRead(2)
		require.False(t, slot.heavy.Load() != 1 || stream.heavyState.Load() != heavyMarked, "expected heavy mark after threshold: slot.heavy=%d state=%d", slot.heavy.Load(), stream.heavyState.Load())
		require.Equal(t, int64(config.HeavyStreamThresholdBytes+1), slot.bytesRecv.Load(), "bytesRecv not accumulated: %d", slot.bytesRecv.Load())
		require.Equal(t, slot.bytesRecv.Load(), slot.connBytes.Load(), "connBytes = %d, want %d", slot.connBytes.Load(), slot.bytesRecv.Load())

		// 后续传输不得重复标记。
		stream.trackRead(64 * 1024)
		require.Equal(t, int32(1), slot.heavy.Load(), "heavy marked more than once: %d", slot.heavy.Load())

		// 流结束时释放：镜像 Open 中的 doneOnce 逻辑。
		stream.releaseHeavy()
		require.Zero(t, slot.heavy.Load(), "heavy mark not released: %d", slot.heavy.Load())
		require.Equal(t, heavyReleased, stream.heavyState.Load(), "state = %d, want released", stream.heavyState.Load())
	})

	// 慢路径：链路不佳时，即使不足 1MB 的传输也会长期存活，
	// 因此流存活足够久之后也必须被标记。
	t.Run("slow transfer marks after min age", func(t *testing.T) {
		slot := &transportSlot{}
		stream := &poolStream{
			slot:      slot,
			startTime: time.Now().Add(-config.HeavyStreamMinAge - time.Second),
		}

		// 低于慢阈值：无论存活多久都不标记。
		stream.trackRead(config.HeavyStreamSlowThresholdBytes - 1)
		require.Zero(t, slot.heavy.Load(), "marked heavy below slow threshold: %d", slot.heavy.Load())

		// 达到或超过慢阈值且存活足够久：标记一次。
		stream.trackRead(1024)
		require.False(t, slot.heavy.Load() != 1 || stream.heavyState.Load() != heavyMarked, "expected heavy mark on slow path: slot.heavy=%d state=%d", slot.heavy.Load(), stream.heavyState.Load())
	})

	// 低于快阈值且年轻的流不得被标记。
	t.Run("young stream below fast threshold not marked", func(t *testing.T) {
		slot := &transportSlot{}
		stream := &poolStream{slot: slot, startTime: time.Now()}

		stream.trackRead(config.HeavyStreamSlowThresholdBytes)
		require.Zero(t, slot.heavy.Load(), "young stream marked heavy: %d", slot.heavy.Load())
	})

	// nil 槽位是无操作（例如测试构造的流）。
	t.Run("nil slot no-op", func(t *testing.T) {
		noSlot := &poolStream{}
		noSlot.trackRead(config.HeavyStreamThresholdBytes)
		require.Equal(t, heavyIdle, noSlot.heavyState.Load(), "nil slot must not be marked heavy")
	})

	// 在流从未够格成为 heavy 之前释放，绝不能增加槽位计数器，
	// 之后的传输也不得泄漏它。
	t.Run("release before marking never increments", func(t *testing.T) {
		slot := &transportSlot{}
		stream := &poolStream{slot: slot, startTime: time.Now()}
		stream.releaseHeavy()
		stream.trackRead(config.HeavyStreamThresholdBytes)
		require.Zero(t, slot.heavy.Load(), "heavy marked after release: %d", slot.heavy.Load())
		require.Equal(t, heavyReleased, stream.heavyState.Load(), "state = %d, want released", stream.heavyState.Load())
		// 双重释放不得把计数器减到零以下。
		stream.releaseHeavy()
		require.Zero(t, slot.heavy.Load(), "double release changed counter: %d", slot.heavy.Load())
	})
}
