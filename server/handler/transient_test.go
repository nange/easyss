package handler

// 本文件的测试必须串行：它们替换进程级 logger，并按捕获到的日志断言级别。

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/stats"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordingHandler 记录每条日志的级别与消息，用于断言日志降噪的回归。
type recordingHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *recordingHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *recordingHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r.Clone())
	return nil
}

func (h *recordingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *recordingHandler) WithGroup(string) slog.Handler      { return h }

func (h *recordingHandler) at(level slog.Level) []slog.Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []slog.Record
	for _, r := range h.records {
		if r.Level == level {
			out = append(out, r)
		}
	}
	return out
}

// cancelledDialError 复现 net 在 context 失效时返回的取消错误（"operation was
// canceled"，其 Is(context.Canceled) 为真）。net 没有导出该类型，因此按同样
// 的字符串与 Is 语义重建，用于回归测试。
type cancelledDialError struct{}

func (cancelledDialError) Error() string { return "operation was canceled" }
func (cancelledDialError) Is(target error) bool {
	return target == context.Canceled
}

// TestIsTransientStreamError 守住"对端已离开该流"与真正故障的区分：客户端正常拆除、
// 传输层断开、中继空闲超时都是预期路径，判定用的字符串取自真实日志与 net/http 错误文本。
func TestIsTransientStreamError(t *testing.T) {
	transient := []struct {
		name string
		err  error
	}{
		{"http2 stream cancel", errors.New(`crypto: read cipher_len: stream error: stream ID 13; CANCEL`)},
		{"http2 stream reset", errors.New(`crypto: read cipher_len: stream error: stream ID 7; RST_STREAM`)},
		{"http2 stream closed", errors.New("crypto: write record: http2: stream closed")},
		{"http2 client disconnected", errors.New("crypto: read cipher_len: client disconnected")},
		{"http2 connection lost", errors.New("crypto: read cipher_len: http2: client connection lost")},
		{"poisoned request body", http.ErrBodyReadAfterClose},
		{"relay idle timeout", fmt.Errorf("%w after 2m0s", errStreamIdleTimeout)},
		{"client gone after cancel", errClientGone},
		{"closed conn", net.ErrClosed},
		{"wrapped errClientGone", fmt.Errorf("dial: %w", errClientGone)},
		{"io closed pipe", io.ErrClosedPipe},
	}

	for _, tt := range transient {
		t.Run("transient/"+tt.name, func(t *testing.T) {
			require.True(t, isTransientStreamError(tt.err), "isTransientStreamError(%v) = false, want true", tt.err)
		})
	}

	permanent := []struct {
		name string
		err  error
	}{
		{"dial refused", errors.New("dial tcp 93.184.216.34:443: connect: connection refused")},
		{"dial timeout", errors.New("dial tcp 93.184.216.34:443: i/o timeout")},
		{"ssrf rejection", errors.New("ssrf: rejected lan destination 192.168.1.1")},
		{"decrypt failure", errors.New("crypto: decrypt record: cipher: message authentication failed")},
		{"no route", errors.New("dial tcp 2001:db8::1:443: connect: network is unreachable")},
		// 取消的拨号错误满足 errors.Is(err, context.Canceled)，但不能因此被当作
		// 客户端拆除：它同样可能是真正的拨号故障。只有 dialOutbound 显式标记的
		// errClientGone 才代表客户端离开。
		{"canceled dial without the client-gone label", &net.OpError{Op: "dial", Net: "tcp4", Err: cancelledDialError{}}},
		// 传输层文本不区分方向：目标侧被 RST/半关（排查被墙主机时最想看到的
		// 信号）与客户端拆除共用同一句话，因此必须留在 Info。
		{"target reset", errors.New("read tcp 10.0.0.1:443->10.0.0.2:5512: read: connection reset by peer")},
		{"broken pipe", errors.New("write tcp: broken pipe")},
		{"connection aborted", errors.New("read tcp: connection was aborted")},
		{"nil", nil},
	}

	for _, tt := range permanent {
		t.Run("permanent/"+tt.name, func(t *testing.T) {
			require.False(t, isTransientStreamError(tt.err), "isTransientStreamError(%v) = true, want false", tt.err)
		})
	}
}

// TestIsTransientStreamErrorCancelledDial 守住取消拨号不能靠猜：net 的未导出取消错误
// 让 errors.Is(err, context.Canceled) 成立，client-gone 必须由 dialOutbound 用 errClientGone 标记。
func TestIsTransientStreamErrorCancelledDial(t *testing.T) {
	dialErr := &net.OpError{Op: "dial", Net: "tcp4", Err: cancelledDialError{}}
	require.False(t, isTransientStreamError(dialErr), "the raw canceled-dial error must not be classified on its own: %v", dialErr)
	require.True(t, isTransientStreamError(errClientGone), "errClientGone must be classified as transient")
}

// resultRecords 返回"一条流的最终结果"日志。统一出口的约定是：一条流恰好产生
// 一条这样的记录，消息以 "handler finished" 开头。
func (h *recordingHandler) resultRecords() []slog.Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []slog.Record
	for _, r := range h.records {
		if strings.HasPrefix(r.Message, "[SERVER] handler finished") {
			out = append(out, r)
		}
	}
	return out
}

func attrsOf(r slog.Record) map[string]string {
	attrs := map[string]string{}
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.String()
		return true
	})
	return attrs
}

// TestLogHandlerResult 守住"每关闭一个连接就刷一条 Info"的回归：客户端正常拆除必须降到
// Debug 并计入 stream_cancels，真正的目标侧故障留在 Info；一条流恰好一条结果日志、计数 +1。
func TestLogHandlerResult(t *testing.T) {
	rec := &recordingHandler{}
	prev := log.Logger()
	log.SetLogger(slog.New(rec))
	t.Cleanup(func() { log.SetLogger(prev) })

	cancelErr := errors.New("crypto: read cipher_len: stream error: stream ID 13; CANCEL")

	stats.ResetCounters()
	logHandlerResult(streamResult{Err: cancelErr}, "avatars.githubusercontent.com:443", "/v3/tcp", "1.2.3.4:5678")

	{
		got := len(rec.at(slog.LevelInfo))
		require.Equal(t, 0, got, "a cancelled stream produced %d Info records, want 0: %v", got, rec.at(slog.LevelInfo))
	}
	debugs := rec.at(slog.LevelDebug)
	require.Len(t, debugs, 1, "got %d Debug records, want 1", len(debugs))
	require.Contains(t, debugs[0].Message, "handler finished", "message = %q, want it to mention the finished handler", debugs[0].Message)
	{
		results := rec.resultRecords()
		require.Len(t, results, 1, "a stream produced %d result records, want exactly 1: %v", len(results), results)
	}
	{
		snap := stats.Collect()
		require.EqualValues(t, 1, snap.ServerStreamCancels, "ServerStreamCancels = %d, want 1", snap.ServerStreamCancels)
	}

	// 真正的故障保持 Info，并且带上可以定位目标的属性。
	rec.records = nil
	dialErr := errors.New(`dial tcp 93.184.216.34:443: connect: connection refused`)
	logHandlerResult(streamResult{Remote: "93.184.216.34:443", Bytes: 4096, Err: dialErr}, "example.com:443", "/v3/tcp", "1.2.3.4:5678")

	infos := rec.at(slog.LevelInfo)
	require.Len(t, infos, 1, "got %d Info records for a real failure, want 1", len(infos))
	require.Contains(t, infos[0].Message, "handler finished with error", "message = %q, want the error variant", infos[0].Message)
	attrs := attrsOf(infos[0])
	for _, key := range []string{"target", "endpoint", "client", "err", "upstream", "bytes"} {
		assert.NotEmpty(t, attrs[key], "Info record is missing the %q attribute: %v", key, attrs)
	}
	{
		results := rec.resultRecords()
		require.Len(t, results, 1, "a failing stream produced %d result records, want exactly 1: %v", len(results), results)
	}
	{
		snap := stats.Collect()
		require.EqualValues(t, 1, snap.ServerStreamCancels, "a real failure must not count as a stream cancel: %d", snap.ServerStreamCancels)
	}

	// 时间戳/正常结束的流不产生 stream_cancels，也不会出现 Info。
	rec.records = nil
	stats.ResetCounters()
	logHandlerResult(streamResult{Remote: "1.1.1.1:53", Bytes: 128, TimedOut: true}, "1.1.1.1:53", "/v3/udp", "1.2.3.4:5678")
	{
		got := len(rec.resultRecords())
		require.Equal(t, 1, got, "a timed-out stream produced %d result records, want exactly 1", got)
	}
	{
		got := len(rec.at(slog.LevelInfo))
		require.Equal(t, 0, got, "a timed-out stream produced %d Info records, want 0", got)
	}
	{
		snap := stats.Collect()
		require.Zero(t, snap.ServerStreamCancels, "a timed-out stream must not count as a stream cancel: %d", snap.ServerStreamCancels)
	}
	{
		attrs := attrsOf(rec.resultRecords()[0])
		require.Equal(t, "true", attrs["timed_out"], "the result record is missing the stream outcome: %v", attrs)
		require.Equal(t, "128", attrs["bytes"], "the result record is missing the stream outcome: %v", attrs)
	}
}
