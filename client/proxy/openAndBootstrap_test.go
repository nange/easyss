package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/crypto"
	"github.com/nange/easyss/v3/protocol"
	"github.com/nange/easyss/v3/shaper"
	"github.com/nange/easyss/v3/transport"
)

type mockStream struct {
	transport.StreamBase

	writeErr error
	written  []byte
}

func (s *mockStream) Read(p []byte) (int, error) { return 0, io.EOF }
func (s *mockStream) Write(p []byte) (int, error) {
	if s.writeErr != nil {
		return 0, s.writeErr
	}
	s.written = append(s.written, p...)
	return len(p), nil
}
func (s *mockStream) CloseWrite() error { return nil }
func (s *mockStream) Close() error      { return nil }

// awaitableStream 覆写等待响应、判活与按连接失效三项流能力，
// 用来驱动引导状态机：判死重试、判活后继续等、以及取消时不失效连接。
type awaitableStream struct {
	mockStream

	await      func(ctx context.Context) error
	alive      bool
	aliveKnown bool
	// invalidateFails 模拟按连接失效落空：例如连接已被替换，调用没有实际关闭连接。
	invalidateFails bool
	// retireFails 模拟软退役落空：传输层没有可退役的连接代。
	retireFails bool

	mu          sync.Mutex
	awaitCalls  int
	aliveCalls  int
	invalidates int
	retires     int
	closes      int
	pathEvents  []transport.PathEvent
}

func (s *awaitableStream) AwaitResponse(ctx context.Context) error {
	s.mu.Lock()
	s.awaitCalls++
	await := s.await
	s.mu.Unlock()
	if await == nil {
		return nil
	}
	return await(ctx)
}

func (s *awaitableStream) ConnAlive(context.Context) (bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.aliveCalls++
	return s.alive, s.aliveKnown
}

func (s *awaitableStream) InvalidateConn() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.invalidates++
	return !s.invalidateFails
}

func (s *awaitableStream) RetireConn() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retires++
	return !s.retireFails
}

func (s *awaitableStream) ReportPathEvent(event transport.PathEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pathEvents = append(s.pathEvents, event)
}

func (s *awaitableStream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closes++
	return nil
}

func (s *awaitableStream) counters() (await, alive, invalidates, closes int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.awaitCalls, s.aliveCalls, s.invalidates, s.closes
}

func (s *awaitableStream) retireCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.retires
}

func (s *awaitableStream) pathEventCount(event transport.PathEvent) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for _, got := range s.pathEvents {
		if got == event {
			count++
		}
	}
	return count
}

func (s *awaitableStream) pathEventTotal() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pathEvents)
}

// assertPathEvents 固定代理只在生命周期动作成功后显式上报一次对应路径事件，不产生其它事件。
func assertPathEvents(t *testing.T, s *awaitableStream, wantUnresponsive, wantDead int) {
	t.Helper()
	if got := s.pathEventCount(transport.PathUnresponsive); got != wantUnresponsive {
		t.Errorf("PathUnresponsive events = %d, want %d", got, wantUnresponsive)
	}
	if got := s.pathEventCount(transport.PathDead); got != wantDead {
		t.Errorf("PathDead events = %d, want %d", got, wantDead)
	}
	if got := s.pathEventTotal(); got != wantUnresponsive+wantDead {
		t.Errorf("path events total = %d, want %d", got, wantUnresponsive+wantDead)
	}
}

var _ transport.Stream = (*awaitableStream)(nil)

// alwaysDeadline 模拟窗口到点：AwaitResponse 直接报告超时。
func alwaysDeadline(context.Context) error { return context.DeadlineExceeded }

// TestOpenAndBootstrap_DeadlineUnknownRetiresWithoutRetry 验证 bootstrap 已写成功后的
// 无响应超时：只软退役本流所在的连接代并结束本流，不得重试（首个用户载荷与握手合并在
// bootstrap 记录里），也不得硬关仍被同连接其他在飞流使用的旧连接。
func TestOpenAndBootstrap_DeadlineUnknownRetiresWithoutRetry(t *testing.T) {
	first := &awaitableStream{await: alwaysDeadline}
	tr := &mockTransport{streams: []transport.Stream{first, &awaitableStream{}}}
	h := newTestStreamHandler(tr)

	_, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got: %v", err)
	}
	if tr.openCalls() != 1 {
		t.Errorf("Open calls = %d, want 1 (a written bootstrap must not be replayed after a timeout)", tr.openCalls())
	}
	if await, alive, invalidates, closes := first.counters(); await != 1 || alive != 1 || invalidates != 0 || closes != 1 {
		t.Errorf("first stream: await=%d alive=%d invalidates=%d closes=%d, want 1/1/0/1 (unknown verdict must not hard-close)",
			await, alive, invalidates, closes)
	}
	if got := first.retireCount(); got != 1 {
		t.Errorf("first stream retires = %d, want 1 (future streams must move to a new generation)", got)
	}
	assertPathEvents(t, first, 1, 0)
	if got := tr.closeIdleCalls(); got != 0 {
		t.Errorf("CloseIdle calls = %d, want 0 (per-generation retire is enough)", got)
	}
}

// TestOpenAndBootstrap_DeadlineConfirmedDeadInvalidatesWithoutRetry 固定另一侧：同连接判活
// 明确给出 alive=false 且 known=true 时才允许硬关这条连接；但 bootstrap 已写成功后同样
// 不重试本流。
func TestOpenAndBootstrap_DeadlineConfirmedDeadInvalidatesWithoutRetry(t *testing.T) {
	first := &awaitableStream{await: alwaysDeadline, alive: false, aliveKnown: true}
	tr := &mockTransport{streams: []transport.Stream{first, &awaitableStream{}}}
	h := newTestStreamHandler(tr)

	_, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got: %v", err)
	}
	if tr.openCalls() != 1 {
		t.Errorf("Open calls = %d, want 1 (confirmed-dead must not replay a written bootstrap)", tr.openCalls())
	}
	if await, alive, invalidates, closes := first.counters(); await != 1 || alive != 1 || invalidates != 1 || closes != 1 {
		t.Errorf("first stream: await=%d alive=%d invalidates=%d closes=%d, want 1/1/1/1 (confirmed dead must hard-close)",
			await, alive, invalidates, closes)
	}
	if got := first.retireCount(); got != 0 {
		t.Errorf("first stream retires = %d, want 0 after a confirmed-dead verdict", got)
	}
	assertPathEvents(t, first, 0, 1)
	if got := tr.closeIdleCalls(); got != 0 {
		t.Errorf("CloseIdle calls = %d, want 0", got)
	}
}

// TestOpenAndBootstrap_NotDeliveredErrorRetriesOnFreshStream 固定唯一可重试的窗口：传输层
// 在请求进入服务端之前就退役了池/拨号入口（ErrPoolRetired/ErrDialRetired），可以安全地换新流
// 重试且不退役/失效连接；未送达的证据优先于判活结论，即使同时 confirmedDead 也不判死。
func TestOpenAndBootstrap_NotDeliveredErrorRetriesOnFreshStream(t *testing.T) {
	for _, tc := range []struct {
		name       string
		err        error
		alive      bool
		aliveKnown bool
		wantAlive  int
	}{
		{name: "pool retired at entry", err: fmt.Errorf("round trip: %w", transport.ErrPoolRetired)},
		{name: "dial retired", err: fmt.Errorf("round trip: %w", transport.ErrDialRetired)},
		{
			name:       "not sent wins over confirmed dead",
			err:        fmt.Errorf("%w: %w", context.DeadlineExceeded, transport.ErrPoolRetired),
			aliveKnown: true,
			wantAlive:  1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := &awaitableStream{await: func(context.Context) error { return tc.err }, alive: tc.alive, aliveKnown: tc.aliveKnown}
			second := &awaitableStream{}
			tr := &mockTransport{streams: []transport.Stream{first, second}}
			h := newTestStreamHandler(tr)

			bs, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
			if err != nil {
				t.Fatalf("expected success after retry, got: %v", err)
			}
			defer bs.stream.Close() //nolint:errcheck

			if tr.openCalls() != 2 {
				t.Errorf("Open calls = %d, want 2 (a request proven not delivered may retry)", tr.openCalls())
			}
			if await, alive, invalidates, closes := first.counters(); await != 1 || alive != tc.wantAlive || invalidates != 0 || closes != 1 {
				t.Errorf("first stream: await=%d alive=%d invalidates=%d closes=%d, want 1/%d/0/1",
					await, alive, invalidates, closes, tc.wantAlive)
			}
			if got := first.retireCount(); got != 0 {
				t.Errorf("first stream retires = %d, want 0 (pool/dial retirement is not a path failure)", got)
			}
			assertPathEvents(t, first, 0, 0)
			if got := tr.closeIdleCalls(); got != 0 {
				t.Errorf("CloseIdle calls = %d, want 0", got)
			}
		})
	}
}

// TestOpenAndBootstrap_LateResponseKeepsAliveConnection 验证判活的用途：探测确认同
// 连接可往返（服务端只是还在解析目标域名）时不重试、不关连接——"慢"与"死"的分界。
func TestOpenAndBootstrap_LateResponseKeepsAliveConnection(t *testing.T) {
	first := &awaitableStream{await: alwaysDeadline, alive: true, aliveKnown: true}
	tr := &mockTransport{streams: []transport.Stream{first}}
	h := newTestStreamHandler(tr)

	bs, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if err != nil {
		t.Fatalf("expected the alive connection to be kept, got: %v", err)
	}
	defer bs.stream.Close() //nolint:errcheck

	if tr.openCalls() != 1 {
		t.Errorf("expected 1 Open call (no retry for an alive connection), got %d", tr.openCalls())
	}
	if _, alive, invalidates, closes := first.counters(); alive != 1 || invalidates != 0 || closes != 0 {
		t.Errorf("first stream: alive=%d invalidates=%d closes=%d, want 1/0/0", alive, invalidates, closes)
	}
	if got := first.retireCount(); got != 0 {
		t.Errorf("first stream retires = %d, want 0 for an alive connection", got)
	}
	if tr.closeIdleCalls() != 0 {
		t.Errorf("expected no CloseIdle call, got %d", tr.closeIdleCalls())
	}
}

// TestOpenAndBootstrap_TransportErrorAfterWriteDoesNotRetry 验证流级传输错误与超时同样
// 不可判定请求是否已送达：只软退役并结束本流，不立即也不延迟重试。
func TestOpenAndBootstrap_TransportErrorAfterWriteDoesNotRetry(t *testing.T) {
	sentinel := errors.New("connection reset by peer")
	first := &awaitableStream{await: func(context.Context) error { return sentinel }}
	tr := &mockTransport{streams: []transport.Stream{first, &awaitableStream{}}}
	h := newTestStreamHandler(tr)

	_, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected error to wrap %v, got: %v", sentinel, err)
	}
	if tr.openCalls() != 1 {
		t.Errorf("Open calls = %d, want 1 (a stream-level error after write must not replay the payload)", tr.openCalls())
	}
	if await, alive, invalidates, closes := first.counters(); await != 1 || alive != 0 || invalidates != 0 || closes != 1 {
		t.Errorf("first stream: await=%d alive=%d invalidates=%d closes=%d, want 1/0/0/1", await, alive, invalidates, closes)
	}
	if got := first.retireCount(); got != 1 {
		t.Errorf("first stream retires = %d, want 1", got)
	}
	assertPathEvents(t, first, 1, 0)
	if got := tr.closeIdleCalls(); got != 0 {
		t.Errorf("CloseIdle calls = %d, want 0", got)
	}
}

// bootstrap 已写成功后，流仍使用默认（不支持）的退役能力：必须按 StreamCapabilities
// 契约关闭本流、等 RoundTrip 收敛，再全局 CloseIdle，不能让可疑连接留在池里。
func TestOpenAndBootstrap_PostWriteFailureFallsBackWithDefaultCapabilities(t *testing.T) {
	first := &awaiterStream{}
	tr := &mockTransport{streams: []transport.Stream{first}}
	tr.onCloseIdle = func() {
		if got := first.awaits(); got < 2 {
			t.Errorf("CloseIdle ran before the failed stream settled (awaits=%d)", got)
		}
	}
	h := newTestStreamHandler(tr)

	_, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got: %v", err)
	}
	if tr.openCalls() != 1 {
		t.Errorf("Open calls = %d, want 1 (a written bootstrap must not be replayed)", tr.openCalls())
	}
	if got := tr.closeIdleCalls(); got != 1 {
		t.Errorf("CloseIdle calls = %d, want 1 fallback for a transport without retire", got)
	}
	if got := first.awaits(); got != 2 {
		t.Errorf("await calls = %d, want 2 (response wait plus settle)", got)
	}
}

// 失效/软退役方法返回 false 时同样没有真正治理连接，必须补上收敛与全局回收。
func TestOpenAndBootstrap_PostWriteFailureFallsBackWhenCapabilityFails(t *testing.T) {
	tests := []struct {
		name            string
		stream          func() *awaitableStream
		wantInvalidates int
		wantRetires     int
	}{
		{
			name: "invalidate fails",
			stream: func() *awaitableStream {
				return &awaitableStream{await: alwaysDeadline, alive: false, aliveKnown: true, invalidateFails: true}
			},
			wantInvalidates: 1,
			wantRetires:     0,
		},
		{
			name: "retire fails",
			stream: func() *awaitableStream {
				return &awaitableStream{await: alwaysDeadline, retireFails: true}
			},
			wantInvalidates: 0,
			wantRetires:     1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			first := tt.stream()
			tr := &mockTransport{streams: []transport.Stream{first}}
			tr.onCloseIdle = func() {
				await, _, _, closes := first.counters()
				if await < 2 || closes != 1 {
					t.Errorf("CloseIdle ran before the failed stream settled and closed (await=%d closes=%d)", await, closes)
				}
			}
			h := newTestStreamHandler(tr)

			_, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected context.DeadlineExceeded, got: %v", err)
			}
			if tr.openCalls() != 1 {
				t.Errorf("Open calls = %d, want 1 (a written bootstrap must not be replayed)", tr.openCalls())
			}
			if await, alive, invalidates, closes := first.counters(); await != 2 || alive != 1 || invalidates != tt.wantInvalidates || closes != 1 {
				t.Errorf("await=%d alive=%d invalidates=%d closes=%d, want 2/1/%d/1",
					await, alive, invalidates, closes, tt.wantInvalidates)
			}
			if got := first.retireCount(); got != tt.wantRetires {
				t.Errorf("retires = %d, want %d", got, tt.wantRetires)
			}
			assertPathEvents(t, first, 0, 0)
			if got := tr.closeIdleCalls(); got != 1 {
				t.Errorf("CloseIdle calls = %d, want 1 fallback", got)
			}
		})
	}
}

// TestOpenAndBootstrap_RetiredErrorRetriesUntilBudgetExhausted 验证未送达错误仍按重试预算
// 逐次重试，预算耗尽后把最后一次错误交给应用。
func TestOpenAndBootstrap_RetiredErrorRetriesUntilBudgetExhausted(t *testing.T) {
	streams := make([]transport.Stream, 0, bootstrapMaxAttempts)
	for range bootstrapMaxAttempts {
		streams = append(streams, &awaitableStream{await: func(context.Context) error {
			return fmt.Errorf("round trip: %w", transport.ErrPoolRetired)
		}})
	}
	tr := &mockTransport{streams: streams}
	h := newTestStreamHandler(tr)

	_, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if !errors.Is(err, transport.ErrPoolRetired) {
		t.Fatalf("expected ErrPoolRetired, got: %v", err)
	}
	if tr.openCalls() != bootstrapMaxAttempts {
		t.Errorf("Open calls = %d, want %d", tr.openCalls(), bootstrapMaxAttempts)
	}
	for i, stream := range streams {
		first := stream.(*awaitableStream)
		if _, _, invalidates, _ := first.counters(); invalidates != 0 {
			t.Errorf("stream %d invalidates = %d, want 0", i, invalidates)
		}
		if got := first.retireCount(); got != 0 {
			t.Errorf("stream %d retires = %d, want 0", i, got)
		}
		assertPathEvents(t, first, 0, 0)
	}
}

// TestOpenAndBootstrap_ContextCanceledNoRetry 验证上层取消时立即上报 ctx 错误，
// 不重试也不丢弃连接池。
func TestOpenAndBootstrap_ContextCanceledNoRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	first := &awaitableStream{await: func(context.Context) error {
		cancel()
		return context.Canceled
	}}
	tr := &mockTransport{streams: []transport.Stream{first}}
	h := newTestStreamHandler(tr)

	_, err := h.openAndBootstrap(ctx, testTCPRequest("example.com:443"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got: %v", err)
	}
	if tr.openCalls() != 1 {
		t.Errorf("expected 1 Open call (no retry after cancellation), got %d", tr.openCalls())
	}
	if tr.closeIdleCalls() != 0 {
		t.Errorf("expected no CloseIdle call after cancellation, got %d", tr.closeIdleCalls())
	}
	// 取消不是判死：只关本流，绝不失效或退役连接——它健康且被同槽位的在飞流共享。
	if _, _, invalidates, closes := first.counters(); invalidates != 0 || closes != 1 {
		t.Errorf("first stream: invalidates=%d closes=%d, want 0/1", invalidates, closes)
	}
	if got := first.retireCount(); got != 0 {
		t.Errorf("first stream retires = %d, want 0 after cancellation", got)
	}
	assertPathEvents(t, first, 0, 0)
}

// TestOpenAndBootstrap_ResponseReadyNoRetry 验证"响应已就绪"（含服务端拒绝）不触发
// 重试或连接失效，分类交给首次 Read。
func TestOpenAndBootstrap_ResponseReadyNoRetry(t *testing.T) {
	first := &awaitableStream{await: func(context.Context) error { return nil }}
	tr := &mockTransport{streams: []transport.Stream{first}}
	h := newTestStreamHandler(tr)

	bs, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer bs.stream.Close() //nolint:errcheck

	if tr.openCalls() != 1 {
		t.Errorf("expected 1 Open call, got %d", tr.openCalls())
	}
	if _, _, invalidates, _ := first.counters(); invalidates != 0 {
		t.Errorf("a ready response must not invalidate the connection, got %d", invalidates)
	}
	if got := first.retireCount(); got != 0 {
		t.Errorf("a ready response must not retire the connection, got %d", got)
	}
}

// TestOpenAndBootstrap_PostWriteRejectionFailsWithoutRetire 固定服务端明确拒绝的快速失败：
// 配置类拒绝不会因为换连接而改变，重试只会白费三次握手并把健康连接判死；两类拒绝都直接
// 返回，不退役也不失效连接。
func TestOpenAndBootstrap_PostWriteRejectionFailsWithoutRetire(t *testing.T) {
	tests := []struct {
		name  string
		err   error
		match func(error) bool
	}{
		{
			name:  "200 answered with page",
			err:   &transport.ServerAnsweredWithPageError{ContentType: "text/html"},
			match: transport.IsServerAnsweredWithPage,
		},
		{
			name:  "non-200 handshake rejected",
			err:   &transport.HandshakeRejectedError{StatusCode: http.StatusForbidden, Status: "403 Forbidden"},
			match: transport.IsHandshakeRejected,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			first := &awaitableStream{await: func(context.Context) error { return tc.err }}
			tr := &mockTransport{streams: []transport.Stream{first}}
			h := newTestStreamHandler(tr)

			_, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
			if !tc.match(err) {
				t.Fatalf("error = %v, want the server rejection preserved", err)
			}
			if got := tr.openCalls(); got != 1 {
				t.Errorf("Open calls = %d, want 1 (a server rejection is not a network failure)", got)
			}
			if _, _, invalidates, closes := first.counters(); invalidates != 0 || closes != 1 {
				t.Errorf("first stream: invalidates=%d closes=%d, want 0/1", invalidates, closes)
			}
			if got := first.retireCount(); got != 0 {
				t.Errorf("first stream retires = %d, want 0 for a server rejection", got)
			}
			assertPathEvents(t, first, 0, 0)
			if got := tr.closeIdleCalls(); got != 0 {
				t.Errorf("CloseIdle calls = %d, want 0 (a rejection must not discard the pool)", got)
			}
		})
	}
}

// awaiterStream 只覆写等待响应并计数：写失败后使用默认（不支持）的退役实现时，重试必须
// 退回"等本流收敛 → 全局 CloseIdle"的路径，否则重试可能再次拿到旧连接。
type awaiterStream struct {
	mockStream

	mu         sync.Mutex
	awaitCalls int
}

func (s *awaiterStream) AwaitResponse(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.awaitCalls++
	return context.DeadlineExceeded
}

func (s *awaiterStream) awaits() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.awaitCalls
}

// TestOpenAndBootstrap_WriteFailureFallbackSettlesBeforeCloseIdle 固定写失败重试的兜底顺序：
// 传输层不支持按代退役时，必须先等本流 RoundTrip 收敛再全局 CloseIdle。
func TestOpenAndBootstrap_WriteFailureFallbackSettlesBeforeCloseIdle(t *testing.T) {
	first := &awaiterStream{}
	first.writeErr = io.ErrClosedPipe
	second := &awaitableStream{}
	tr := &mockTransport{streams: []transport.Stream{first, second}}
	tr.onCloseIdle = func() {
		if got := first.awaits(); got < 1 {
			t.Errorf("CloseIdle ran before the failed stream settled (awaits=%d)", got)
		}
	}
	h := newTestStreamHandler(tr)

	bs, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if err != nil {
		t.Fatalf("expected success after retry, got: %v", err)
	}
	defer bs.stream.Close() //nolint:errcheck

	if tr.openCalls() != 2 {
		t.Errorf("Open calls = %d, want 2", tr.openCalls())
	}
	if got := tr.closeIdleCalls(); got != 1 {
		t.Errorf("CloseIdle calls = %d, want 1 (fallback for a transport without retire)", got)
	}
	if got := first.awaits(); got != 1 {
		t.Errorf("first stream awaits = %d, want 1 (settle)", got)
	}
}

// TestOpenAndBootstrap_ResponseWindowIsBounded 验证引导窗口真的作用到 AwaitResponse：
// 在窗口到点前不会自己返回的流，最终仍由该窗口打断。
func TestOpenAndBootstrap_ResponseWindowIsBounded(t *testing.T) {
	const window = 20 * time.Millisecond
	old := bootstrapResponseTimeout
	bootstrapResponseTimeout = window
	t.Cleanup(func() { bootstrapResponseTimeout = old })

	// 本次只记第一次 AwaitResponse（等待窗口）；超时后不重试，所以不会再有记录。
	windowEnded := make(chan time.Duration, 1)
	var recordOnce sync.Once
	await := func(ctx context.Context) error {
		<-ctx.Done()

		// 窗口起点必须由 deadline 反推：窗口在 awaitBootstrapResponse 的
		// context.WithTimeout 处创建，与这里的接口调用之间还有开销，从调用内部起算
		// 量出的值恒小于窗口；Windows 上该开销被调度放大到毫秒级，断言会偶发失败。
		deadline, ok := ctx.Deadline()
		if !ok {
			// 没有 deadline 就无从衡量窗口：直接失败，别让 <-ctx.Done() 挂起成测试超时。
			return errors.New("AwaitResponse was called without the bootstrap window")
		}
		recordOnce.Do(func() { windowEnded <- time.Since(deadline.Add(-window)) })
		return ctx.Err()
	}
	tr := &mockTransport{streams: []transport.Stream{&awaitableStream{await: await}}}
	h := newTestStreamHandler(tr)

	_, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got: %v", err)
	}
	select {
	case elapsed := <-windowEnded:
		if elapsed < window {
			t.Errorf("AwaitResponse returned after %v, want >= the %v window", elapsed, window)
		}
	case <-time.After(time.Second):
		t.Fatal("AwaitResponse was never interrupted by the bootstrap window")
	}
}

type mockTransport struct {
	mu             sync.Mutex
	openCount      int
	closeIdleCount int
	streams        []transport.Stream
	openErrs       []error
	// onCloseIdle 在计数递增后回调，供用例断言无按代失效时的回退顺序。
	onCloseIdle func()
}

func (m *mockTransport) Open(ctx context.Context, req transport.OpenRequest) (transport.Stream, error) {
	m.mu.Lock()
	idx := m.openCount
	m.openCount++
	m.mu.Unlock()

	if idx < len(m.openErrs) && m.openErrs[idx] != nil {
		return nil, m.openErrs[idx]
	}
	if idx < len(m.streams) {
		return m.streams[idx], nil
	}
	return &mockStream{}, nil
}

func (m *mockTransport) CloseIdle() {
	m.mu.Lock()
	m.closeIdleCount++
	hook := m.onCloseIdle
	m.mu.Unlock()
	if hook != nil {
		hook()
	}
}

func (m *mockTransport) Stats() transport.TransportStats { return transport.TransportStats{} }
func (m *mockTransport) Close() error                    { return nil }

func (m *mockTransport) openCalls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.openCount
}

func (m *mockTransport) closeIdleCalls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closeIdleCount
}

func newTestStreamHandler(tr transport.Transport) *StreamHandler {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return NewStreamHandler(tr, key, shaper.Config{}, config.Timeouts{})
}

func testTCPRequest(target string) streamRequest {
	return tcpStreamRequest(target, protocol.MethodAES256GCM)
}

func TestOpenAndBootstrap_SuccessFirstTry(t *testing.T) {
	tr := &mockTransport{
		streams: []transport.Stream{
			&mockStream{},
		},
	}
	h := newTestStreamHandler(tr)

	bs, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if bs == nil {
		t.Fatal("expected non-nil bootstrapSession")
	}
	if tr.openCalls() != 1 {
		t.Errorf("expected 1 Open call, got %d", tr.openCalls())
	}
	defer bs.stream.Close() //nolint:errcheck
}

func TestOpenAndBootstrap_RetryOnErrClosedPipe(t *testing.T) {
	tr := &mockTransport{
		streams: []transport.Stream{
			&mockStream{writeErr: io.ErrClosedPipe},
			&mockStream{},
		},
	}
	h := newTestStreamHandler(tr)

	bs, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if err != nil {
		t.Fatalf("expected success after retry, got: %v", err)
	}
	if bs == nil {
		t.Fatal("expected non-nil bootstrapSession")
	}
	if tr.openCalls() != 2 {
		t.Errorf("expected 2 Open calls, got %d", tr.openCalls())
	}
	defer bs.stream.Close() //nolint:errcheck
}

// TestOpenAndBootstrap_WriteFailureRetiresGenerationWithoutClosingConnection 验证写失败
// （io.ErrClosedPipe）同样是流级证据：只软退役让重试换连接，不硬关旧连接也不做全局回收。
func TestOpenAndBootstrap_WriteFailureRetiresGenerationWithoutClosingConnection(t *testing.T) {
	first := &awaitableStream{}
	first.writeErr = io.ErrClosedPipe
	second := &awaitableStream{}
	tr := &mockTransport{streams: []transport.Stream{first, second}}
	h := newTestStreamHandler(tr)

	bs, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if err != nil {
		t.Fatalf("expected success after retry, got: %v", err)
	}
	defer bs.stream.Close() //nolint:errcheck

	if tr.openCalls() != 2 {
		t.Errorf("Open calls = %d, want 2", tr.openCalls())
	}
	if got := first.retireCount(); got != 1 {
		t.Errorf("first stream retires = %d, want 1", got)
	}
	assertPathEvents(t, first, 1, 0)
	if _, _, invalidates, _ := first.counters(); invalidates != 0 {
		t.Errorf("first stream invalidates = %d, want 0 (a stream-level write error is not a confirmed dead connection)", invalidates)
	}
	if got := tr.closeIdleCalls(); got != 0 {
		t.Errorf("CloseIdle calls = %d, want 0 (per-generation retire is enough)", got)
	}
}

// TestOpenAndBootstrap_WriteFailureFromRetiredPoolRetriesWithoutRetire 验证池/拨号入口退役
// 导致的写失败同样属于未送达：可以换新流重试，但不是路径故障，不得退役或判死连接。
func TestOpenAndBootstrap_WriteFailureFromRetiredPoolRetriesWithoutRetire(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "pool retired", err: fmt.Errorf("%w: %w", io.ErrClosedPipe, transport.ErrPoolRetired)},
		{name: "dial retired", err: fmt.Errorf("%w: %w", io.ErrClosedPipe, transport.ErrDialRetired)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := &awaitableStream{}
			first.writeErr = tc.err
			second := &awaitableStream{}
			tr := &mockTransport{streams: []transport.Stream{first, second}}
			h := newTestStreamHandler(tr)

			bs, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
			if err != nil {
				t.Fatalf("expected success after retry, got: %v", err)
			}
			defer bs.stream.Close() //nolint:errcheck

			if tr.openCalls() != 2 {
				t.Errorf("Open calls = %d, want 2", tr.openCalls())
			}
			if got := first.retireCount(); got != 0 {
				t.Errorf("first stream retires = %d, want 0 (pool retirement is not a path failure)", got)
			}
			assertPathEvents(t, first, 0, 0)
			if _, _, invalidates, closes := first.counters(); invalidates != 0 || closes != 1 {
				t.Errorf("first stream: invalidates=%d closes=%d, want 0/1", invalidates, closes)
			}
			if got := tr.closeIdleCalls(); got != 0 {
				t.Errorf("CloseIdle calls = %d, want 0", got)
			}
		})
	}
}

// TestOpenAndBootstrap_HandshakeRejectionDuringWriteIsTerminal 固定写阶段服务端明确拒绝：
// 错误即使同时包裹 io.ErrClosedPipe，也不得当作路径故障重试、退役或判死连接。
func TestOpenAndBootstrap_HandshakeRejectionDuringWriteIsTerminal(t *testing.T) {
	tests := []struct {
		name  string
		err   error
		match func(error) bool
	}{
		{
			name:  "non-200 handshake rejected",
			err:   &transport.HandshakeRejectedError{StatusCode: http.StatusForbidden, Status: "403 Forbidden"},
			match: transport.IsHandshakeRejected,
		},
		{
			name:  "200 answered with page",
			err:   &transport.ServerAnsweredWithPageError{ContentType: "text/html"},
			match: transport.IsServerAnsweredWithPage,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			first := &awaitableStream{}
			first.writeErr = fmt.Errorf("%w: %w", io.ErrClosedPipe, tc.err)
			second := &awaitableStream{}
			tr := &mockTransport{streams: []transport.Stream{first, second}}
			h := newTestStreamHandler(tr)

			_, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
			if !tc.match(err) {
				t.Fatalf("error = %v, want the server rejection preserved", err)
			}
			if got := tr.openCalls(); got != 1 {
				t.Errorf("Open calls = %d, want 1 (a server rejection must not be retried)", got)
			}
			if got := first.retireCount(); got != 0 {
				t.Errorf("first stream retires = %d, want 0 (a server rejection is not a path failure)", got)
			}
			assertPathEvents(t, first, 0, 0)
			if _, _, invalidates, closes := first.counters(); invalidates != 0 || closes != 1 {
				t.Errorf("first stream: invalidates=%d closes=%d, want 0/1", invalidates, closes)
			}
			if got := tr.closeIdleCalls(); got != 0 {
				t.Errorf("CloseIdle calls = %d, want 0", got)
			}
		})
	}
}

// TestOpenAndBootstrap_WriteRejectionOutranksNotSent 固定写失败分支的分类优先级：错误同时
// 包裹服务端拒绝与未送达哨兵时，拒绝优先，直接返回，不重试、不退役、不判死连接。
func TestOpenAndBootstrap_WriteRejectionOutranksNotSent(t *testing.T) {
	rejection := &transport.HandshakeRejectedError{StatusCode: http.StatusForbidden, Status: "403 Forbidden"}
	first := &awaitableStream{}
	first.writeErr = fmt.Errorf("%w: %w: %w", io.ErrClosedPipe, transport.ErrDialRetired, rejection)
	second := &awaitableStream{}
	tr := &mockTransport{streams: []transport.Stream{first, second}}
	h := newTestStreamHandler(tr)

	_, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if !transport.IsHandshakeRejected(err) {
		t.Fatalf("error = %v, want the server rejection preserved", err)
	}
	if got := tr.openCalls(); got != 1 {
		t.Errorf("Open calls = %d, want 1 (a server rejection must not be retried)", got)
	}
	if got := first.retireCount(); got != 0 {
		t.Errorf("first stream retires = %d, want 0 (a server rejection is not a path failure)", got)
	}
	assertPathEvents(t, first, 0, 0)
	if _, _, invalidates, closes := first.counters(); invalidates != 0 || closes != 1 {
		t.Errorf("first stream: invalidates=%d closes=%d, want 0/1", invalidates, closes)
	}
	if got := tr.closeIdleCalls(); got != 0 {
		t.Errorf("CloseIdle calls = %d, want 0", got)
	}
}

func TestOpenAndBootstrap_NoRetryOnNonClosedPipeErr(t *testing.T) {
	otherErr := errors.New("some write error")
	tr := &mockTransport{
		streams: []transport.Stream{
			&mockStream{writeErr: otherErr},
		},
	}
	h := newTestStreamHandler(tr)

	_, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !errors.Is(err, otherErr) {
		t.Errorf("expected error to wrap otherErr, got: %v", err)
	}
	if tr.openCalls() != 1 {
		t.Errorf("expected 1 Open call (no retry), got %d", tr.openCalls())
	}
}

func TestOpenAndBootstrap_AllRetriesFail(t *testing.T) {
	tr := &mockTransport{
		streams: []transport.Stream{
			&mockStream{writeErr: io.ErrClosedPipe},
			&mockStream{writeErr: io.ErrClosedPipe},
			&mockStream{writeErr: io.ErrClosedPipe},
		},
	}
	h := newTestStreamHandler(tr)

	_, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("expected error to wrap io.ErrClosedPipe, got: %v", err)
	}
	if tr.openCalls() != bootstrapMaxAttempts {
		t.Errorf("expected %d Open calls (max attempts), got %d", bootstrapMaxAttempts, tr.openCalls())
	}
}

func TestOpenAndBootstrap_OpenFailureNoRetry(t *testing.T) {
	openErr := errors.New("transport unavailable")
	tr := &mockTransport{
		openErrs: []error{openErr},
	}
	h := newTestStreamHandler(tr)

	_, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !errors.Is(err, openErr) {
		t.Errorf("expected error to wrap openErr, got: %v", err)
	}
	if tr.openCalls() != 1 {
		t.Errorf("expected 1 Open call, got %d", tr.openCalls())
	}
}

// saltCapturingTransport 包装 Transport 并记录每次 Open 的 Salt。
type saltCapturingTransport struct {
	inner transport.Transport
	mu    sync.Mutex
	salts []string
}

func (t *saltCapturingTransport) Open(ctx context.Context, req transport.OpenRequest) (transport.Stream, error) {
	t.mu.Lock()
	t.salts = append(t.salts, req.Salt)
	t.mu.Unlock()
	return t.inner.Open(ctx, req)
}

func (t *saltCapturingTransport) CloseIdle()                      {}
func (t *saltCapturingTransport) Stats() transport.TransportStats { return transport.TransportStats{} }
func (t *saltCapturingTransport) Close() error                    { return t.inner.Close() }

// TestOpenAndBootstrap_FreshSaltPerAttempt 验证每次尝试都重新生成 salt，服务端的重放
// 保护因此不会把重试当成重放。
func TestOpenAndBootstrap_FreshSaltPerAttempt(t *testing.T) {
	tr := &mockTransport{
		streams: []transport.Stream{
			&mockStream{writeErr: io.ErrClosedPipe},
			&mockStream{},
		},
	}
	wrapped := &saltCapturingTransport{inner: tr}
	h := newTestStreamHandler(wrapped)

	bs, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer bs.stream.Close() //nolint:errcheck

	wrapped.mu.Lock()
	defer wrapped.mu.Unlock()
	if len(wrapped.salts) != 2 {
		t.Fatalf("expected 2 salts, got %d", len(wrapped.salts))
	}
	if wrapped.salts[0] == "" || wrapped.salts[1] == "" {
		t.Error("expected non-empty salts")
	}
	if wrapped.salts[0] == wrapped.salts[1] {
		t.Error("expected different salts for each retry attempt")
	}
}

// TestBootstrapRecordFitsWriteLimit 固定"手工拼装的引导记录一定能被加密层接受"：引导
// 记录是唯一不走整形器的明文写入路径，没有单帧校验也没有预冲刷边界，合并判据与填充
// 预算必须与 WriteRecord 的上限自洽，否则大包会在 UDP 交换中途被拒。断言直接对着真实
// writer，并固定超限的额外帧由拼装函数自己拒绝。
func TestBootstrapRecordFitsWriteLimit(t *testing.T) {
	const target = "example.com:443"
	const method = protocol.MethodAES256GCM
	datagram := func(size int) []protocol.Frame {
		return []protocol.Frame{protocol.NewFrameDATAGRAM(make([]byte, size))}
	}
	build := func(extra []protocol.Frame) ([]byte, error) {
		t.Helper()
		return buildBootstrapPlaintext(udpStreamRequest(target, method).withFrames(extra...))
	}
	write := func(plaintext []byte) error {
		t.Helper()
		key := make([]byte, 32)
		for i := range key {
			key[i] = byte(i + 1)
		}
		sk, err := crypto.NewStreamKeys(key, []byte("1234567890123456"), "/v3/udp")
		if err != nil {
			t.Fatalf("stream keys: %v", err)
		}
		w, err := sk.BootstrapWriter(io.Discard)
		if err != nil {
			t.Fatalf("bootstrap writer: %v", err)
		}
		return w.WriteRecord(plaintext)
	}

	maxPayload := bootstrapMaxPayload(target)
	for _, size := range []int{0, 1, 1400, maxPayload - 1, maxPayload} {
		plaintext, err := build(datagram(size))
		if err != nil {
			t.Fatalf("payload=%d: 判据说可以合并，拼装却拒绝了：%v", size, err)
		}
		if len(plaintext) > protocol.MaxWriteRecordPlaintext {
			t.Fatalf("payload=%d: 明文 %d 超过写入上限 %d",
				size, len(plaintext), protocol.MaxWriteRecordPlaintext)
		}
		if err := write(plaintext); err != nil {
			t.Fatalf("payload=%d: 判据说可以合并，加密层却拒绝了：%v", size, err)
		}
	}

	// 判据边界正好贴着写入上限：再多 1 字节连填充也放不下，拼装函数必须自己拒绝。
	if _, err := build(datagram(maxPayload + 1)); err == nil {
		t.Fatal("超出判据的载荷必须被拼装函数拒绝")
	}
	// 同一个越界长度也要确认加密层确实不收：三者夹的是同一条线。
	over := protocol.EncodeFrames([]protocol.Frame{
		protocol.NewFrameHANDSHAKE(protocol.Handshake{
			Version: protocol.Version3,
			Proto:   protocol.ProtoUDP,
			Method:  method,
			Target:  target,
		}),
		protocol.NewFrameDATAGRAM(make([]byte, maxPayload+1)),
	})
	if err := write(over); err == nil {
		t.Fatal("超出判据的载荷本应无法写入引导记录")
	}

	// 填充长度随机（1~63 字节），距上限 60 字节的载荷约有四成次数会被顶过上限，
	// 故重复 200 次才抓得住。余量从判据反推而非写死，上限调整后仍压在同一个位置。
	nearLimit := maxPayload - 60
	for i := range 200 {
		plaintext, err := build(datagram(nearLimit))
		if err != nil {
			t.Fatalf("第 %d 次：%v", i, err)
		}
		if len(plaintext) > protocol.MaxWriteRecordPlaintext {
			t.Fatalf("第 %d 次：填充把明文顶到 %d，超过上限 %d",
				i, len(plaintext), protocol.MaxWriteRecordPlaintext)
		}
		if err := write(plaintext); err != nil {
			t.Fatalf("第 %d 次：%v", i, err)
		}
	}
}
