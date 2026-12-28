package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/nange/easyss/v3/crypto"
	"github.com/nange/easyss/v3/protocol"
	"github.com/nange/easyss/v3/shaper"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockAttempt 是会话层测试的假尝试：数据面写、响应等待、判活与治理结果都可注入。
type mockAttempt struct {
	writeErr  error
	writeHook func()
	written   []byte
	draining  bool

	await      func(ctx context.Context) error
	alive      bool
	aliveKnown bool
	// invalidateFails 模拟 Abort(AbortDead) 落空：连接已被替换，调用没有实际关闭连接。
	invalidateFails bool
	// retireFails 模拟 Abort(AbortUnresponsive) 落空：没有可退役的连接代。
	retireFails bool

	mu            sync.Mutex
	awaitCalls    int
	aliveCalls    int
	aborts        []transport.AbortDisposition
	closes        int
	marked        int
	markedAtAwait bool
}

func (s *mockAttempt) Read(p []byte) (int, error) { return 0, io.EOF }

func (s *mockAttempt) Write(p []byte) (int, error) {
	if s.writeHook != nil {
		s.writeHook()
	}
	if s.writeErr != nil {
		return 0, s.writeErr
	}
	s.written = append(s.written, p...)
	return len(p), nil
}

func (s *mockAttempt) CloseWrite() error { return nil }

func (s *mockAttempt) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closes++
	return nil
}

func (s *mockAttempt) MarkBootstrapSent() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.marked++
}

func (s *mockAttempt) AwaitResponse(ctx context.Context) error {
	s.mu.Lock()
	s.awaitCalls++
	if s.marked > 0 {
		s.markedAtAwait = true
	}
	await := s.await
	s.mu.Unlock()
	if await == nil {
		return nil
	}
	return await(ctx)
}

func (s *mockAttempt) ConnAlive(context.Context) (bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.aliveCalls++
	return s.alive, s.aliveKnown
}

func (s *mockAttempt) Draining() bool { return s.draining }

func (s *mockAttempt) Abort(disposition transport.AbortDisposition) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.aborts = append(s.aborts, disposition)
	switch disposition {
	case transport.AbortDead:
		return !s.invalidateFails
	case transport.AbortUnresponsive:
		return !s.retireFails
	default:
		return false
	}
}

func (s *mockAttempt) counters() (await, alive, invalidates, closes int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.aborts {
		if d == transport.AbortDead {
			invalidates++
		}
	}
	return s.awaitCalls, s.aliveCalls, invalidates, s.closes
}

func (s *mockAttempt) retireCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, d := range s.aborts {
		if d == transport.AbortUnresponsive {
			n++
		}
	}
	return n
}

func (s *mockAttempt) abortTotal() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.aborts)
}

func (s *mockAttempt) markedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.marked
}

func (s *mockAttempt) markedBeforeAwait() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.markedAtAwait
}

// assertAborts 固定会话层只在治理成功后才不兜底：每种 disposition 的调用次数精确匹配。
func assertAborts(t *testing.T, s *mockAttempt, wantUnresponsive, wantDead int) {
	t.Helper()
	assert.Equal(t, wantUnresponsive, s.retireCount(), "Abort(AbortUnresponsive) calls = %d, want %d", s.retireCount(), wantUnresponsive)
	s.mu.Lock()
	dead := 0
	for _, d := range s.aborts {
		if d == transport.AbortDead {
			dead++
		}
	}
	s.mu.Unlock()
	assert.Equal(t, wantDead, dead, "Abort(AbortDead) calls = %d, want %d", dead, wantDead)
	assert.Equal(t, wantUnresponsive+wantDead, s.abortTotal(), "Abort calls total = %d, want %d", s.abortTotal(), wantUnresponsive+wantDead)
}

var _ transport.Attempt = (*mockAttempt)(nil)

// alwaysDeadline 模拟窗口到点：AwaitResponse 直接报告超时。
func alwaysDeadline(context.Context) error { return context.DeadlineExceeded }

// TestOpen_DeadlineUnknownRetiresWithoutRetry 验证 bootstrap 已写成功后的
// 无响应超时：只软退役本流所在的连接代并结束本流，不得重试（首个用户载荷与握手合并在
// bootstrap 记录里），也不得硬关仍被同连接其他在飞流使用的旧连接。
func TestOpen_DeadlineUnknownRetiresWithoutRetry(t *testing.T) {
	first := &mockAttempt{await: alwaysDeadline}
	tr := &mockTransport{attempts: []transport.Attempt{first, &mockAttempt{}}}
	o := newTestOpener(tr)

	_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.ErrorIs(t, err, context.DeadlineExceeded, "expected context.DeadlineExceeded, got: %v", err)
	assert.Equal(t, 1, tr.openCalls(), "Open calls = %d, want 1 (a written bootstrap must not be replayed after a timeout)", tr.openCalls())
	{
		await, alive, invalidates, closes := first.counters()
		assert.False(t, await != 1 || alive != 1 || invalidates != 0 || closes != 1, "first attempt: await=%d alive=%d invalidates=%d closes=%d, want 1/1/0/1 (unknown verdict must not hard-close)", await, alive, invalidates, closes)
	}
	{
		got := first.retireCount()
		assert.Equal(t, 1, got, "first attempt retires = %d, want 1 (future streams must move to a new generation)", got)
	}
	assertAborts(t, first, 1, 0)
	{
		got := tr.closeIdleCalls()
		assert.Equal(t, 0, got, "CloseIdle calls = %d, want 0 (per-generation retire is enough)", got)
	}
}

// TestOpen_DeadlineConfirmedDeadInvalidatesWithoutRetry 固定另一侧：同连接判活
// 明确给出 alive=false 且 known=true 时才允许硬关这条连接；但 bootstrap 已写成功后同样
// 不重试本流。
func TestOpen_DeadlineConfirmedDeadInvalidatesWithoutRetry(t *testing.T) {
	first := &mockAttempt{await: alwaysDeadline, alive: false, aliveKnown: true}
	tr := &mockTransport{attempts: []transport.Attempt{first, &mockAttempt{}}}
	o := newTestOpener(tr)

	_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.ErrorIs(t, err, context.DeadlineExceeded, "expected context.DeadlineExceeded, got: %v", err)
	assert.Equal(t, 1, tr.openCalls(), "Open calls = %d, want 1 (confirmed-dead must not replay a written bootstrap)", tr.openCalls())
	{
		await, alive, invalidates, closes := first.counters()
		assert.False(t, await != 1 || alive != 1 || invalidates != 1 || closes != 1, "first attempt: await=%d alive=%d invalidates=%d closes=%d, want 1/1/1/1 (confirmed dead must hard-close)", await, alive, invalidates, closes)
	}
	{
		got := first.retireCount()
		assert.Equal(t, 0, got, "first attempt retires = %d, want 0 after a confirmed-dead verdict", got)
	}
	assertAborts(t, first, 0, 1)
	{
		got := tr.closeIdleCalls()
		assert.Equal(t, 0, got, "CloseIdle calls = %d, want 0", got)
	}
}

// TestOpen_NotDeliveredErrorRetriesOnFreshStream 固定唯一可重试的窗口：传输层
// 在请求进入服务端之前就退役了池/拨号入口（ErrPoolRetired/ErrDialRetired），可以安全地换新流
// 重试且不退役/失效连接；未送达的证据优先于判活结论，即使同时 confirmedDead 也不判死。
func TestOpen_NotDeliveredErrorRetriesOnFreshStream(t *testing.T) {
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
			first := &mockAttempt{await: func(context.Context) error { return tc.err }, alive: tc.alive, aliveKnown: tc.aliveKnown}
			second := &mockAttempt{}
			tr := &mockTransport{attempts: []transport.Attempt{first, second}}
			o := newTestOpener(tr)

			bs, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
			require.NoError(t, err, "expected success after retry, got")
			defer closeTestSession(bs)

			assert.Equal(t, 2, tr.openCalls(), "Open calls = %d, want 2 (a request proven not delivered may retry)", tr.openCalls())
			{
				await, alive, invalidates, closes := first.counters()
				assert.False(t, await != 1 || alive != tc.wantAlive || invalidates != 0 || closes != 1, "first attempt: await=%d alive=%d invalidates=%d closes=%d, want 1/%d/0/1", await, alive, invalidates, closes, tc.wantAlive)
			}
			{
				got := first.retireCount()
				assert.Equal(t, 0, got, "first attempt retires = %d, want 0 (pool/dial retirement is not a path failure)", got)
			}
			assertAborts(t, first, 0, 0)
			{
				got := tr.closeIdleCalls()
				assert.Equal(t, 0, got, "CloseIdle calls = %d, want 0", got)
			}
		})
	}
}

// TestOpen_LateResponseKeepsAliveConnection 验证判活的用途：探测确认同
// 连接可往返（服务端只是还在解析目标域名）时不重试、不关连接——"慢"与"死"的分界。
func TestOpen_LateResponseKeepsAliveConnection(t *testing.T) {
	first := &mockAttempt{await: alwaysDeadline, alive: true, aliveKnown: true}
	tr := &mockTransport{attempts: []transport.Attempt{first}}
	o := newTestOpener(tr)

	bs, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.NoError(t, err, "expected the alive connection to be kept, got")
	defer closeTestSession(bs)

	assert.Equal(t, 1, tr.openCalls(), "expected 1 Open call (no retry for an alive connection), got %d", tr.openCalls())
	{
		_, alive, invalidates, closes := first.counters()
		assert.False(t, alive != 1 || invalidates != 0 || closes != 0, "first attempt: alive=%d invalidates=%d closes=%d, want 1/0/0", alive, invalidates, closes)
	}
	{
		got := first.retireCount()
		assert.Equal(t, 0, got, "first attempt retires = %d, want 0 for an alive connection", got)
	}
	assert.Equal(t, 0, tr.closeIdleCalls(), "expected no CloseIdle call, got %d", tr.closeIdleCalls())
}

// TestOpen_TransportErrorAfterWriteDoesNotRetry 验证流级传输错误与超时同样
// 不可判定请求是否已送达：只软退役并结束本流，不立即也不延迟重试。
func TestOpen_TransportErrorAfterWriteDoesNotRetry(t *testing.T) {
	sentinel := errors.New("connection reset by peer")
	first := &mockAttempt{await: func(context.Context) error { return sentinel }}
	tr := &mockTransport{attempts: []transport.Attempt{first, &mockAttempt{}}}
	o := newTestOpener(tr)

	_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.ErrorIs(t, err, sentinel, "expected error to wrap %v, got: %v", sentinel, err)
	assert.Equal(t, 1, tr.openCalls(), "Open calls = %d, want 1 (a stream-level error after write must not replay the payload)", tr.openCalls())
	{
		await, alive, invalidates, closes := first.counters()
		assert.False(t, await != 1 || alive != 0 || invalidates != 0 || closes != 1, "first attempt: await=%d alive=%d invalidates=%d closes=%d, want 1/0/0/1", await, alive, invalidates, closes)
	}
	{
		got := first.retireCount()
		assert.Equal(t, 1, got, "first attempt retires = %d, want 1", got)
	}
	assertAborts(t, first, 1, 0)
	{
		got := tr.closeIdleCalls()
		assert.Equal(t, 0, got, "CloseIdle calls = %d, want 0", got)
	}
}

// bootstrap 已写成功后，尝试的治理动作返回 false：必须关闭本流、等 RoundTrip 收敛，
// 再全局 CloseIdle，不能让可疑连接留在池里。
func TestOpen_PostWriteFailureFallsBackWhenAbortUnhandled(t *testing.T) {
	first := &mockAttempt{await: alwaysDeadline, retireFails: true}
	tr := &mockTransport{attempts: []transport.Attempt{first}}
	tr.onCloseIdle = func() {
		{
			got := first.countersAwait()
			assert.GreaterOrEqual(t, got, 2, "CloseIdle ran before the failed attempt settled (awaits=%d)", got)
		}
	}
	o := newTestOpener(tr)

	_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.ErrorIs(t, err, context.DeadlineExceeded, "expected context.DeadlineExceeded, got: %v", err)
	assert.Equal(t, 1, tr.openCalls(), "Open calls = %d, want 1 (a written bootstrap must not be replayed)", tr.openCalls())
	{
		got := tr.closeIdleCalls()
		assert.Equal(t, 1, got, "CloseIdle calls = %d, want 1 fallback for an unhandled abort", got)
	}
	{
		got := first.countersAwait()
		assert.Equal(t, 2, got, "await calls = %d, want 2 (response wait plus settle)", got)
	}
}

func (s *mockAttempt) countersAwait() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.awaitCalls
}

// 失效/软退役方法返回 false 时同样没有真正治理连接，必须补上收敛与全局回收。
func TestOpen_PostWriteFailureFallsBackWhenAbortFails(t *testing.T) {
	tests := []struct {
		name            string
		attempt         func() *mockAttempt
		wantInvalidates int
		wantRetires     int
	}{
		{
			name: "invalidate fails",
			attempt: func() *mockAttempt {
				return &mockAttempt{await: alwaysDeadline, alive: false, aliveKnown: true, invalidateFails: true}
			},
			wantInvalidates: 1,
			wantRetires:     0,
		},
		{
			name: "retire fails",
			attempt: func() *mockAttempt {
				return &mockAttempt{await: alwaysDeadline, retireFails: true}
			},
			wantInvalidates: 0,
			wantRetires:     1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			first := tt.attempt()
			tr := &mockTransport{attempts: []transport.Attempt{first}}
			tr.onCloseIdle = func() {
				await, _, _, closes := first.counters()
				assert.False(t, await < 2 || closes != 1, "CloseIdle ran before the failed attempt settled and closed (await=%d closes=%d)", await, closes)
			}
			o := newTestOpener(tr)

			_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
			require.ErrorIs(t, err, context.DeadlineExceeded, "expected context.DeadlineExceeded, got: %v", err)
			assert.Equal(t, 1, tr.openCalls(), "Open calls = %d, want 1 (a written bootstrap must not be replayed)", tr.openCalls())
			{
				await, alive, invalidates, closes := first.counters()
				assert.False(t, await != 2 || alive != 1 || invalidates != tt.wantInvalidates || closes != 1, "await=%d alive=%d invalidates=%d closes=%d, want 2/1/%d/1", await, alive, invalidates, closes, tt.wantInvalidates)
			}
			{
				got := first.retireCount()
				assert.Equal(t, tt.wantRetires, got, "retires = %d, want %d", got, tt.wantRetires)
			}
			assertAborts(t, first, tt.wantRetires, tt.wantInvalidates)
			{
				got := tr.closeIdleCalls()
				assert.Equal(t, 1, got, "CloseIdle calls = %d, want 1 fallback", got)
			}
		})
	}
}

// TestOpen_RetiredErrorRetriesUntilBudgetExhausted 验证未送达错误仍按重试预算
// 逐次重试，预算耗尽后把最后一次错误交给应用。
func TestOpen_RetiredErrorRetriesUntilBudgetExhausted(t *testing.T) {
	attempts := make([]transport.Attempt, 0, bootstrapMaxAttempts)
	for range bootstrapMaxAttempts {
		attempts = append(attempts, &mockAttempt{await: func(context.Context) error {
			return fmt.Errorf("round trip: %w", transport.ErrPoolRetired)
		}})
	}
	tr := &mockTransport{attempts: attempts}
	o := newTestOpener(tr)

	_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.ErrorIs(t, err, transport.ErrPoolRetired, "expected ErrPoolRetired, got: %v", err)
	assert.Equal(t, bootstrapMaxAttempts, tr.openCalls(), "Open calls = %d, want %d", tr.openCalls(), bootstrapMaxAttempts)
	for i, att := range attempts {
		first := att.(*mockAttempt)
		{
			_, _, invalidates, _ := first.counters()
			assert.Equal(t, 0, invalidates, "attempt %d invalidates = %d, want 0", i, invalidates)
		}
		{
			got := first.retireCount()
			assert.Equal(t, 0, got, "attempt %d retires = %d, want 0", i, got)
		}
		assertAborts(t, first, 0, 0)
	}
}

// TestOpen_ContextCanceledNoRetry 验证上层取消时立即上报 ctx 错误，
// 不重试也不丢弃连接池。
func TestOpen_ContextCanceledNoRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	first := &mockAttempt{await: func(context.Context) error {
		cancel()
		return context.Canceled
	}}
	tr := &mockTransport{attempts: []transport.Attempt{first}}
	o := newTestOpener(tr)

	_, err := o.Open(ctx, testTCPRequest("example.com:443"))
	require.ErrorIs(t, err, context.Canceled, "expected context.Canceled, got: %v", err)
	assert.Equal(t, 1, tr.openCalls(), "expected 1 Open call (no retry after cancellation), got %d", tr.openCalls())
	assert.Equal(t, 0, tr.closeIdleCalls(), "expected no CloseIdle call after cancellation, got %d", tr.closeIdleCalls())
	// 取消不是判死：只关本流，绝不失效或退役连接——它健康且被同槽位的在飞流共享。
	{
		_, _, invalidates, closes := first.counters()
		assert.False(t, invalidates != 0 || closes != 1, "first attempt: invalidates=%d closes=%d, want 0/1", invalidates, closes)
	}
	{
		got := first.retireCount()
		assert.Equal(t, 0, got, "first attempt retires = %d, want 0 after cancellation", got)
	}
	assertAborts(t, first, 0, 0)
}

// TestOpen_ResponseReadyNoRetry 验证"响应已就绪"（含服务端拒绝）不触发
// 重试或连接失效，分类交给首次 Read。
// TestOpen_WriteClosedPipeWithCanceledContextDoesNotRetry 固定首写阶段的上层取消：
// 即使错误是 io.ErrClosedPipe 也不换 attempt、不治理连接。
func TestOpen_WriteClosedPipeWithCanceledContextDoesNotRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	first := &mockAttempt{writeErr: io.ErrClosedPipe, writeHook: cancel}
	tr := &mockTransport{attempts: []transport.Attempt{first, &mockAttempt{}}}
	o := newTestOpener(tr)

	_, err := o.Open(ctx, testTCPRequest("example.com:443"))
	require.ErrorIs(t, err, io.ErrClosedPipe, "error = %v, want io.ErrClosedPipe", err)
	assert.Equal(t, 1, tr.openCalls(), "Open calls = %d, want 1 (a canceled caller must not retry)", tr.openCalls())
	assert.Equal(t, 0, tr.closeIdleCalls(), "CloseIdle calls = %d, want 0 after cancellation", tr.closeIdleCalls())
	{
		_, _, invalidates, closes := first.counters()
		assert.False(t, invalidates != 0 || closes != 1, "first attempt: invalidates=%d closes=%d, want 0/1", invalidates, closes)
	}
	assertAborts(t, first, 0, 0)
}

// Session.Draining 必须转发承载它的尝试的排空信号，中继据此提前排空空闲流。
func TestSessionDrainingForwardsAttemptSignal(t *testing.T) {
	for _, draining := range []bool{false, true} {
		first := &mockAttempt{draining: draining}
		tr := &mockTransport{attempts: []transport.Attempt{first}}
		o := newTestOpener(tr)

		bs, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
		require.NoError(t, err, "unexpected error")
		require.Equal(t, draining, bs.Draining(), "Draining() = %v, want %v", bs.Draining(), draining)
		require.Same(t, first, bs.attempt, "Session must retain the established attempt")
		closeTestSession(bs)
	}
}

func TestOpen_ResponseReadyNoRetry(t *testing.T) {
	first := &mockAttempt{await: func(context.Context) error { return nil }}
	tr := &mockTransport{attempts: []transport.Attempt{first}}
	o := newTestOpener(tr)

	bs, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.NoError(t, err, "unexpected error")
	defer closeTestSession(bs)

	assert.Equal(t, 1, tr.openCalls(), "expected 1 Open call, got %d", tr.openCalls())
	{
		_, _, invalidates, _ := first.counters()
		assert.Equal(t, 0, invalidates, "a ready response must not invalidate the connection, got %d", invalidates)
	}
	{
		got := first.retireCount()
		assert.Equal(t, 0, got, "a ready response must not retire the connection, got %d", got)
	}
	assert.Equal(t, 1, first.markedCount(), "MarkBootstrapSent calls = %d, want 1", first.markedCount())
	assert.True(t, first.markedBeforeAwait(), "bootstrap must be marked before waiting for the response")
}

// TestOpen_ServerPageFailsWithoutRetire 固定 200 返回网页的快速失败：非 200
// 拒绝按 AwaitResponse 契约返回 nil、留给首读分类；这里只覆盖假页面的路径。
func TestOpen_ServerPageFailsWithoutRetire(t *testing.T) {
	first := &mockAttempt{await: func(context.Context) error {
		return &transport.ServerAnsweredWithPageError{ContentType: "text/html"}
	}}
	tr := &mockTransport{attempts: []transport.Attempt{first}}
	o := newTestOpener(tr)

	_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.True(t, transport.IsServerAnsweredWithPage(err), "error = %v, want ServerAnsweredWithPageError preserved", err)
	{
		got := tr.openCalls()
		assert.Equal(t, 1, got, "Open calls = %d, want 1 (a server rejection is not a network failure)", got)
	}
	{
		_, _, invalidates, closes := first.counters()
		assert.False(t, invalidates != 0 || closes != 1, "first attempt: invalidates=%d closes=%d, want 0/1", invalidates, closes)
	}
	{
		got := first.retireCount()
		assert.Equal(t, 0, got, "first attempt retires = %d, want 0 for a server rejection", got)
	}
	assertAborts(t, first, 0, 0)
	{
		got := tr.closeIdleCalls()
		assert.Equal(t, 0, got, "CloseIdle calls = %d, want 0 (a rejection must not discard the pool)", got)
	}
}

// TestOpen_WriteFailureFallbackSettlesBeforeCloseIdle 固定写失败重试的兜底顺序：
// 传输层没有实际治理到连接时，必须先等本流 RoundTrip 收敛再全局 CloseIdle。
func TestOpen_WriteFailureFallbackSettlesBeforeCloseIdle(t *testing.T) {
	first := &mockAttempt{writeErr: io.ErrClosedPipe, await: alwaysDeadline, retireFails: true}
	second := &mockAttempt{}
	tr := &mockTransport{attempts: []transport.Attempt{first, second}}
	tr.onCloseIdle = func() {
		{
			got := first.countersAwait()
			assert.GreaterOrEqual(t, got, 1, "CloseIdle ran before the failed attempt settled (awaits=%d)", got)
		}
	}
	o := newTestOpener(tr)

	bs, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.NoError(t, err, "expected success after retry, got")
	defer closeTestSession(bs)

	assert.Equal(t, 2, tr.openCalls(), "Open calls = %d, want 2", tr.openCalls())
	{
		got := tr.closeIdleCalls()
		assert.Equal(t, 1, got, "CloseIdle calls = %d, want 1 (fallback for an unhandled abort)", got)
	}
	{
		got := first.countersAwait()
		assert.Equal(t, 1, got, "first attempt awaits = %d, want 1 (settle)", got)
	}
}

// TestOpen_ResponseWindowIsBounded 验证引导窗口真的作用到 AwaitResponse：
// 在窗口到点前不会自己返回的流，最终仍由该窗口打断。
func TestOpen_ResponseWindowIsBounded(t *testing.T) {
	const window = 20 * time.Millisecond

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
	tr := &mockTransport{attempts: []transport.Attempt{&mockAttempt{await: await}}}
	o := newTestOpener(tr)
	o.responseTimeout = window

	_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.ErrorIs(t, err, context.DeadlineExceeded, "expected context.DeadlineExceeded, got: %v", err)
	select {
	case elapsed := <-windowEnded:
		assert.GreaterOrEqual(t, elapsed, window, "AwaitResponse returned after %v, want >= the %v window", elapsed, window)
	case <-time.After(time.Second):
		require.Fail(t, "AwaitResponse was never interrupted by the bootstrap window")
	}
}

type mockTransport struct {
	mu             sync.Mutex
	openCount      int
	closeIdleCount int
	attempts       []transport.Attempt
	openErrs       []error
	transportStats transport.TransportStats
	// onCloseIdle 在计数递增后回调，供用例断言无实际治理时的回退顺序。
	onCloseIdle func()
}

func (m *mockTransport) Open(ctx context.Context, req transport.OpenRequest) (transport.Attempt, error) {
	m.mu.Lock()
	idx := m.openCount
	m.openCount++
	m.mu.Unlock()

	if idx < len(m.openErrs) && m.openErrs[idx] != nil {
		return nil, m.openErrs[idx]
	}
	if idx < len(m.attempts) {
		return m.attempts[idx], nil
	}
	return &mockAttempt{}, nil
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

func (m *mockTransport) Stats() transport.TransportStats { return m.transportStats }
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

func newTestOpener(tr transport.Transport) *Opener {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return NewOpener(tr, key, shaper.Config{})
}

func closeTestSession(s *Session) {
	_ = s.Stream.CloseWriter()
	_ = s.Stream.CloseTransport()
}

func testTCPRequest(target string) Request {
	return NewRequest(protocol.ProtoTCP, target, protocol.MethodAES256GCM)
}

func TestOpen_SuccessFirstTry(t *testing.T) {
	tr := &mockTransport{
		attempts: []transport.Attempt{
			&mockAttempt{},
		},
	}
	o := newTestOpener(tr)

	bs, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.NoError(t, err, "unexpected error")
	require.NotNil(t, bs, "expected non-nil Session")
	assert.Equal(t, 1, tr.openCalls(), "expected 1 Open call, got %d", tr.openCalls())
	defer closeTestSession(bs)
}

// TestOpen_BootstrapWriteTimeout 验证满载导致首记录写被流额度堵住时会在写超时内返回：
// http3.RoundTrip 在读取请求体前停在 OpenStreamSync，调用方会卡在 io.Pipe 写，等不到
// AwaitResponse 的 4s+2s 窗口。超时只关本流，不能把仍健康的连接代误退役。
func TestOpen_BootstrapWriteTimeout(t *testing.T) {
	unblock := make(chan struct{})
	defer close(unblock)
	att := &mockAttempt{
		writeHook: func() { <-unblock },
	}
	o := newTestOpener(&mockTransport{attempts: []transport.Attempt{att}})
	o.writeTimeout = 25 * time.Millisecond

	started := time.Now()
	_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(started), time.Second, "bootstrap write must be bounded by writeTimeout")
	assert.Zero(t, att.abortTotal(), "a blocked write must not retire a healthy generation")
	assert.Zero(t, att.markedCount(), "a timed-out bootstrap must not be marked sent")
	_, _, _, closes := att.counters()
	assert.GreaterOrEqual(t, closes, 1, "the blocked stream must be closed")
}

func TestOpen_RetryOnErrClosedPipe(t *testing.T) {
	tr := &mockTransport{
		attempts: []transport.Attempt{
			&mockAttempt{writeErr: io.ErrClosedPipe},
			&mockAttempt{},
		},
	}
	o := newTestOpener(tr)

	bs, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.NoError(t, err, "expected success after retry, got")
	require.NotNil(t, bs, "expected non-nil Session")
	assert.Equal(t, 2, tr.openCalls(), "expected 2 Open calls, got %d", tr.openCalls())
	defer closeTestSession(bs)
}

// TestOpen_WriteFailureRetiresGenerationWithoutClosingConnection 验证写失败
// （io.ErrClosedPipe）同样是流级证据：只软退役让重试换连接，不硬关旧连接也不做全局回收。
func TestOpen_WriteFailureRetiresGenerationWithoutClosingConnection(t *testing.T) {
	first := &mockAttempt{writeErr: io.ErrClosedPipe}
	second := &mockAttempt{}
	tr := &mockTransport{attempts: []transport.Attempt{first, second}}
	o := newTestOpener(tr)

	bs, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.NoError(t, err, "expected success after retry, got")
	defer closeTestSession(bs)

	assert.Equal(t, 2, tr.openCalls(), "Open calls = %d, want 2", tr.openCalls())
	{
		got := first.retireCount()
		assert.Equal(t, 1, got, "first attempt retires = %d, want 1", got)
	}
	assertAborts(t, first, 1, 0)
	{
		_, _, invalidates, _ := first.counters()
		assert.Equal(t, 0, invalidates, "first attempt invalidates = %d, want 0 (a stream-level write error is not a confirmed dead connection)", invalidates)
	}
	{
		got := tr.closeIdleCalls()
		assert.Equal(t, 0, got, "CloseIdle calls = %d, want 0 (per-generation retire is enough)", got)
	}
}

// TestOpen_WriteFailureFromRetiredPoolRetriesWithoutRetire 验证池/拨号入口退役
// 导致的写失败同样属于未送达：可以换新流重试，但不是路径故障，不得退役或判死连接。
func TestOpen_WriteFailureFromRetiredPoolRetriesWithoutRetire(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "pool retired", err: fmt.Errorf("%w: %w", io.ErrClosedPipe, transport.ErrPoolRetired)},
		{name: "dial retired", err: fmt.Errorf("%w: %w", io.ErrClosedPipe, transport.ErrDialRetired)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := &mockAttempt{writeErr: tc.err}
			second := &mockAttempt{}
			tr := &mockTransport{attempts: []transport.Attempt{first, second}}
			o := newTestOpener(tr)

			bs, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
			require.NoError(t, err, "expected success after retry, got")
			defer closeTestSession(bs)

			assert.Equal(t, 2, tr.openCalls(), "Open calls = %d, want 2", tr.openCalls())
			{
				got := first.retireCount()
				assert.Equal(t, 0, got, "first attempt retires = %d, want 0 (pool retirement is not a path failure)", got)
			}
			assertAborts(t, first, 0, 0)
			{
				_, _, invalidates, closes := first.counters()
				assert.False(t, invalidates != 0 || closes != 1, "first attempt: invalidates=%d closes=%d, want 0/1", invalidates, closes)
			}
			{
				got := tr.closeIdleCalls()
				assert.Equal(t, 0, got, "CloseIdle calls = %d, want 0", got)
			}
		})
	}
}

// TestOpen_HandshakeRejectionDuringWriteIsTerminal 固定写阶段服务端明确拒绝：
// 错误即使同时包裹 io.ErrClosedPipe，也不得当作路径故障重试、退役或判死连接。
func TestOpen_HandshakeRejectionDuringWriteIsTerminal(t *testing.T) {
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
			first := &mockAttempt{writeErr: fmt.Errorf("%w: %w", io.ErrClosedPipe, tc.err)}
			second := &mockAttempt{}
			tr := &mockTransport{attempts: []transport.Attempt{first, second}}
			o := newTestOpener(tr)

			_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
			require.True(t, tc.match(err), "error = %v, want the server rejection preserved", err)
			{
				got := tr.openCalls()
				assert.Equal(t, 1, got, "Open calls = %d, want 1 (a server rejection must not be retried)", got)
			}
			{
				got := first.retireCount()
				assert.Equal(t, 0, got, "first attempt retires = %d, want 0 (a server rejection is not a path failure)", got)
			}
			assertAborts(t, first, 0, 0)
			{
				_, _, invalidates, closes := first.counters()
				assert.False(t, invalidates != 0 || closes != 1, "first attempt: invalidates=%d closes=%d, want 0/1", invalidates, closes)
			}
			{
				got := tr.closeIdleCalls()
				assert.Equal(t, 0, got, "CloseIdle calls = %d, want 0", got)
			}
		})
	}
}

// TestOpen_WriteRejectionOutranksNotSent 固定写失败分支的分类优先级：错误同时
// 包裹服务端拒绝与未送达哨兵时，拒绝优先，直接返回，不重试、不退役、不判死连接。
func TestOpen_WriteRejectionOutranksNotSent(t *testing.T) {
	rejection := &transport.HandshakeRejectedError{StatusCode: http.StatusForbidden, Status: "403 Forbidden"}
	first := &mockAttempt{writeErr: fmt.Errorf("%w: %w: %w", io.ErrClosedPipe, transport.ErrDialRetired, rejection)}
	second := &mockAttempt{}
	tr := &mockTransport{attempts: []transport.Attempt{first, second}}
	o := newTestOpener(tr)

	_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.True(t, transport.IsHandshakeRejected(err), "error = %v, want the server rejection preserved", err)
	{
		got := tr.openCalls()
		assert.Equal(t, 1, got, "Open calls = %d, want 1 (a server rejection must not be retried)", got)
	}
	{
		got := first.retireCount()
		assert.Equal(t, 0, got, "first attempt retires = %d, want 0 (a server rejection is not a path failure)", got)
	}
	assertAborts(t, first, 0, 0)
	{
		_, _, invalidates, closes := first.counters()
		assert.False(t, invalidates != 0 || closes != 1, "first attempt: invalidates=%d closes=%d, want 0/1", invalidates, closes)
	}
	{
		got := tr.closeIdleCalls()
		assert.Equal(t, 0, got, "CloseIdle calls = %d, want 0", got)
	}
}

func TestOpen_NoRetryOnNonClosedPipeErr(t *testing.T) {
	otherErr := errors.New("some write error")
	tr := &mockTransport{
		attempts: []transport.Attempt{
			&mockAttempt{writeErr: otherErr},
		},
	}
	o := newTestOpener(tr)

	_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.Error(t, err, "expected error, got nil")
	require.ErrorIs(t, err, otherErr, "expected error to wrap otherErr, got: %v", err)
	assert.Equal(t, 1, tr.openCalls(), "expected 1 Open call (no retry), got %d", tr.openCalls())
}

func TestOpen_AllRetriesFail(t *testing.T) {
	tr := &mockTransport{
		attempts: []transport.Attempt{
			&mockAttempt{writeErr: io.ErrClosedPipe},
			&mockAttempt{writeErr: io.ErrClosedPipe},
			&mockAttempt{writeErr: io.ErrClosedPipe},
		},
	}
	o := newTestOpener(tr)

	_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.Error(t, err, "expected error, got nil")
	require.ErrorIs(t, err, io.ErrClosedPipe, "expected error to wrap io.ErrClosedPipe, got: %v", err)
	assert.Equal(t, bootstrapMaxAttempts, tr.openCalls(), "expected %d Open calls (max attempts), got %d", bootstrapMaxAttempts, tr.openCalls())
}

func TestOpen_OpenFailureNoRetry(t *testing.T) {
	openErr := errors.New("transport unavailable")
	tr := &mockTransport{
		openErrs: []error{openErr},
	}
	o := newTestOpener(tr)

	_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.Error(t, err, "expected error, got nil")
	require.ErrorIs(t, err, openErr, "expected error to wrap openErr, got: %v", err)
	assert.Equal(t, 1, tr.openCalls(), "expected 1 Open call, got %d", tr.openCalls())
}

// saltCapturingTransport 包装 Transport 并记录每次 Open 的 Salt。
type saltCapturingTransport struct {
	inner transport.Transport
	mu    sync.Mutex
	salts []string
}

func (t *saltCapturingTransport) Open(ctx context.Context, req transport.OpenRequest) (transport.Attempt, error) {
	t.mu.Lock()
	t.salts = append(t.salts, req.Salt)
	t.mu.Unlock()
	return t.inner.Open(ctx, req)
}

func (t *saltCapturingTransport) CloseIdle()                      {}
func (t *saltCapturingTransport) Stats() transport.TransportStats { return transport.TransportStats{} }
func (t *saltCapturingTransport) Close() error                    { return t.inner.Close() }

// TestOpen_FreshSaltPerAttempt 验证每次尝试都重新生成 salt，服务端的重放
// 保护因此不会把重试当成重放。
func TestOpen_FreshSaltPerAttempt(t *testing.T) {
	tr := &mockTransport{
		attempts: []transport.Attempt{
			&mockAttempt{writeErr: io.ErrClosedPipe},
			&mockAttempt{},
		},
	}
	wrapped := &saltCapturingTransport{inner: tr}
	o := newTestOpener(wrapped)

	bs, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.NoError(t, err, "unexpected error")
	defer closeTestSession(bs)

	wrapped.mu.Lock()
	defer wrapped.mu.Unlock()
	require.Len(t, wrapped.salts, 2, "expected 2 salts, got %d", len(wrapped.salts))
	assert.False(t, wrapped.salts[0] == "" || wrapped.salts[1] == "", "expected non-empty salts")
	assert.NotEqual(t, wrapped.salts[1], wrapped.salts[0], "expected different salts for each retry attempt")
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
		return buildBootstrapPlaintext(NewRequest(protocol.ProtoUDP, target, method).WithFrames(extra...))
	}
	write := func(plaintext []byte) error {
		t.Helper()
		key := make([]byte, 32)
		for i := range key {
			key[i] = byte(i + 1)
		}
		sk, err := crypto.NewStreamKeys(key, []byte("1234567890123456"), "/v3/udp")
		require.NoError(t, err, "stream keys")
		w, err := sk.BootstrapWriter(io.Discard)
		require.NoError(t, err, "bootstrap writer")
		return w.WriteRecord(plaintext)
	}

	maxPayload := BootstrapMaxPayload(target)
	for _, size := range []int{0, 1, 1400, maxPayload - 1, maxPayload} {
		plaintext, err := build(datagram(size))
		require.NoError(t, err, "payload=%d: 判据说可以合并，拼装却拒绝了：%v", size, err)
		require.LessOrEqual(t, len(plaintext), protocol.MaxWriteRecordPlaintext, "payload=%d: 明文 %d 超过写入上限 %d", size, len(plaintext), protocol.MaxWriteRecordPlaintext)
		{
			err := write(plaintext)
			require.NoError(t, err, "payload=%d: 判据说可以合并，加密层却拒绝了：%v", size, err)
		}
	}

	// 判据边界正好贴着写入上限：再多 1 字节连填充也放不下，拼装函数必须自己拒绝。
	{
		_, err := build(datagram(maxPayload + 1))
		require.Error(t, err, "超出判据的载荷必须被拼装函数拒绝")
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
	{
		err := write(over)
		require.Error(t, err, "超出判据的载荷本应无法写入引导记录")
	}

	// 填充长度随机（1~63 字节），距上限 60 字节的载荷约有四成次数会被顶过上限，
	// 故重复 200 次才抓得住。余量从判据反推而非写死，上限调整后仍压在同一个位置。
	nearLimit := maxPayload - 60
	for i := range 200 {
		plaintext, err := build(datagram(nearLimit))
		require.NoError(t, err, "第 %d 次：%v", i, err)
		require.LessOrEqual(t, len(plaintext), protocol.MaxWriteRecordPlaintext, "第 %d 次：填充把明文顶到 %d，超过上限 %d", i, len(plaintext), protocol.MaxWriteRecordPlaintext)
		{
			err := write(plaintext)
			require.NoError(t, err, "第 %d 次：%v", i, err)
		}
	}
}
