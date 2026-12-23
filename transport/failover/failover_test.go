package failover

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/diag"
	"github.com/stretchr/testify/require"
)

// fakeStream 只有代理层真正用到的能力：失效信号与等待响应，便于验证降级判定。
type fakeStream struct {
	transport.StreamBase

	writeErr      error
	readErr       error
	awaitErr      error
	blockAwait    chan struct{}
	invalidated   atomic.Int32
	bootstrapped  atomic.Int32
	alive         bool
	aliveKnown    bool
	aliveSet      bool
	invalidateOK  bool
	invalidateSet bool
	retired       atomic.Int32
	retireOK      bool
	retireSet     bool
}

func (s *fakeStream) Read([]byte) (int, error) {
	if s.readErr != nil {
		return 0, s.readErr
	}
	return 0, io.EOF
}
func (s *fakeStream) Write(p []byte) (int, error) {
	if s.writeErr != nil {
		return 0, s.writeErr
	}
	return len(p), nil
}
func (s *fakeStream) CloseWrite() error { return nil }
func (s *fakeStream) Close() error      { return nil }

func (s *fakeStream) AwaitResponse(ctx context.Context) error {
	if s.blockAwait != nil {
		select {
		case <-s.blockAwait:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return s.awaitErr
}

func (s *fakeStream) RetireConn() bool {
	s.retired.Add(1)
	if s.retireSet {
		return s.retireOK
	}
	return true
}

func (s *fakeStream) InvalidateConn() bool {
	s.invalidated.Add(1)
	if s.invalidateSet {
		return s.invalidateOK
	}
	return true
}
func (s *fakeStream) ConnAlive(context.Context) (bool, bool) {
	if s.aliveSet {
		return s.alive, s.aliveKnown
	}
	return true, true
}
func (s *fakeStream) MarkBootstrapSent() { s.bootstrapped.Add(1) }
func (s *fakeStream) SlotDraining() bool { return false }

type fakeTransport struct {
	openErr     error
	stream      *fakeStream
	opened      atomic.Int32
	closed      atomic.Int32
	idleClosed  atomic.Int32
	onCloseIdle func()
	stats       transport.TransportStats
}

func (f *fakeTransport) Open(context.Context, transport.OpenRequest) (transport.Stream, error) {
	f.opened.Add(1)
	if f.openErr != nil {
		return nil, f.openErr
	}
	if f.stream == nil {
		f.stream = &fakeStream{}
	}
	return f.stream, nil
}
func (f *fakeTransport) CloseIdle() {
	if f.onCloseIdle != nil {
		f.onCloseIdle()
	}
	f.idleClosed.Add(1)
}
func (f *fakeTransport) Close() error                    { f.closed.Add(1); return nil }
func (f *fakeTransport) Stats() transport.TransportStats { return f.stats }

func newTestTransport(primary, secondary *fakeTransport, backoff []time.Duration) *Transport {
	return New(Config{
		Primary:       primary,
		RescueTimeout: 200 * time.Millisecond,
		ProbeBackoff:  backoff,
		BuildSecondary: func() (transport.Transport, error) {
			if secondary == nil {
				return nil, errors.New("no h3")
			}
			return secondary, nil
		},
	})
}

// proxyInvalidateConn 模拟代理层：仅当底层失效动作真正成功后才显式上报 PathDead。
func proxyInvalidateConn(stream transport.Stream) bool {
	if !stream.InvalidateConn() {
		return false
	}
	stream.ReportPathEvent(transport.PathDead)
	return true
}

// proxyRetireConn 模拟代理层：仅当底层软退役真正成功后才显式上报 PathUnresponsive。
func proxyRetireConn(stream transport.Stream) bool {
	if !stream.RetireConn() {
		return false
	}
	stream.ReportPathEvent(transport.PathUnresponsive)
	return true
}

// Close 与惰性构造竞态时，已经进入 BuildSecondary 的 h3 传输仍会被 Close 收走；之后的构造请求直接失败。
func TestCloseClosesSecondaryBuiltDuringShutdown(t *testing.T) {
	primary := &fakeTransport{}
	secondary := &fakeTransport{}
	buildStarted := make(chan struct{})
	releaseBuild := make(chan struct{})
	tr := newTransport(Config{
		Primary: primary,
		BuildSecondary: func() (transport.Transport, error) {
			close(buildStarted)
			<-releaseBuild
			return secondary, nil
		},
	}, time.Hour)

	built := make(chan error, 1)
	go func() {
		_, err := tr.secondaryTransport()
		built <- err
	}()
	<-buildStarted
	closed := make(chan error, 1)
	go func() { closed <- tr.Close() }()
	close(releaseBuild)
	{
		err := <-built
		require.NoError(t, err, "secondaryTransport")
	}
	{
		err := <-closed
		require.NoError(t, err, "Close")
	}
	{
		got := secondary.closed.Load()
		require.EqualValues(t, 1, got, "secondary closed %d times, want 1", got)
	}
	{
		_, err := tr.secondaryTransport()
		require.ErrorIs(t, err, errClosed, "secondaryTransport after Close = %v, want %v", err, errClosed)
	}
}

// Open 绝不能在返回流之前等响应头：响应头依赖调用方写出 bootstrap 记录，而 bootstrap
// 只能在 Open 返回之后写。这条不变量错了会让默认的 auto 模式下每个请求都空等超时。
func TestOpenDoesNotWaitForResponse(t *testing.T) {
	block := make(chan struct{})
	primary := &fakeTransport{stream: &fakeStream{blockAwait: block}}
	tr := newTestTransport(primary, &fakeTransport{}, nil)

	start := time.Now()
	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	elapsed := time.Since(start)
	require.NoError(t, err, "Open")
	require.LessOrEqual(t, elapsed, 100*time.Millisecond, "Open blocked for %v: it must not wait for the response header", elapsed)
	close(block)
	_ = stream.Close()
}

// 代理层判定连接已死、失效成功并显式上报 PathDead：下一次 Open 必须直接走 h3，且不再碰 h2。
func TestInvalidateSwitchesToH3(t *testing.T) {
	primary := &fakeTransport{}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	require.True(t, proxyInvalidateConn(stream), "proxy invalidate should succeed")

	before := primary.opened.Load()
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "second Open")
	}
	require.Equal(t, before, primary.opened.Load(), "h2 must not be retried once it was declared down")
	require.EqualValues(t, 1, secondary.opened.Load(), "h3 opened %d times, want 1", secondary.opened.Load())
}

// 流级失败无法确证连接已死时，代理层软退役本代并显式上报 PathUnresponsive：只机制换代，
// 不关闭底层连接；下一次 Open 直接走 h3（否则软退役会让 h2 超时不再触发降级）。
func TestRetireConnSwitchesToH3WithoutInvalidating(t *testing.T) {
	primary := &fakeTransport{stream: &fakeStream{}}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	require.True(t, proxyRetireConn(stream), "proxy retire should succeed")
	{
		got := primary.stream.retired.Load()
		require.EqualValues(t, 1, got, "underlying RetireConn calls = %d, want 1", got)
	}
	{
		got := primary.stream.invalidated.Load()
		require.EqualValues(t, 0, got, "InvalidateConn calls = %d, want 0 (soft retire must not hard-close)", got)
	}

	before := primary.opened.Load()
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "second Open")
	}
	require.Equal(t, before, primary.opened.Load(), "h2 must not be retried once a stream retired its connection for retry")
	require.EqualValues(t, 1, secondary.opened.Load(), "h3 opened %d times, want 1", secondary.opened.Load())
}

// RetireConn 失败（流未提交/传输层不支持）时代理不上报路径事件：h2 不能被判死。
func TestRetireConnFalseDoesNotMarkH2Down(t *testing.T) {
	stream := &fakeStream{retireSet: true, retireOK: false}
	primary := &fakeTransport{stream: stream}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)

	opened, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	require.False(t, proxyRetireConn(opened), "proxy retire = true, want false")
	require.False(t, tr.h2Down.Load(), "a no-op RetireConn must not mark h2 down")
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "second Open")
	}
	require.EqualValues(t, 2, primary.opened.Load(), "h2 opens = %d, want 2 (must stay on h2)", primary.opened.Load())
}

// 单独调用 RetireConn/InvalidateConn 只治理连接，不再隐式触发降级；代理显式上报路径事件才降级。
func TestLifecycleMethodsAloneDoNotDegrade(t *testing.T) {
	tests := []struct {
		name  string
		apply func(transport.Stream) bool
		event transport.PathEvent
	}{
		{name: "retire", apply: func(s transport.Stream) bool { return s.RetireConn() }, event: transport.PathUnresponsive},
		{name: "invalidate", apply: func(s transport.Stream) bool { return s.InvalidateConn() }, event: transport.PathDead},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			primary := &fakeTransport{}
			secondary := &fakeTransport{}
			tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
			t.Cleanup(func() { _ = tr.Close() })

			stream, err := tr.Open(context.Background(), transport.OpenRequest{})
			require.NoError(t, err, "Open")
			require.True(t, tc.apply(stream), "%s lifecycle action = false, want true", tc.name)
			require.False(t, tr.h2Down.Load(), "%s alone must not mark h2 down", tc.name)
			before := primary.opened.Load()
			{
				_, err := tr.Open(context.Background(), transport.OpenRequest{})
				require.NoError(t, err, "second Open")
			}
			require.False(t, primary.opened.Load() != before+1 || secondary.opened.Load() != 0, "%s alone must stay on h2: primary=%d secondary=%d", tc.name, primary.opened.Load(), secondary.opened.Load())

			stream.ReportPathEvent(tc.event)
			require.True(t, tr.h2Down.Load(), "explicit %v must mark h2 down", tc.event)
			{
				_, err := tr.Open(context.Background(), transport.OpenRequest{})
				require.NoError(t, err, "rescue Open")
			}
			require.EqualValues(t, 1, secondary.opened.Load(), "h3 opened %d times, want 1 after %v", secondary.opened.Load(), tc.event)
		})
	}
}

// ReportPathEvent 的映射：健康只报成功；不可用/死亡分别携带既有原因并报负面结果；未知值忽略。
func TestReportPathEventMapping(t *testing.T) {
	tests := []struct {
		name       string
		event      transport.PathEvent
		wantDead   error
		wantRescue []bool
	}{
		{name: "healthy", event: transport.PathHealthy, wantRescue: []bool{true}},
		{name: "unresponsive", event: transport.PathUnresponsive, wantDead: errRetiredForRetry, wantRescue: []bool{false}},
		{name: "dead", event: transport.PathDead, wantDead: errInvalidated, wantRescue: []bool{false}},
		{name: "unknown", event: transport.PathEventUnknown},
		{name: "unrecognized", event: transport.PathEvent(99)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var deadCalls []error
			var rescueCalls []bool
			stream := &watchStream{
				Stream:   &fakeStream{},
				onDead:   func(err error) { deadCalls = append(deadCalls, err) },
				onRescue: func(ok bool) { rescueCalls = append(rescueCalls, ok) },
			}
			stream.ReportPathEvent(tc.event)
			if tc.wantDead == nil {
				require.Empty(t, deadCalls, "onDead calls = %v, want none", deadCalls)
			} else {
				require.False(t, len(deadCalls) != 1 || deadCalls[0] != tc.wantDead, "onDead calls = %v, want [%v]", deadCalls, tc.wantDead)
			}
			require.Len(t, rescueCalls, len(tc.wantRescue), "onRescue calls = %v, want %v", rescueCalls, tc.wantRescue)
			for i := range rescueCalls {
				require.Equal(t, tc.wantRescue[i], rescueCalls[i], "onRescue calls = %v, want %v", rescueCalls, tc.wantRescue)
			}
		})
	}
}

// h3 流没有 onDead：PathUnresponsive/PathDead 不得对 nil 回调求值，仍消费一次救援负反馈。
func TestReportPathEventWithoutOnDeadIsSafe(t *testing.T) {
	for _, tc := range []struct {
		name  string
		event transport.PathEvent
	}{
		{name: "unresponsive", event: transport.PathUnresponsive},
		{name: "dead", event: transport.PathDead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rescueCalls []bool
			stream := &watchStream{
				Stream:   &fakeStream{},
				onRescue: func(ok bool) { rescueCalls = append(rescueCalls, ok) },
			}
			stream.ReportPathEvent(tc.event)
			require.False(t, len(rescueCalls) != 1 || rescueCalls[0], "onRescue calls = %v, want [false]", rescueCalls)
		})
	}
}

// PathHealthy 给 h3 救援流上报成功，清掉此前累计的失败。
func TestReportPathEventHealthyClearsH3Failures(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	secondary := &fakeTransport{stream: &fakeStream{}}
	tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
	t.Cleanup(func() { _ = tr.Close() })
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.Error(t, err, "expected the h2 open error")
	}
	tr.h3Failures.Store(1)
	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "rescue Open")
	stream.ReportPathEvent(transport.PathHealthy)
	{
		got := tr.h3Failures.Load()
		require.EqualValues(t, 0, got, "h3Failures after PathHealthy = %d, want 0", got)
	}
}

// PathUnresponsive/PathDead 都会给 h3 救援流记一次负面结果，且同一条流只消费首个结论。
func TestReportPathEventNegativeIsOneShotForH3(t *testing.T) {
	for _, tc := range []struct {
		name  string
		event transport.PathEvent
	}{
		{name: "unresponsive", event: transport.PathUnresponsive},
		{name: "dead", event: transport.PathDead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primary := &fakeTransport{openErr: errors.New("tcp blocked")}
			secondary := &fakeTransport{stream: &fakeStream{}}
			tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
			t.Cleanup(func() { _ = tr.Close() })
			{
				_, err := tr.Open(context.Background(), transport.OpenRequest{})
				require.Error(t, err, "expected the h2 open error")
			}
			stream, err := tr.Open(context.Background(), transport.OpenRequest{})
			require.NoError(t, err, "rescue Open")
			stream.ReportPathEvent(tc.event)
			{
				got := tr.h3Failures.Load()
				require.EqualValues(t, 1, got, "h3Failures after %v = %d, want 1", tc.event, got)
			}
			stream.ReportPathEvent(tc.event)
			stream.ReportPathEvent(transport.PathHealthy)
			{
				got := tr.h3Failures.Load()
				require.EqualValues(t, 1, got, "h3 negative feedback must be one-shot: h3Failures = %d, want 1", got)
			}
			require.False(t, tr.h3CoolingDown(), "one negative result must not arm the h3 rescue cooldown")
		})
	}
}

// 拥塞快照只能从 h3 的池里拿到：/stats 读的是 failover 汇总后的 TransportStats，
// 汇总时把它丢掉就等于 h3 路径永远没有 /stats 数据。
func TestStatsCarriesH3Congestion(t *testing.T) {
	primary := &fakeTransport{}
	secondary := &fakeTransport{stats: transport.TransportStats{
		H3Congestion: &diag.CongestionStats{Mode: "auto", Active: "brutal", TargetBPS: 1000},
	}}
	tr := newTestTransport(primary, secondary, nil)

	require.Nil(t, tr.Stats().H3Congestion, "h3 must not be reported before it is built")

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	require.True(t, proxyInvalidateConn(stream), "proxy invalidate should succeed")
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "second Open")
	}

	cs := tr.Stats().H3Congestion
	require.NotNil(t, cs, "h3 congestion snapshot must survive the failover aggregation")
	require.Equal(t, "brutal", cs.Active, "active = %q, want brutal", cs.Active)
}

// h3 的逐槽位状态来自 secondary 自己的 Stats；failover 汇总不能只留下计数而丢掉列表。
func TestStatsCarriesH3SlotStatus(t *testing.T) {
	const status = "[0:2:active, 1:0:idle]"
	primary := &fakeTransport{stats: transport.TransportStats{
		PriorityConnsStatus: "[0:1:active]",
	}}
	secondary := &fakeTransport{stats: transport.TransportStats{
		H3Conns:       2,
		H3ConnsStatus: status,
	}}
	tr := newTestTransport(primary, secondary, nil)

	{
		got := tr.Stats().H3ConnsStatus
		require.Empty(t, got, "h3 slot status before the pool is built = %q, want empty", got)
	}
	{
		_, err := tr.secondaryTransport()
		require.NoError(t, err, "build secondary")
	}
	got := tr.Stats()
	require.Equal(t, status, got.H3ConnsStatus, "h3 slot status = %q, want %q", got.H3ConnsStatus, status)
	require.Equal(t, "[0:1:active]", got.PriorityConnsStatus, "primary slot status = %q, must stay the h2 pool's", got.PriorityConnsStatus)
}

// 开流阶段失败同样说明 h2 不可用：本次如实报错，下一次直接走 h3。
func TestPrimaryOpenErrorSwitchesNextRequest(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)

	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.Error(t, err, "the first request must surface the h2 error")
	}
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "second Open")
	}
	require.EqualValues(t, 1, secondary.opened.Load(), "h3 opened %d times, want 1", secondary.opened.Load())
}

// 服务端明确拒绝（口令/端点错）不是传输层失败：它会由代理层分类，绝不能切换协议。
func TestRejectionDoesNotSwitch(t *testing.T) {
	rejected := &transport.HandshakeRejectedError{StatusCode: 404, Status: "404 Not Found"}
	primary := &fakeTransport{stream: &fakeStream{awaitErr: rejected}}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	{
		err := stream.AwaitResponse(context.Background())
		require.Error(t, err, "the rejection must be returned unchanged")
	}
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "second Open")
	}
	require.EqualValues(t, 0, secondary.opened.Load(), "a rejected handshake must not switch to h3")
}

// h3 也失败时记负缓存：后续请求不再尝试 h3。
func TestH3FailureIsCached(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	secondary := &fakeTransport{openErr: errors.New("udp blocked")}
	tr := newTestTransport(primary, secondary, nil)

	for range 3 {
		{
			_, err := tr.Open(context.Background(), transport.OpenRequest{})
			require.Error(t, err, "expected an error when both transports fail")
		}
	}
	{
		got := secondary.opened.Load()
		require.EqualValues(t, 1, got, "h3 opened %d times, want 1 (negative cache)", got)
	}
}

// 包装流必须把 BootstrapSent 转发下去：路径 RTT 采样依赖它。
func TestBootstrapSentIsForwarded(t *testing.T) {
	inner := &fakeStream{}
	tr := newTestTransport(&fakeTransport{stream: inner}, &fakeTransport{}, nil)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	stream.MarkBootstrapSent()
	require.EqualValues(t, 1, inner.bootstrapped.Load(), "inner MarkBootstrapSent called %d times, want 1", inner.bootstrapped.Load())
}

// h2 恢复后要能切回：退避探测成功即清掉判死状态，下一次 Open 重新走 h2。
func TestRecoverySwitchesBack(t *testing.T) {
	primary := &fakeTransport{}
	tr := newTestTransport(primary, &fakeTransport{}, []time.Duration{10 * time.Millisecond, 10 * time.Millisecond})
	tr.cfg.ProbeEndpoint = "/v3/probe"
	tr.cfg.ProbeToken = "token"

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	require.True(t, proxyInvalidateConn(stream), "proxy invalidate should succeed")
	require.True(t, tr.h2Down.Load(), "h2 must be marked down after PathDead")

	require.Eventually(t, func() bool { return !tr.h2Down.Load() }, 3*time.Second, 5*time.Millisecond, "h2 was never marked recovered")

	before := primary.opened.Load()
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "Open after recovery")
	}
	require.Equal(t, before+1, primary.opened.Load(), "requests must go back to h2 after recovery")
}

// 写 bootstrap 记录失败（h2 拨号被阻断时就是这样）必须让代理层换流重试，且重试落到 h3：
// 这是 auto 模式真正救回请求的路径。
func TestPrimaryWriteFailureRetriesOnH3(t *testing.T) {
	dead := &fakeStream{writeErr: errors.New("dial tcp: i/o timeout")}
	primary := &fakeTransport{stream: dead}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	_, writeErr := stream.Write([]byte("bootstrap"))
	require.ErrorIs(t, writeErr, io.ErrClosedPipe, "write error = %v, want it to wrap io.ErrClosedPipe so the proxy retries", writeErr)
	require.True(t, tr.h2Down.Load(), "a failed bootstrap write must mark h2 down")
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "retry Open")
	}
	require.EqualValues(t, 1, secondary.opened.Load(), "h3 opened %d times, want 1", secondary.opened.Load())
}

// bootstrap 之后的写失败是流级收尾（目标先关、服务端 handler 返回），不能判死整条传输，
// 更不能伪装成 io.ErrClosedPipe——那会让代理层把它当常规错误吞掉。
func TestLateWriteDoesNotJudgeH2(t *testing.T) {
	inner := &fakeStream{writeErr: errors.New("connection reset by peer")}
	primary := &fakeTransport{stream: inner}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	stream.MarkBootstrapSent()

	_, writeErr := stream.Write([]byte("late"))
	require.NotErrorIs(t, writeErr, io.ErrClosedPipe, "a post-bootstrap write error must keep its original type")
	require.False(t, tr.h2Down.Load(), "a post-bootstrap write failure must not mark h2 down")
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "second Open")
	}
	require.EqualValues(t, 0, secondary.opened.Load(), "the next request must still use h2")
}

// h3 的连接换代由连接池自己重拨：单条 QUIC 连接死掉不能被记成"服务端不支持 h3"。
func TestH3StreamDeathDoesNotDisableH3(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	h3Stream := &fakeStream{}
	secondary := &fakeTransport{stream: h3Stream}
	tr := newTestTransport(primary, secondary, nil)

	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.Error(t, err, "the first request must surface the h2 error")
	}
	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "rescue Open")
	require.True(t, proxyInvalidateConn(stream), "proxy invalidate should succeed")

	require.False(t, tr.h3Unsupported.Load(), "a dead QUIC connection must not disable h3 for the process")
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "second Open")
	}
	require.EqualValues(t, 2, secondary.opened.Load(), "h3 opened %d times, want 2", secondary.opened.Load())
}

// h3 流不带 onDead（连接换代由池重拨）：兄弟流判死让整代作废后，其余流读到的
// ErrConnRetired 必须只是错误，不能让客户端 panic。
func TestH3RetiredReadDoesNotPanic(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	retired := &fakeStream{readErr: transport.ErrConnRetired}
	secondary := &fakeTransport{stream: retired}
	tr := newTestTransport(primary, secondary, nil)

	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.Error(t, err, "the first request must surface the h2 error")
	}
	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "rescue Open")
	{
		_, readErr := stream.Read(make([]byte, 4))
		require.ErrorIs(t, readErr, transport.ErrConnRetired, "read error = %v, want ErrConnRetired to pass through", readErr)
	}
	require.False(t, tr.h3Unsupported.Load(), "a retired QUIC generation must not disable h3")
}

// 恢复探测必须在 Close 时退出：h2 判死期间关闭客户端，不能让 goroutine 一直对已关闭的
// 传输重试（默认退避最长 5 分钟，等于永久泄漏）。
func TestRecoveryStopsOnClose(t *testing.T) {
	primary := &fakeTransport{}
	tr := newTestTransport(primary, &fakeTransport{}, []time.Duration{10 * time.Millisecond})
	tr.cfg.ProbeEndpoint = "/v3/probe"
	tr.cfg.ProbeToken = "token"

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	require.True(t, proxyInvalidateConn(stream), "proxy invalidate should succeed")

	// 先确认探测确实在跑，否则"Close 后不再增加"没有意义。
	require.Eventually(t, func() bool { return primary.opened.Load() >= 2 }, 2*time.Second, 5*time.Millisecond, "recovery probing never started")

	{
		err := tr.Close()
		require.NoError(t, err, "Close")
	}
	after := primary.opened.Load()
	require.Never(t, func() bool { return primary.opened.Load() != after }, 120*time.Millisecond, 5*time.Millisecond,
		"recovery kept probing after Close: opened changed from %d", after)
}
