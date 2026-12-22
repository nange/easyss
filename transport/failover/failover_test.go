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
	if err := <-built; err != nil {
		t.Fatalf("secondaryTransport: %v", err)
	}
	if err := <-closed; err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := secondary.closed.Load(); got != 1 {
		t.Fatalf("secondary closed %d times, want 1", got)
	}
	if _, err := tr.secondaryTransport(); !errors.Is(err, errClosed) {
		t.Fatalf("secondaryTransport after Close = %v, want %v", err, errClosed)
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
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if elapsed > 100*time.Millisecond {
		t.Fatalf("Open blocked for %v: it must not wait for the response header", elapsed)
	}
	close(block)
	_ = stream.Close()
}

// 代理层判定连接已死、失效成功并显式上报 PathDead：下一次 Open 必须直接走 h3，且不再碰 h2。
func TestInvalidateSwitchesToH3(t *testing.T) {
	primary := &fakeTransport{}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !proxyInvalidateConn(stream) {
		t.Fatal("proxy invalidate should succeed")
	}

	before := primary.opened.Load()
	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err != nil {
		t.Fatalf("second Open: %v", err)
	}
	if primary.opened.Load() != before {
		t.Fatal("h2 must not be retried once it was declared down")
	}
	if secondary.opened.Load() != 1 {
		t.Fatalf("h3 opened %d times, want 1", secondary.opened.Load())
	}
}

// 流级失败无法确证连接已死时，代理层软退役本代并显式上报 PathUnresponsive：只机制换代，
// 不关闭底层连接；下一次 Open 直接走 h3（否则软退役会让 h2 超时不再触发降级）。
func TestRetireConnSwitchesToH3WithoutInvalidating(t *testing.T) {
	primary := &fakeTransport{stream: &fakeStream{}}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !proxyRetireConn(stream) {
		t.Fatal("proxy retire should succeed")
	}
	if got := primary.stream.retired.Load(); got != 1 {
		t.Fatalf("underlying RetireConn calls = %d, want 1", got)
	}
	if got := primary.stream.invalidated.Load(); got != 0 {
		t.Fatalf("InvalidateConn calls = %d, want 0 (soft retire must not hard-close)", got)
	}

	before := primary.opened.Load()
	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err != nil {
		t.Fatalf("second Open: %v", err)
	}
	if primary.opened.Load() != before {
		t.Fatal("h2 must not be retried once a stream retired its connection for retry")
	}
	if secondary.opened.Load() != 1 {
		t.Fatalf("h3 opened %d times, want 1", secondary.opened.Load())
	}
}

// RetireConn 失败（流未提交/传输层不支持）时代理不上报路径事件：h2 不能被判死。
func TestRetireConnFalseDoesNotMarkH2Down(t *testing.T) {
	stream := &fakeStream{retireSet: true, retireOK: false}
	primary := &fakeTransport{stream: stream}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)

	opened, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if proxyRetireConn(opened) {
		t.Fatal("proxy retire = true, want false")
	}
	if tr.h2Down.Load() {
		t.Fatal("a no-op RetireConn must not mark h2 down")
	}
	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err != nil {
		t.Fatalf("second Open: %v", err)
	}
	if primary.opened.Load() != 2 {
		t.Fatalf("h2 opens = %d, want 2 (must stay on h2)", primary.opened.Load())
	}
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
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if !tc.apply(stream) {
				t.Fatalf("%s lifecycle action = false, want true", tc.name)
			}
			if tr.h2Down.Load() {
				t.Fatalf("%s alone must not mark h2 down", tc.name)
			}
			before := primary.opened.Load()
			if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err != nil {
				t.Fatalf("second Open: %v", err)
			}
			if primary.opened.Load() != before+1 || secondary.opened.Load() != 0 {
				t.Fatalf("%s alone must stay on h2: primary=%d secondary=%d", tc.name, primary.opened.Load(), secondary.opened.Load())
			}

			stream.ReportPathEvent(tc.event)
			if !tr.h2Down.Load() {
				t.Fatalf("explicit %v must mark h2 down", tc.event)
			}
			if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err != nil {
				t.Fatalf("rescue Open: %v", err)
			}
			if secondary.opened.Load() != 1 {
				t.Fatalf("h3 opened %d times, want 1 after %v", secondary.opened.Load(), tc.event)
			}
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
				if len(deadCalls) != 0 {
					t.Fatalf("onDead calls = %v, want none", deadCalls)
				}
			} else if len(deadCalls) != 1 || deadCalls[0] != tc.wantDead {
				t.Fatalf("onDead calls = %v, want [%v]", deadCalls, tc.wantDead)
			}
			if len(rescueCalls) != len(tc.wantRescue) {
				t.Fatalf("onRescue calls = %v, want %v", rescueCalls, tc.wantRescue)
			}
			for i := range rescueCalls {
				if rescueCalls[i] != tc.wantRescue[i] {
					t.Fatalf("onRescue calls = %v, want %v", rescueCalls, tc.wantRescue)
				}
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
			if len(rescueCalls) != 1 || rescueCalls[0] {
				t.Fatalf("onRescue calls = %v, want [false]", rescueCalls)
			}
		})
	}
}

// PathHealthy 给 h3 救援流上报成功，清掉此前累计的失败。
func TestReportPathEventHealthyClearsH3Failures(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	secondary := &fakeTransport{stream: &fakeStream{}}
	tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
	t.Cleanup(func() { _ = tr.Close() })
	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err == nil {
		t.Fatal("expected the h2 open error")
	}
	tr.h3Failures.Store(1)
	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("rescue Open: %v", err)
	}
	stream.ReportPathEvent(transport.PathHealthy)
	if got := tr.h3Failures.Load(); got != 0 {
		t.Fatalf("h3Failures after PathHealthy = %d, want 0", got)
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
			if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err == nil {
				t.Fatal("expected the h2 open error")
			}
			stream, err := tr.Open(context.Background(), transport.OpenRequest{})
			if err != nil {
				t.Fatalf("rescue Open: %v", err)
			}
			stream.ReportPathEvent(tc.event)
			if got := tr.h3Failures.Load(); got != 1 {
				t.Fatalf("h3Failures after %v = %d, want 1", tc.event, got)
			}
			stream.ReportPathEvent(tc.event)
			stream.ReportPathEvent(transport.PathHealthy)
			if got := tr.h3Failures.Load(); got != 1 {
				t.Fatalf("h3 negative feedback must be one-shot: h3Failures = %d, want 1", got)
			}
			if tr.h3CoolingDown() {
				t.Fatal("one negative result must not arm the h3 rescue cooldown")
			}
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

	if tr.Stats().H3Congestion != nil {
		t.Fatal("h3 must not be reported before it is built")
	}

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !proxyInvalidateConn(stream) {
		t.Fatal("proxy invalidate should succeed")
	}
	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err != nil {
		t.Fatalf("second Open: %v", err)
	}

	cs := tr.Stats().H3Congestion
	if cs == nil {
		t.Fatal("h3 congestion snapshot must survive the failover aggregation")
	}
	if cs.Active != "brutal" {
		t.Fatalf("active = %q, want brutal", cs.Active)
	}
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

	if got := tr.Stats().H3ConnsStatus; got != "" {
		t.Fatalf("h3 slot status before the pool is built = %q, want empty", got)
	}
	if _, err := tr.secondaryTransport(); err != nil {
		t.Fatalf("build secondary: %v", err)
	}
	got := tr.Stats()
	if got.H3ConnsStatus != status {
		t.Fatalf("h3 slot status = %q, want %q", got.H3ConnsStatus, status)
	}
	if got.PriorityConnsStatus != "[0:1:active]" {
		t.Fatalf("primary slot status = %q, must stay the h2 pool's", got.PriorityConnsStatus)
	}
}

// 开流阶段失败同样说明 h2 不可用：本次如实报错，下一次直接走 h3。
func TestPrimaryOpenErrorSwitchesNextRequest(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)

	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err == nil {
		t.Fatal("the first request must surface the h2 error")
	}
	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err != nil {
		t.Fatalf("second Open: %v", err)
	}
	if secondary.opened.Load() != 1 {
		t.Fatalf("h3 opened %d times, want 1", secondary.opened.Load())
	}
}

// 服务端明确拒绝（口令/端点错）不是传输层失败：它会由代理层分类，绝不能切换协议。
func TestRejectionDoesNotSwitch(t *testing.T) {
	rejected := &transport.HandshakeRejectedError{StatusCode: 404, Status: "404 Not Found"}
	primary := &fakeTransport{stream: &fakeStream{awaitErr: rejected}}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := stream.AwaitResponse(context.Background()); err == nil {
		t.Fatal("the rejection must be returned unchanged")
	}
	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err != nil {
		t.Fatalf("second Open: %v", err)
	}
	if secondary.opened.Load() != 0 {
		t.Fatal("a rejected handshake must not switch to h3")
	}
}

// h3 也失败时记负缓存：后续请求不再尝试 h3。
func TestH3FailureIsCached(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	secondary := &fakeTransport{openErr: errors.New("udp blocked")}
	tr := newTestTransport(primary, secondary, nil)

	for range 3 {
		if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err == nil {
			t.Fatal("expected an error when both transports fail")
		}
	}
	if got := secondary.opened.Load(); got != 1 {
		t.Fatalf("h3 opened %d times, want 1 (negative cache)", got)
	}
}

// 包装流必须把 BootstrapSent 转发下去：路径 RTT 采样依赖它。
func TestBootstrapSentIsForwarded(t *testing.T) {
	inner := &fakeStream{}
	tr := newTestTransport(&fakeTransport{stream: inner}, &fakeTransport{}, nil)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	stream.MarkBootstrapSent()
	if inner.bootstrapped.Load() != 1 {
		t.Fatalf("inner MarkBootstrapSent called %d times, want 1", inner.bootstrapped.Load())
	}
}

// h2 恢复后要能切回：退避探测成功即清掉判死状态，下一次 Open 重新走 h2。
func TestRecoverySwitchesBack(t *testing.T) {
	primary := &fakeTransport{}
	tr := newTestTransport(primary, &fakeTransport{}, []time.Duration{10 * time.Millisecond, 10 * time.Millisecond})
	tr.cfg.ProbeEndpoint = "/v3/probe"
	tr.cfg.ProbeToken = "token"

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !proxyInvalidateConn(stream) {
		t.Fatal("proxy invalidate should succeed")
	}
	if !tr.h2Down.Load() {
		t.Fatal("h2 must be marked down after PathDead")
	}

	deadline := time.Now().Add(3 * time.Second)
	for tr.h2Down.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if tr.h2Down.Load() {
		t.Fatal("h2 was never marked recovered")
	}

	before := primary.opened.Load()
	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err != nil {
		t.Fatalf("Open after recovery: %v", err)
	}
	if primary.opened.Load() != before+1 {
		t.Fatal("requests must go back to h2 after recovery")
	}
}

// 写 bootstrap 记录失败（h2 拨号被阻断时就是这样）必须让代理层换流重试，且重试落到 h3：
// 这是 auto 模式真正救回请求的路径。
func TestPrimaryWriteFailureRetriesOnH3(t *testing.T) {
	dead := &fakeStream{writeErr: errors.New("dial tcp: i/o timeout")}
	primary := &fakeTransport{stream: dead}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	_, writeErr := stream.Write([]byte("bootstrap"))
	if !errors.Is(writeErr, io.ErrClosedPipe) {
		t.Fatalf("write error = %v, want it to wrap io.ErrClosedPipe so the proxy retries", writeErr)
	}
	if !tr.h2Down.Load() {
		t.Fatal("a failed bootstrap write must mark h2 down")
	}
	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err != nil {
		t.Fatalf("retry Open: %v", err)
	}
	if secondary.opened.Load() != 1 {
		t.Fatalf("h3 opened %d times, want 1", secondary.opened.Load())
	}
}

// bootstrap 之后的写失败是流级收尾（目标先关、服务端 handler 返回），不能判死整条传输，
// 更不能伪装成 io.ErrClosedPipe——那会让代理层把它当常规错误吞掉。
func TestLateWriteDoesNotJudgeH2(t *testing.T) {
	inner := &fakeStream{writeErr: errors.New("connection reset by peer")}
	primary := &fakeTransport{stream: inner}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	stream.MarkBootstrapSent()

	_, writeErr := stream.Write([]byte("late"))
	if errors.Is(writeErr, io.ErrClosedPipe) {
		t.Fatal("a post-bootstrap write error must keep its original type")
	}
	if tr.h2Down.Load() {
		t.Fatal("a post-bootstrap write failure must not mark h2 down")
	}
	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err != nil {
		t.Fatalf("second Open: %v", err)
	}
	if secondary.opened.Load() != 0 {
		t.Fatal("the next request must still use h2")
	}
}

// h3 的连接换代由连接池自己重拨：单条 QUIC 连接死掉不能被记成"服务端不支持 h3"。
func TestH3StreamDeathDoesNotDisableH3(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	h3Stream := &fakeStream{}
	secondary := &fakeTransport{stream: h3Stream}
	tr := newTestTransport(primary, secondary, nil)

	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err == nil {
		t.Fatal("the first request must surface the h2 error")
	}
	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("rescue Open: %v", err)
	}
	if !proxyInvalidateConn(stream) {
		t.Fatal("proxy invalidate should succeed")
	}

	if tr.h3Unsupported.Load() {
		t.Fatal("a dead QUIC connection must not disable h3 for the process")
	}
	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err != nil {
		t.Fatalf("second Open: %v", err)
	}
	if secondary.opened.Load() != 2 {
		t.Fatalf("h3 opened %d times, want 2", secondary.opened.Load())
	}
}

// h3 流不带 onDead（连接换代由池重拨）：兄弟流判死让整代作废后，其余流读到的
// ErrConnRetired 必须只是错误，不能让客户端 panic。
func TestH3RetiredReadDoesNotPanic(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	retired := &fakeStream{readErr: transport.ErrConnRetired}
	secondary := &fakeTransport{stream: retired}
	tr := newTestTransport(primary, secondary, nil)

	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err == nil {
		t.Fatal("the first request must surface the h2 error")
	}
	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("rescue Open: %v", err)
	}
	if _, readErr := stream.Read(make([]byte, 4)); !errors.Is(readErr, transport.ErrConnRetired) {
		t.Fatalf("read error = %v, want ErrConnRetired to pass through", readErr)
	}
	if tr.h3Unsupported.Load() {
		t.Fatal("a retired QUIC generation must not disable h3")
	}
}

// 恢复探测必须在 Close 时退出：h2 判死期间关闭客户端，不能让 goroutine 一直对已关闭的
// 传输重试（默认退避最长 5 分钟，等于永久泄漏）。
func TestRecoveryStopsOnClose(t *testing.T) {
	primary := &fakeTransport{}
	tr := newTestTransport(primary, &fakeTransport{}, []time.Duration{10 * time.Millisecond})
	tr.cfg.ProbeEndpoint = "/v3/probe"
	tr.cfg.ProbeToken = "token"

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !proxyInvalidateConn(stream) {
		t.Fatal("proxy invalidate should succeed")
	}

	// 先确认探测确实在跑，否则"Close 后不再增加"没有意义。
	deadline := time.Now().Add(2 * time.Second)
	for primary.opened.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if primary.opened.Load() < 2 {
		t.Fatal("recovery probing never started")
	}

	if err := tr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	after := primary.opened.Load()
	time.Sleep(120 * time.Millisecond)
	if got := primary.opened.Load(); got != after {
		t.Fatalf("recovery kept probing after Close: %d -> %d", after, got)
	}
}
