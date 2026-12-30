package failover

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/diag"
	"github.com/stretchr/testify/require"
)

func confirmedConnectionFailure(cause error) error {
	return fmt.Errorf("%w: %w", transport.ErrPathUnavailable, &transport.ConnectionFailureError{Cause: cause})
}

// fakeStream 是底层 Attempt 的假实现：失效信号、等待响应与治理结果可注入，便于验证降级判定。
type fakeStream struct {
	writeErr      error
	rawWriteErr   bool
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
	draining      bool
}

func (s *fakeStream) Read([]byte) (int, error) {
	if s.readErr != nil {
		return 0, s.readErr
	}
	return 0, io.EOF
}
func (s *fakeStream) Write(p []byte) (int, error) {
	if s.writeErr != nil {
		if s.rawWriteErr {
			return 0, s.writeErr
		}
		return 0, fmt.Errorf("%w: %w", transport.ErrPathUnavailable, s.writeErr)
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

func (s *fakeStream) Abort(d transport.AbortDisposition) bool {
	switch d {
	case transport.AbortDead:
		s.invalidated.Add(1)
		if s.invalidateSet {
			return s.invalidateOK
		}
		return true
	case transport.AbortUnresponsive:
		s.retired.Add(1)
		if s.retireSet {
			return s.retireOK
		}
		return true
	}
	return false
}
func (s *fakeStream) ConnAlive(context.Context) (bool, bool) {
	if s.aliveSet {
		return s.alive, s.aliveKnown
	}
	return true, true
}
func (s *fakeStream) MarkBootstrapSent() { s.bootstrapped.Add(1) }
func (s *fakeStream) Draining() bool     { return s.draining }

type notifyingFakeStream struct {
	*fakeStream
	mu            sync.Mutex
	observers     map[*fakeFailureObserver]struct{}
	closed        bool
	retainOnClose bool
}

type fakeFailureObserver struct {
	fn func(error)
}

func (s *notifyingFakeStream) OnConnectionFailure(fn func(error)) (stop func()) {
	if fn == nil {
		return func() {}
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return func() {}
	}
	observer := &fakeFailureObserver{fn: fn}
	if s.observers == nil {
		s.observers = make(map[*fakeFailureObserver]struct{})
	}
	s.observers[observer] = struct{}{}
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		delete(s.observers, observer)
		s.mu.Unlock()
	}
}

func (s *notifyingFakeStream) fail(err error) {
	s.mu.Lock()
	observers := make([]*fakeFailureObserver, 0, len(s.observers))
	for observer := range s.observers {
		observers = append(observers, observer)
	}
	s.mu.Unlock()
	for _, observer := range observers {
		observer.fn(err)
	}
}

func (s *notifyingFakeStream) Close() error {
	s.mu.Lock()
	s.closed = true
	if !s.retainOnClose {
		s.observers = nil
	}
	s.mu.Unlock()
	return nil
}

type notifyingPrimaryTransport struct {
	*fakeTransport
	stream *notifyingFakeStream
}

func (t *notifyingPrimaryTransport) Open(context.Context, transport.OpenRequest) (transport.Attempt, error) {
	t.opened.Add(1)
	return t.stream, nil
}

type fakeTransport struct {
	openErr     error
	rawOpenErr  bool
	stream      *fakeStream
	opened      atomic.Int32
	closed      atomic.Int32
	idleClosed  atomic.Int32
	onCloseIdle func()
	stats       transport.TransportStats
	openStarted chan struct{}
	openRelease chan struct{}
}

func (f *fakeTransport) Open(context.Context, transport.OpenRequest) (transport.Attempt, error) {
	if f.openStarted != nil {
		close(f.openStarted)
		<-f.openRelease
	}
	f.opened.Add(1)
	if f.openErr != nil {
		if f.rawOpenErr {
			return nil, f.openErr
		}
		return nil, fmt.Errorf("%w: %w", transport.ErrPathUnavailable, f.openErr)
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

func TestCloseWaitsForAdmittedOpen(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	primary := &fakeTransport{openStarted: started, openRelease: release}
	tr := newTestTransport(primary, &fakeTransport{}, nil)

	openDone := make(chan error, 1)
	go func() {
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		openDone <- err
	}()
	<-started

	closeDone := make(chan error, 1)
	go func() { closeDone <- tr.Close() }()
	require.Eventually(t, tr.closing, time.Second, time.Millisecond, "Close must close admission first")
	require.Zero(t, primary.closed.Load(), "Close returned to the underlying transport while an admitted Open was running")
	select {
	case err := <-closeDone:
		require.FailNow(t, "Close returned before admitted Open finished", "err=%v", err)
	default:
	}

	close(release)
	require.NoError(t, <-openDone)
	require.NoError(t, <-closeDone)
	require.EqualValues(t, 1, primary.closed.Load())

	_, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.ErrorIs(t, err, errClosed)
	require.EqualValues(t, 1, primary.opened.Load(), "an Open after Close must not call the underlying transport")
}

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

// abortDead/abortUnresponsive 模拟会话层：底层治理与路径结论由 Abort 一次完成。
func abortDead(attempt transport.Attempt) bool { return attempt.Abort(transport.AbortDead) }

func abortUnresponsive(attempt transport.Attempt) bool {
	return attempt.Abort(transport.AbortUnresponsive)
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
	require.True(t, abortDead(stream), "proxy invalidate should succeed")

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
	require.True(t, abortUnresponsive(stream), "proxy retire should succeed")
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
	require.False(t, abortUnresponsive(opened), "proxy retire = true, want false")
	require.False(t, tr.ctl.stateSnapshot().h2Down, "a no-op RetireConn must not mark h2 down")
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "second Open")
	}
	require.EqualValues(t, 2, primary.opened.Load(), "h2 opens = %d, want 2 (must stay on h2)", primary.opened.Load())
}

// Abort 的映射：已处理时软退役携带 errRetiredForRetry、硬失效携带 errInvalidated，并各报一次
// 负面结果；底层报告未处理时不上报任何路径结论且返回 false。
func TestAbortMapping(t *testing.T) {
	tests := []struct {
		name        string
		disposition transport.AbortDisposition
		handled     bool
		wantDead    error
		wantRescue  []bool
	}{
		{name: "unresponsive", disposition: transport.AbortUnresponsive, handled: true, wantDead: errRetiredForRetry, wantRescue: []bool{false}},
		{name: "dead", disposition: transport.AbortDead, handled: true, wantDead: errInvalidated, wantRescue: []bool{false}},
		{name: "unhandled", disposition: transport.AbortDead, handled: false},
		{name: "unrecognized", disposition: transport.AbortDisposition(99), handled: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var deadCalls []error
			var rescueCalls []bool
			inner := &fakeStream{
				invalidateSet: true, invalidateOK: tc.handled,
				retireSet: true, retireOK: tc.handled,
			}
			stream := &watchAttempt{
				Attempt:  inner,
				onDead:   func(err error) { deadCalls = append(deadCalls, err) },
				onRescue: func(ok bool) { rescueCalls = append(rescueCalls, ok) },
			}
			require.Equal(t, tc.handled, stream.Abort(tc.disposition), "Abort handled = %v, want %v", !tc.handled, tc.handled)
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

// Abort 返回 false 表示没有可用的治理结论：会话层随后只为收尾等待 AwaitResponse，
// 迟到的响应或判活结果不能再上报升级/救援反馈。
func TestAbortUnhandledSuppressesLateFeedback(t *testing.T) {
	var rescueCalls []bool
	stream := &watchAttempt{
		Attempt:  &fakeStream{retireSet: true, retireOK: false},
		onRescue: func(ok bool) { rescueCalls = append(rescueCalls, ok) },
	}
	require.False(t, stream.Abort(transport.AbortUnresponsive), "Abort handled = true, want false")
	require.NoError(t, stream.AwaitResponse(context.Background()), "late healthy AwaitResponse")
	alive, known := stream.ConnAlive(context.Background())
	require.True(t, alive && known, "ConnAlive = (%v, %v), want the fake's known alive result", alive, known)
	require.Empty(t, rescueCalls, "onRescue calls = %v, want none after Abort returned false", rescueCalls)
}

// h3 流没有 onDead：AbortUnresponsive/AbortDead 不得对 nil 回调求值，仍消费一次救援负反馈。
func TestAbortWithoutOnDeadIsSafe(t *testing.T) {
	for _, tc := range []struct {
		name        string
		disposition transport.AbortDisposition
	}{
		{name: "unresponsive", disposition: transport.AbortUnresponsive},
		{name: "dead", disposition: transport.AbortDead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rescueCalls []bool
			stream := &watchAttempt{
				Attempt:  &fakeStream{},
				onRescue: func(ok bool) { rescueCalls = append(rescueCalls, ok) },
			}
			require.True(t, stream.Abort(tc.disposition), "Abort handled = false, want true")
			require.False(t, len(rescueCalls) != 1 || rescueCalls[0], "onRescue calls = %v, want [false]", rescueCalls)
		})
	}
}

// 健康响应给 h3 救援流上报成功，清掉此前累计的失败。
func TestAwaitResponseHealthyClearsH3Failures(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	secondary := &fakeTransport{stream: &fakeStream{}}
	tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
	t.Cleanup(func() { _ = tr.Close() })
	tr.ctl.updateState(func(s *state) { s.h3Failures = 1 })
	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "rescue Open")
	require.NoError(t, stream.AwaitResponse(context.Background()), "healthy AwaitResponse")
	{
		got := tr.ctl.stateSnapshot().h3Failures
		require.Equal(t, 0, got, "h3Failures after a healthy response = %d, want 0", got)
	}
}

// AbortUnresponsive/AbortDead 都会给 h3 救援流记一次负面结果，且同一条尝试只消费首个结论。
func TestAbortNegativeIsOneShotPerAttempt(t *testing.T) {
	for _, tc := range []struct {
		name        string
		disposition transport.AbortDisposition
	}{
		{name: "unresponsive", disposition: transport.AbortUnresponsive},
		{name: "dead", disposition: transport.AbortDead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primary := &fakeTransport{openErr: errors.New("tcp blocked")}
			secondary := &fakeTransport{stream: &fakeStream{}}
			tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
			t.Cleanup(func() { _ = tr.Close() })
			stream, err := tr.Open(context.Background(), transport.OpenRequest{})
			require.NoError(t, err, "rescue Open")
			require.True(t, stream.Abort(tc.disposition), "Abort handled = false, want true")
			{
				got := tr.ctl.stateSnapshot().h3Failures
				require.Equal(t, 1, got, "h3Failures after %v = %d, want 1", tc.disposition, got)
			}
			require.True(t, stream.Abort(tc.disposition), "repeated Abort on the same attempt must still report handled")
			require.NoError(t, stream.AwaitResponse(context.Background()), "late healthy AwaitResponse")
			{
				got := tr.ctl.stateSnapshot().h3Failures
				require.Equal(t, 1, got, "h3 negative feedback must be one-shot per attempt: h3Failures = %d, want 1", got)
			}
			require.False(t, tr.ctl.h3CoolingDown(), "one negative result must not arm the h3 rescue cooldown")
		})
	}
}

// 跨流重复 Abort：另一条流已治理过同一代时底层仍返回已处理（true），会话层因此不走全局
// CloseIdle 兜底；h2 的路由代迁移只推进一次。
func TestRepeatedAbortAcrossH2StreamsAdvancesGenerationOnce(t *testing.T) {
	primary := &fakeTransport{}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)
	t.Cleanup(func() { _ = tr.Close() })

	first, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "first Open")
	second, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "second Open")

	genBefore := tr.ctl.stateSnapshot().h2DownGen
	require.True(t, first.Abort(transport.AbortDead), "first Abort handled = false, want true")
	require.True(t, tr.ctl.stateSnapshot().h2Down, "first handled Abort must mark h2 down")
	require.True(t, second.Abort(transport.AbortDead), "second Abort on the same generation must also report handled")
	require.Equal(t, genBefore+1, tr.ctl.stateSnapshot().h2DownGen, "h2DownGen = %d, want %d (repeated Aborts advance the generation once)", tr.ctl.stateSnapshot().h2DownGen, genBefore+1)
	require.EqualValues(t, 0, primary.idleClosed.Load(), "handled Aborts must not trigger a global CloseIdle fallback")
}

// 跨流重复 Abort 不能丢掉每条尝试自己的 h3 首结果：两条救援尝试各自计入一次失败。
func TestRepeatedAbortAcrossH3AttemptsKeepsEachAttemptFirstResult(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	secondary := &fakeTransport{stream: &fakeStream{}}
	tr := newTestTransport(primary, secondary, nil)
	t.Cleanup(func() { _ = tr.Close() })

	first, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "first rescue Open")
	second, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "second rescue Open")

	require.True(t, first.Abort(transport.AbortDead), "first Abort handled = false, want true")
	require.True(t, second.Abort(transport.AbortDead), "second Abort handled = false, want true")
	// 阈值是 2：两次失败都被计入才会进入冷却（只计一次时 h3Failures 停在 1 且不冷却）。
	require.True(t, tr.ctl.h3CoolingDown(), "both attempts' first results must count: reaching the rescue fail threshold arms the cooldown")
	require.EqualValues(t, 0, secondary.idleClosed.Load(), "handled Aborts must not trigger a global CloseIdle fallback")
}

// h2 首响应成功之后连接后来失效（显式连接故障或 Abort 已处理）仍要报告有效失效，
// 不受 h3 那种尝试级 one-shot 的限制。
func TestH2EffectiveFailureAfterHealthyResponseStillReports(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail func(stream transport.Attempt)
	}{
		{
			name: "err conn retired read",
			fail: func(stream transport.Attempt) {
				_, _ = stream.Read(make([]byte, 4))
			},
		},
		{
			name: "abort dead",
			fail: func(stream transport.Attempt) {
				require.True(t, stream.Abort(transport.AbortDead), "Abort handled = false, want true")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inner := &fakeStream{readErr: confirmedConnectionFailure(errors.New("connection closed"))}
			tr := newTestTransport(&fakeTransport{stream: inner}, &fakeTransport{}, nil)
			t.Cleanup(func() { _ = tr.Close() })

			stream, err := tr.Open(context.Background(), transport.OpenRequest{})
			require.NoError(t, err, "Open")
			require.NoError(t, stream.AwaitResponse(context.Background()), "healthy first response")
			require.False(t, tr.ctl.stateSnapshot().h2Down, "a healthy first response must not mark h2 down")
			tc.fail(stream)
			require.True(t, tr.ctl.stateSnapshot().h2Down, "an effective failure after the first response must still mark h2 down")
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
	require.True(t, abortDead(stream), "proxy invalidate should succeed")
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
	const targets = "[1:example.com:443]"
	const h2Targets = "[priority:0:example.org:443]"
	primary := &fakeTransport{stats: transport.TransportStats{
		PriorityConnsStatus: "[0:1:active]",
		H2ExpiringTargets:   h2Targets,
	}}
	secondary := &fakeTransport{stats: transport.TransportStats{
		H3Conns:           2,
		H3ConnsStatus:     status,
		H3ExpiringTargets: targets,
	}}
	tr := newTestTransport(primary, secondary, nil)

	{
		got := tr.Stats().H3ConnsStatus
		require.Empty(t, got, "h3 slot status before the pool is built = %q, want empty", got)
		require.Empty(t, tr.Stats().H3ExpiringTargets, "h3 expiring targets before the pool is built must be empty")
		require.Equal(t, h2Targets, tr.Stats().H2ExpiringTargets, "primary h2 expiring targets must not depend on the h3 pool")
	}
	{
		_, err := tr.secondaryTransport()
		require.NoError(t, err, "build secondary")
	}
	got := tr.Stats()
	require.Equal(t, status, got.H3ConnsStatus, "h3 slot status = %q, want %q", got.H3ConnsStatus, status)
	require.Equal(t, targets, got.H3ExpiringTargets, "h3 expiring targets must survive the failover aggregation")
	require.Equal(t, h2Targets, got.H2ExpiringTargets, "h2 expiring targets must stay the primary's after aggregation")
	require.Equal(t, "[0:1:active]", got.PriorityConnsStatus, "primary slot status = %q, must stay the h2 pool's", got.PriorityConnsStatus)
}

// 开流阶段探针已确认 h2 不可用时，当前请求尚未写出 bootstrap，直接改走 h3 救援。
func TestPrimaryOpenErrorFallsBackToSecondaryInSameRequest(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)

	{
		stream, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "the first request must fall back to h3 in the same Open")
		require.NotNil(t, stream)
		_ = stream.Close()
	}
	{
		stream, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "second Open")
		_ = stream.Close()
	}
	require.EqualValues(t, 2, secondary.opened.Load(), "h3 opened %d times, want 2", secondary.opened.Load())
}

func TestUpgradeFallbackDoesNotRetryH3OnH2PathUnavailable(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	h.secondary.openErr = errors.New("udp blocked")
	h.primary.openErr = errors.New("tcp blocked")

	_, err := h.tr.Open(context.Background(), transport.OpenRequest{})
	require.Error(t, err, "both transports failed")
	require.EqualValues(t, 1, h.secondary.opened.Load(), "h3 must be attempted only once in this request")
	require.True(t, h.tr.ctl.stateSnapshot().h2Down, "the confirmed h2 path failure must be recorded")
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
	secondary := &fakeTransport{openErr: errors.New("udp blocked"), rawOpenErr: true}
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

func TestH3ProbeConfirmedFailureUsesCooldownNotPermanentUnsupported(t *testing.T) {
	primary := &fakeTransport{stream: &fakeStream{}}
	secondary := &fakeTransport{openErr: errors.New("h3 path confirmed down")}
	tr := newTestTransport(primary, secondary, nil)
	t.Cleanup(func() { _ = tr.Close() })

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err)
	require.True(t, abortDead(stream))
	require.Eventually(t, func() bool { return tr.ctl.stateSnapshot().h2Down }, time.Second, time.Millisecond)

	_, err = tr.Open(context.Background(), transport.OpenRequest{})
	require.ErrorIs(t, err, errH2Unavailable)
	require.False(t, tr.ctl.stateSnapshot().h3Unsupported, "a confirmed h3 path outage must remain recoverable")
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

// 包装层必须把排空信号原样转发给中继。
func TestWatchAttemptForwardsDraining(t *testing.T) {
	stream := &watchAttempt{Attempt: &fakeStream{draining: true}}
	require.True(t, stream.Draining(), "Draining = false, want true")
	require.False(t, (&watchAttempt{Attempt: &fakeStream{}}).Draining(), "Draining = true for a healthy slot, want false")
}

// h2 恢复后要能切回：退避探测成功即清掉判死状态，下一次 Open 重新走 h2。
func TestRecoverySwitchesBack(t *testing.T) {
	primary := &fakeTransport{}
	tr := newProbeTestTransport(primary, &fakeTransport{}, []time.Duration{10 * time.Millisecond, 10 * time.Millisecond})

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	require.True(t, abortDead(stream), "proxy invalidate should succeed")
	require.True(t, tr.ctl.stateSnapshot().h2Down, "h2 must be marked down after PathDead")

	require.Eventually(t, func() bool { return !tr.ctl.stateSnapshot().h2Down }, 3*time.Second, 5*time.Millisecond, "h2 was never marked recovered")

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
	require.True(t, tr.ctl.stateSnapshot().h2Down, "a failed bootstrap write must mark h2 down")
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "retry Open")
	}
	require.EqualValues(t, 1, secondary.opened.Load(), "h3 opened %d times, want 1", secondary.opened.Load())
}

// bootstrap 之后的写失败是流级收尾（目标先关、服务端 handler 返回），不能判死整条传输，
// 更不能伪装成 io.ErrClosedPipe——那会让代理层把它当常规错误吞掉。
func TestLateWriteDoesNotJudgeH2(t *testing.T) {
	inner := &fakeStream{writeErr: errors.New("connection reset by peer"), rawWriteErr: true}
	primary := &fakeTransport{stream: inner}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	stream.MarkBootstrapSent()

	_, writeErr := stream.Write([]byte("late"))
	require.NotErrorIs(t, writeErr, io.ErrClosedPipe, "a post-bootstrap write error must keep its original type")
	require.False(t, tr.ctl.stateSnapshot().h2Down, "a post-bootstrap write failure must not mark h2 down")
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "second Open")
	}
	require.EqualValues(t, 0, secondary.opened.Load(), "the next request must still use h2")
}

// h3 的连接换代由 genpool 封存旧代并新建代完成：单条 QUIC 连接死掉不能被记成"服务端不支持 h3"。
func TestH3StreamDeathDoesNotDisableH3(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	h3Stream := &fakeStream{}
	secondary := &fakeTransport{stream: h3Stream}
	tr := newTestTransport(primary, secondary, nil)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "rescue Open")
	require.True(t, abortDead(stream), "proxy invalidate should succeed")

	require.False(t, tr.ctl.stateSnapshot().h3Unsupported, "a dead QUIC connection must not disable h3 for the process")
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "second Open")
	}
	require.EqualValues(t, 2, secondary.opened.Load(), "h3 opened %d times, want 2", secondary.opened.Load())
}

// h3 流不带 onDead（连接换代由 genpool 管理）：兄弟流判死让整代作废后，其余流读到的
// 显式连接故障必须只是错误，不能让客户端 panic。
func TestH3RetiredReadDoesNotPanic(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	retired := &fakeStream{readErr: confirmedConnectionFailure(errors.New("connection closed"))}
	secondary := &fakeTransport{stream: retired}
	tr := newTestTransport(primary, secondary, nil)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "rescue Open")
	{
		_, readErr := stream.Read(make([]byte, 4))
		require.True(t, transport.IsConnectionFailure(readErr), "read error = %v, want explicit connection failure", readErr)
	}
	require.False(t, tr.ctl.stateSnapshot().h3Unsupported, "a retired QUIC generation must not disable h3")
}

// 恢复探测必须在 Close 时退出：h2 判死期间关闭客户端，不能让 goroutine 一直对已关闭的
// 传输重试（默认退避最长 5 分钟，等于永久泄漏）。
func TestRecoveryStopsOnClose(t *testing.T) {
	primary := &fakeTransport{}
	tr := newProbeTestTransport(primary, &fakeTransport{}, []time.Duration{10 * time.Millisecond})

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	require.True(t, abortDead(stream), "proxy invalidate should succeed")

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

// 连接所有者可以在流没有返回新错误的情况下通知故障；Close 之后不得再消费该通知。
func TestWatchAttemptReceivesConnectionFailureWithoutDataError(t *testing.T) {
	dead := make(chan error, 2)
	inner := &notifyingFakeStream{fakeStream: &fakeStream{}}
	attempt := &watchAttempt{
		Attempt: inner,
		onDead:  func(err error) { dead <- err },
	}
	attempt.startConnectionFailureWatch()

	cause := confirmedConnectionFailure(errors.New("connection lost"))
	inner.fail(cause)
	select {
	case got := <-dead:
		require.ErrorIs(t, got, cause)
	case <-time.After(time.Second):
		require.FailNow(t, "connection-owner failure was not reported")
	}

	require.NoError(t, attempt.Close())
	inner.fail(confirmedConnectionFailure(errors.New("late failure")))
	select {
	case got := <-dead:
		require.FailNowf(t, "reported after Close", "got %v", got)
	case <-time.After(20 * time.Millisecond):
	}
}

func TestTransportOpenWiresConnectionFailureEvents(t *testing.T) {
	notify := &notifyingFakeStream{fakeStream: &fakeStream{}}
	primary := &notifyingPrimaryTransport{fakeTransport: &fakeTransport{}, stream: notify}
	tr := newTransport(Config{
		Primary: primary,
		BuildSecondary: func() (transport.Transport, error) {
			return nil, errors.New("no h3")
		},
	}, time.Hour)
	t.Cleanup(func() { _ = tr.Close() })

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	t.Cleanup(func() { _ = stream.Close() })
	notify.fail(confirmedConnectionFailure(errors.New("connection lost")))
	require.Eventually(t, func() bool { return tr.ctl.stateSnapshot().h2Down }, 500*time.Millisecond, time.Millisecond,
		"a connection-owner failure must reach the h2 controller")
}

// 流可以因普通错误先被调用方关闭；连接所有者随后才完成取证时，失败源仍会给出终态，
// watchAttempt 不能在 Close 时提前卸载监听。
func TestWatchAttemptKeepsRetainedFailureSourceAfterClose(t *testing.T) {
	dead := make(chan error, 1)
	inner := &notifyingFakeStream{fakeStream: &fakeStream{}, retainOnClose: true}
	attempt := &watchAttempt{Attempt: inner, onDead: func(err error) { dead <- err }}
	attempt.startConnectionFailureWatch()
	require.NoError(t, attempt.Close(), "caller Close after an ambiguous stream error")

	cause := confirmedConnectionFailure(errors.New("late protocol failure"))
	inner.fail(cause)
	select {
	case got := <-dead:
		require.ErrorIs(t, got, cause)
	case <-time.After(time.Second):
		require.FailNow(t, "retained connection failure was not reported after Close")
	}
}

func TestRawConnectionErrorsWaitForPathConfirmation(t *testing.T) {
	t.Run("open", func(t *testing.T) {
		primary := &fakeTransport{openErr: errors.New("connection reset"), rawOpenErr: true}
		secondary := &fakeTransport{}
		tr := newTestTransport(primary, secondary, nil)
		t.Cleanup(func() { _ = tr.Close() })

		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.Error(t, err)
		require.False(t, tr.ctl.stateSnapshot().h2Down, "a raw Open error is only a path suspicion")
		_, err = tr.Open(context.Background(), transport.OpenRequest{})
		require.Error(t, err)
		require.EqualValues(t, 0, secondary.opened.Load())
	})
	t.Run("bootstrap write", func(t *testing.T) {
		primary := &fakeTransport{stream: &fakeStream{
			writeErr: errors.New("connection reset"), rawWriteErr: true,
		}}
		secondary := &fakeTransport{}
		tr := newTestTransport(primary, secondary, nil)
		t.Cleanup(func() { _ = tr.Close() })

		stream, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err)
		_, err = stream.Write([]byte("bootstrap"))
		require.ErrorIs(t, err, io.ErrClosedPipe)
		require.False(t, tr.ctl.stateSnapshot().h2Down, "a raw connection error must wait for the probe")
		_, err = tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err)
		require.EqualValues(t, 0, secondary.opened.Load())
	})
}
