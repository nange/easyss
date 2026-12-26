package session

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errLocalSendFault = errors.New(windowsSendBufferErr)

func newSendFaultTestOpener(tr transport.Transport, backoff time.Duration) *Opener {
	return newSendFaultTestOpenerWith(tr, backoff, backoff)
}

func newSendFaultTestOpenerWith(tr transport.Transport, base, max time.Duration) *Opener {
	o := newTestOpener(tr)
	o.sendFault = &sendFaultBreaker{base: base, max: max}
	return o
}

func failingBootstrapAttempt() *mockAttempt {
	return &mockAttempt{writeErr: errLocalSendFault}
}

// 本机发不出去时只软退役并退避：换连接重试、旧连接不关，也不再整池 CloseIdle，
// 重拨排在熔断窗之后。
func TestOpen_LocalSendFaultRetiresAndBacksOff(t *testing.T) {
	first := failingBootstrapAttempt()
	tr := &mockTransport{attempts: []transport.Attempt{first, &mockAttempt{}}}
	o := newSendFaultTestOpener(tr, 20*time.Millisecond)

	start := time.Now()
	bs, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.NoError(t, err, "expected success after the fault window, got")
	defer bs.Stream.Close() //nolint:errcheck

	{
		elapsed := time.Since(start)
		assert.GreaterOrEqual(t, elapsed, 15*time.Millisecond, "retried after %v, want the fault window to be waited out", elapsed)
	}
	{
		got := tr.openCalls()
		assert.Equal(t, 2, got, "Open calls = %d, want 2", got)
	}
	{
		got := tr.closeIdleCalls()
		assert.Equal(t, 0, got, "CloseIdle calls = %d, want 0 (per-generation retire is enough)", got)
	}
	{
		_, _, invalidates, closes := first.counters()
		assert.False(t, invalidates != 0 || closes != 1, "first attempt: invalidates=%d closes=%d, want 0/1 (local send exhaustion is not a confirmed dead connection)", invalidates, closes)
	}
	{
		got := first.retireCount()
		assert.Equal(t, 1, got, "first attempt retires = %d, want 1", got)
	}
	assertAborts(t, first, 1, 0)
}

// 调用方已取消时，即使写错误是本机发送资源错误，也只能关闭本流：不 Abort、不 CloseIdle、
// 不重试，也不 arm 发送故障退避。
func TestOpen_LocalSendFaultWithCanceledContextDoesNotGovern(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	first := &mockAttempt{writeErr: errLocalSendFault, writeHook: cancel}
	tr := &mockTransport{attempts: []transport.Attempt{first, &mockAttempt{}}}
	o := newSendFaultTestOpener(tr, 5*time.Millisecond)

	_, err := o.Open(ctx, testTCPRequest("example.com:443"))
	require.ErrorIs(t, err, errLocalSendFault, "error = %v, want the local send failure", err)
	assert.Equal(t, 1, tr.openCalls(), "Open calls = %d, want 1 (a canceled caller must not retry)", tr.openCalls())
	assert.Equal(t, 0, tr.closeIdleCalls(), "CloseIdle calls = %d, want 0 after cancellation", tr.closeIdleCalls())
	{
		got := first.abortTotal()
		assert.Equal(t, 0, got, "Abort calls = %d, want 0 after cancellation", got)
	}
	{
		_, _, invalidates, closes := first.counters()
		assert.False(t, invalidates != 0 || closes != 1, "first attempt: invalidates=%d closes=%d, want 0/1", invalidates, closes)
	}
	o.sendFault.mu.Lock()
	armed := !o.sendFault.until.IsZero() || o.sendFault.tier != 0 || o.sendFault.burst != 0
	o.sendFault.mu.Unlock()
	assert.False(t, armed, "local send fault breaker must not be armed after caller cancellation")
}

// 没有实际治理到连接时退回全量换代：否则这次重拨会拿回同一条死连接。
func TestOpen_LocalSendFaultFallsBackToCutover(t *testing.T) {
	first := &mockAttempt{writeErr: errLocalSendFault, retireFails: true}
	tr := &mockTransport{attempts: []transport.Attempt{first, &mockAttempt{}}}
	o := newSendFaultTestOpener(tr, 5*time.Millisecond)

	bs, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.NoError(t, err, "expected success after retry, got")
	defer bs.Stream.Close() //nolint:errcheck

	{
		got := tr.cutoverCalls()
		assert.Equal(t, 1, got, "Cutover calls = %d, want 1 (fallback when abort reports unhandled)", got)
	}
}

// 按代退役返回 false（连接已换代或没有对象）时，同样必须走全量换代兜底。
func TestOpen_RetireNoOpFallsBackToCutover(t *testing.T) {
	first := failingBootstrapAttempt()
	first.retireFails = true
	tr := &mockTransport{attempts: []transport.Attempt{first, &mockAttempt{}}}
	o := newSendFaultTestOpener(tr, 5*time.Millisecond)

	bs, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.NoError(t, err, "expected success after retry, got")
	defer bs.Stream.Close() //nolint:errcheck

	{
		got := tr.cutoverCalls()
		require.Equal(t, 1, got, "Cutover calls = %d, want 1 when Abort reports unhandled", got)
	}
	{
		_, _, invalidates, closes := first.counters()
		require.False(t, invalidates != 0 || closes != 1, "first attempt: invalidates=%d closes=%d, want 0/1", invalidates, closes)
	}
	{
		got := first.retireCount()
		require.Equal(t, 1, got, "first attempt retires = %d, want 1", got)
	}
	// 会话层仍调用了一次软退役，只是底层报告未处理（因此没有路径结论、走了 CloseIdle 兜底）。
	assertAborts(t, first, 1, 0)
}

// 堵点在本机时第三次拨号不会更好：一次重试后就放弃，别把重试预算烧成 socket 风暴。
func TestOpen_LocalSendFaultStopsAfterOneRetry(t *testing.T) {
	tr := &mockTransport{attempts: []transport.Attempt{
		failingBootstrapAttempt(),
		failingBootstrapAttempt(),
		failingBootstrapAttempt(),
	}}
	o := newSendFaultTestOpener(tr, 5*time.Millisecond)

	_, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.Error(t, err, "expected an error, got nil")
	require.ErrorContains(t, err, "write handshake", "error = %v, want it to wrap the write failure", err)
	{
		got := tr.openCalls()
		assert.Equal(t, 1+sendFaultRetries, got, "Open calls = %d, want %d (one retry, not the full budget)", got, 1+sendFaultRetries)
	}
	{
		got := tr.closeIdleCalls()
		assert.Equal(t, 0, got, "CloseIdle calls = %d, want 0", got)
	}
}

// 熔断窗是跨流共享的：抖动期间新到的流也要等，而不是立刻再拨一条。
func TestOpen_WaitsOutSharedFaultWindow(t *testing.T) {
	tr := &mockTransport{attempts: []transport.Attempt{&mockAttempt{}}}
	o := newSendFaultTestOpener(tr, 30*time.Millisecond)
	o.sendFault.arm() // 另一条流刚撞上本机发送资源枯竭

	start := time.Now()
	bs, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.NoError(t, err, "unexpected error")
	defer bs.Stream.Close() //nolint:errcheck

	{
		elapsed := time.Since(start)
		assert.GreaterOrEqual(t, elapsed, 25*time.Millisecond, "opened after %v, want >= ~30ms (shared fault window)", elapsed)
	}
	{
		got := tr.openCalls()
		assert.Equal(t, 1, got, "Open calls = %d, want 1", got)
	}
}

// 有流写成功（clear）之后，正在等窗口的流应当立刻放行，而不是等满整窗。
func TestOpen_RecoveryReleasesWaitingStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := &mockTransport{attempts: []transport.Attempt{&mockAttempt{}}}
		o := newSendFaultTestOpener(tr, time.Second)
		o.sendFault.arm()

		done := make(chan error, 1)
		go func() {
			bs, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
			if err == nil {
				bs.Stream.Close() //nolint:errcheck
			}
			done <- err
		}()

		synctest.Wait() // 流已经在等熔断窗
		o.sendFault.clear()

		select {
		case err := <-done:
			require.NoError(t, err, "unexpected error")
		case <-time.After(500 * time.Millisecond):
			require.Fail(t, "clear() did not release the waiting stream")
		}
		{
			got := tr.openCalls()
			assert.Equal(t, 1, got, "Open calls = %d, want 1", got)
		}
	})
}

func TestOpen_FaultWaitHonorsContext(t *testing.T) {
	tr := &mockTransport{}
	o := newSendFaultTestOpener(tr, time.Second)
	o.sendFault.arm()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := o.Open(ctx, testTCPRequest("example.com:443"))
	require.ErrorIs(t, err, context.Canceled, "error = %v, want context.Canceled", err)
	{
		got := tr.openCalls()
		assert.Equal(t, 0, got, "Open calls = %d, want 0 while waiting out the fault window", got)
	}
}

// 非本机发送类写失败维持原逻辑：没有实际治理到连接时只能等 RoundTrip 收敛后全局回收。
func TestOpen_UnclassifiedWriteErrorKeepsCutoverFallback(t *testing.T) {
	tr := &mockTransport{attempts: []transport.Attempt{
		&mockAttempt{writeErr: io.ErrClosedPipe, retireFails: true},
		&mockAttempt{},
	}}
	o := newTestOpener(tr)

	bs, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.NoError(t, err, "expected success after retry, got")
	defer bs.Stream.Close() //nolint:errcheck

	{
		got := tr.cutoverCalls()
		assert.Equal(t, 1, got, "Cutover calls = %d, want 1 (unchanged fallback for unhandled abort)", got)
	}
}

// sendFaultBurstTransport 把一波并发 Open 卡在同一个栅栏上，等这一波到齐后统一返回写失败
// 的流：模拟"一条连接上的流在同一毫秒一起失败"。之后各流重拨拿到的都是健康流。
type sendFaultBurstTransport struct {
	mu         sync.Mutex
	opens      int
	wave       int
	arrived    int
	released   chan struct{}
	release    func()
	closeIdles int
}

func newSendFaultBurstTransport(wave int) *sendFaultBurstTransport {
	t := &sendFaultBurstTransport{wave: wave, released: make(chan struct{})}
	t.release = sync.OnceFunc(func() { close(t.released) })
	return t
}

func (t *sendFaultBurstTransport) Open(context.Context, transport.OpenRequest) (transport.Attempt, error) {
	t.mu.Lock()
	t.opens++
	if t.arrived < t.wave {
		t.arrived++
		if t.arrived == t.wave {
			t.release()
		}
		released := t.released
		t.mu.Unlock()
		<-released
		return failingBootstrapAttempt(), nil
	}
	t.mu.Unlock()
	return &mockAttempt{}, nil
}

func (t *sendFaultBurstTransport) CloseIdle() {
	t.mu.Lock()
	t.closeIdles++
	t.mu.Unlock()
}

func (t *sendFaultBurstTransport) Cutover() bool { return true }

func (t *sendFaultBurstTransport) Stats() transport.TransportStats { return transport.TransportStats{} }
func (t *sendFaultBurstTransport) Close() error                    { return nil }

func (t *sendFaultBurstTransport) counts() (opens, closeIdles int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.opens, t.closeIdles
}

// runBootstrapBurst 让 wave 条流在同一毫秒失败，等它们全部重拨完成后返回耗时。
func runBootstrapBurst(t *testing.T, o *Opener, tr *sendFaultBurstTransport, wave int) time.Duration {
	t.Helper()
	// 并发全由测试自己构造：万一 Open 没凑齐一波，栅栏不能把测试挂死。
	watchdog := time.AfterFunc(5*time.Second, tr.release)
	defer watchdog.Stop()

	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, wave)
	for range wave {
		wg.Go(func() {
			bs, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
			if err == nil {
				bs.Stream.Close() //nolint:errcheck
			}
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err, "expected every stream to recover, got")
	}
	return time.Since(start)
}

// 抖动会让一条连接上的所有流同时失败。各流各自重拨三次是实测的 socket 风暴来源：熔断窗
// 共享之后每条流只多拨一次，且不再整池 CloseIdle。
func TestOpen_ConcurrentLocalSendFaultSharesOneWindow(t *testing.T) {
	const streams = 16
	tr := newSendFaultBurstTransport(streams)
	o := newSendFaultTestOpener(tr, 20*time.Millisecond)

	runBootstrapBurst(t, o, tr, streams)

	{
		opens, _ := tr.counts()
		assert.Equal(t, 2*streams, opens, "Open calls = %d, want %d (one retry per stream, not the full budget)", opens, 2*streams)
	}
	{
		_, closeIdles := tr.counts()
		assert.Equal(t, 0, closeIdles, "CloseIdle calls = %d, want 0", closeIdles)
	}
}

// 同一波里的并发失败要抬高档位：重试预算只有一次，重试等多久完全由窗口决定，窗口停在
// 首档（20ms）就等于放弃这次抖动里的所有请求。
func TestOpen_ConcurrentLocalSendFaultExtendsWindow(t *testing.T) {
	const streams = 16
	tr := newSendFaultBurstTransport(streams)
	o := newSendFaultTestOpenerWith(tr, 20*time.Millisecond, 200*time.Millisecond)

	elapsed := runBootstrapBurst(t, o, tr, streams)

	assert.GreaterOrEqual(t, elapsed, 150*time.Millisecond, "burst recovered after %v, want the window extended past the first tier", elapsed)
	{
		opens, _ := tr.counts()
		assert.Equal(t, 2*streams, opens, "Open calls = %d, want %d", opens, 2*streams)
	}
}

// sendFaultOutageTransport 让第一波 Open 卡同一栅栏（保证同一毫秒失败），故障窗口内的
// Open 一律返回写失败的流，窗口结束后才恢复——模拟实测那种"抖 ~150ms 就结束"的停顿。
type sendFaultOutageTransport struct {
	mu        sync.Mutex
	opens     int
	wave      int
	arrived   int
	released  chan struct{}
	release   func()
	outageEnd time.Time
}

func newSendFaultOutageTransport(wave int, outage time.Duration) *sendFaultOutageTransport {
	t := &sendFaultOutageTransport{
		wave:      wave,
		released:  make(chan struct{}),
		outageEnd: time.Now().Add(outage),
	}
	t.release = sync.OnceFunc(func() { close(t.released) })
	return t
}

func (t *sendFaultOutageTransport) Open(context.Context, transport.OpenRequest) (transport.Attempt, error) {
	t.mu.Lock()
	t.opens++
	blocking := t.arrived < t.wave
	if blocking {
		t.arrived++
		if t.arrived == t.wave {
			t.release()
		}
	}
	released := t.released
	t.mu.Unlock()
	if blocking {
		<-released
	}
	if time.Now().Before(t.outageEnd) {
		return failingBootstrapAttempt(), nil
	}
	return &mockAttempt{}, nil
}

func (t *sendFaultOutageTransport) CloseIdle() {}

func (t *sendFaultOutageTransport) Cutover() bool { return true }

func (t *sendFaultOutageTransport) Stats() transport.TransportStats {
	return transport.TransportStats{}
}
func (t *sendFaultOutageTransport) Close() error { return nil }

func (t *sendFaultOutageTransport) openCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.opens
}

// 重试必须落在抖动结束之后：窗口若停在首档，重拨就在过渡期里再失败一次，用户的 CONNECT
// 就永远好不了（Opener.Open 是最后一层，没有更高层的重试）。
func TestOpen_SendFaultOutlastsShortOutage(t *testing.T) {
	const streams = 8
	const outage = 150 * time.Millisecond
	tr := newSendFaultOutageTransport(streams, outage)
	o := newSendFaultTestOpenerWith(tr, 30*time.Millisecond, time.Second)

	var wg sync.WaitGroup
	errs := make(chan error, streams)
	for range streams {
		wg.Go(func() {
			bs, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
			if err == nil {
				bs.Stream.Close() //nolint:errcheck
			}
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	failed := 0
	for err := range errs {
		if err != nil {
			failed++
		}
	}
	require.Equal(t, 0, failed, "%d/%d streams failed across a %v outage, want all to recover", failed, streams, outage)
	{
		got := tr.openCount()
		assert.Equal(t, 2*streams, got, "Open calls = %d, want %d (one retry per stream)", got, 2*streams)
	}
}
