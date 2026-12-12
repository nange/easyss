package proxy

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nange/easyss/v3/transport"
)

var errLocalSendFault = errors.New(windowsSendBufferErr)

func newSendFaultTestHandler(tr transport.Transport, backoff time.Duration) *StreamHandler {
	h := newTestStreamHandler(tr)
	h.sendFault = &sendFaultBreaker{base: backoff, max: backoff}
	return h
}

func failingBootstrapStream() *awaitableStream {
	s := &awaitableStream{}
	s.writeErr = errLocalSendFault
	return s
}

// 本机发不出去时按代失效并退避：不再整池 CloseIdle，重拨排在熔断窗之后。
func TestOpenAndBootstrap_LocalSendFaultInvalidatesAndBacksOff(t *testing.T) {
	first := failingBootstrapStream()
	tr := &mockTransport{streams: []transport.Stream{first, &awaitableStream{}}}
	h := newSendFaultTestHandler(tr, 20*time.Millisecond)

	start := time.Now()
	bs, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if err != nil {
		t.Fatalf("expected success after the fault window, got: %v", err)
	}
	defer bs.stream.Close() //nolint:errcheck

	if elapsed := time.Since(start); elapsed < 15*time.Millisecond {
		t.Errorf("retried after %v, want the fault window to be waited out", elapsed)
	}
	if got := tr.openCalls(); got != 2 {
		t.Errorf("Open calls = %d, want 2", got)
	}
	if got := tr.closeIdleCalls(); got != 0 {
		t.Errorf("CloseIdle calls = %d, want 0 (per-generation invalidation is enough)", got)
	}
	if _, _, invalidates, closes := first.counters(); invalidates != 1 || closes != 1 {
		t.Errorf("first stream: invalidates=%d closes=%d, want 1/1", invalidates, closes)
	}
}

// 堵点在本机时第三次拨号不会更好：一次重试后就放弃，别把重试预算烧成 socket 风暴。
func TestOpenAndBootstrap_LocalSendFaultStopsAfterOneRetry(t *testing.T) {
	tr := &mockTransport{streams: []transport.Stream{
		failingBootstrapStream(),
		failingBootstrapStream(),
		failingBootstrapStream(),
	}}
	h := newSendFaultTestHandler(tr, 5*time.Millisecond)

	_, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	if !strings.Contains(err.Error(), "write handshake") {
		t.Errorf("error = %v, want it to wrap the write failure", err)
	}
	if got := tr.openCalls(); got != 1+sendFaultRetries {
		t.Errorf("Open calls = %d, want %d (one retry, not the full budget)", got, 1+sendFaultRetries)
	}
	if got := tr.closeIdleCalls(); got != 0 {
		t.Errorf("CloseIdle calls = %d, want 0", got)
	}
}

// 熔断窗是跨流共享的：抖动期间新到的流也要等，而不是立刻再拨一条。
func TestOpenAndBootstrap_WaitsOutSharedFaultWindow(t *testing.T) {
	tr := &mockTransport{streams: []transport.Stream{&mockStream{}}}
	h := newSendFaultTestHandler(tr, 30*time.Millisecond)
	h.sendFault.arm() // 另一条流刚撞上本机发送资源枯竭

	start := time.Now()
	bs, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer bs.stream.Close() //nolint:errcheck

	if elapsed := time.Since(start); elapsed < 25*time.Millisecond {
		t.Errorf("opened after %v, want >= ~30ms (shared fault window)", elapsed)
	}
	if got := tr.openCalls(); got != 1 {
		t.Errorf("Open calls = %d, want 1", got)
	}
}

func TestOpenAndBootstrap_FaultWaitHonorsContext(t *testing.T) {
	tr := &mockTransport{}
	h := newSendFaultTestHandler(tr, time.Second)
	h.sendFault.arm()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := h.openAndBootstrap(ctx, testTCPRequest("example.com:443"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if got := tr.openCalls(); got != 0 {
		t.Errorf("Open calls = %d, want 0 while waiting out the fault window", got)
	}
}

// 非本机发送类写失败维持原逻辑：无法断言连接已死，只能等 RoundTrip 收敛后全局回收。
func TestOpenAndBootstrap_UnclassifiedWriteErrorKeepsGlobalFallback(t *testing.T) {
	tr := &mockTransport{streams: []transport.Stream{
		&mockStream{writeErr: io.ErrClosedPipe},
		&mockStream{},
	}}
	h := newTestStreamHandler(tr)

	bs, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
	if err != nil {
		t.Fatalf("expected success after retry, got: %v", err)
	}
	defer bs.stream.Close() //nolint:errcheck

	if got := tr.closeIdleCalls(); got != 1 {
		t.Errorf("CloseIdle calls = %d, want 1 (unchanged fallback for unclassified write errors)", got)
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

func (t *sendFaultBurstTransport) Open(context.Context, transport.OpenRequest) (transport.Stream, error) {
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
		return failingBootstrapStream(), nil
	}
	t.mu.Unlock()
	return &awaitableStream{}, nil
}

func (t *sendFaultBurstTransport) CloseIdle() {
	t.mu.Lock()
	t.closeIdles++
	t.mu.Unlock()
}

func (t *sendFaultBurstTransport) Stats() transport.TransportStats { return transport.TransportStats{} }
func (t *sendFaultBurstTransport) Close() error                    { return nil }

func (t *sendFaultBurstTransport) counts() (opens, closeIdles int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.opens, t.closeIdles
}

// 抖动会让一条连接上的所有流同时失败。各流各自重拨三次是实测的 socket 风暴来源：熔断窗
// 共享之后每条流只多拨一次，且不再整池 CloseIdle。
func TestOpenAndBootstrap_ConcurrentLocalSendFaultSharesOneWindow(t *testing.T) {
	const streams = 16
	tr := newSendFaultBurstTransport(streams)
	h := newSendFaultTestHandler(tr, 20*time.Millisecond)
	// 并发全由测试自己构造：万一 Open 没凑齐一波，栅栏不能把测试挂死。
	watchdog := time.AfterFunc(5*time.Second, tr.release)
	defer watchdog.Stop()

	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, streams)
	for range streams {
		wg.Go(func() {
			bs, err := h.openAndBootstrap(context.Background(), testTCPRequest("example.com:443"))
			if err == nil {
				bs.stream.Close() //nolint:errcheck
			}
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("expected every stream to recover, got: %v", err)
		}
	}

	if opens, _ := tr.counts(); opens != 2*streams {
		t.Errorf("Open calls = %d, want %d (one retry per stream, not the full budget)", opens, 2*streams)
	}
	if _, closeIdles := tr.counts(); closeIdles != 0 {
		t.Errorf("CloseIdle calls = %d, want 0", closeIdles)
	}
	if elapsed := time.Since(start); elapsed < 15*time.Millisecond {
		t.Errorf("streams recovered after %v, want the shared fault window to be waited out", elapsed)
	}
}
