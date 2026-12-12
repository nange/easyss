package proxy

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

// windowsSendBufferErr 是 Windows WSAENOBUFS(10055) 经过 quic-go 与记录层之后的真实形状
// （系统原文以句号结尾，这里省掉以免被静态检查当成面向用户的错误文案）。
const windowsSendBufferErr = "io: read/write on closed pipe: INTERNAL_ERROR (local): write udp4 " +
	"0.0.0.0:54873->129.146.111.217:443: wsasendto: An operation on a socket could not be performed " +
	"because the system lacked sufficient buffer space or because a queue was full"

func TestIsLocalSendResourceError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "closed pipe only", err: io.ErrClosedPipe, want: false},
		{name: "connection reset", err: errors.New("connection reset by peer"), want: false},
		{name: "windows udp", err: errors.New(windowsSendBufferErr), want: true},
		{name: "unix udp", err: errors.New("write udp4 10.0.0.2:5000->1.2.3.4:443: sendmsg: no buffer space available"), want: true},
		// 同一句文案在 TCP 上也会出现，但那属于 h2 的判死路径，不该吃这里的重试预算。
		{name: "tcp enobufs", err: errors.New("write tcp 10.0.0.2:5000->1.2.3.4:443: wsasend: no buffer space available"), want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isLocalSendResourceError(tt.err); got != tt.want {
				t.Errorf("isLocalSendResourceError(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestSendFaultBreaker_BackoffGrowsThenCaps(t *testing.T) {
	b := &sendFaultBreaker{base: 10 * time.Millisecond, max: 35 * time.Millisecond}
	want := []time.Duration{10, 20, 35, 35, 35}
	for i, w := range want {
		if got := b.backoffLocked(i + 1); got != w*time.Millisecond {
			t.Errorf("tier %d: backoff = %v, want %v", i+1, got, w*time.Millisecond)
		}
	}
}

// 零值（base 为 0）不退避：测试里裸构造的 breaker 不该凭空拖慢请求。
func TestSendFaultBreaker_ZeroBaseDoesNotThrottle(t *testing.T) {
	var b sendFaultBreaker
	b.arm()
	if remaining := time.Until(b.until); remaining > 0 {
		t.Errorf("zero base opened a window of %v, want none", remaining)
	}
	if err := b.wait(context.Background()); err != nil {
		t.Errorf("wait = %v, want nil", err)
	}
}

func TestSendFaultBreaker_NilReceiverIsNoOp(t *testing.T) {
	var b *sendFaultBreaker
	if b.arm() {
		t.Error("nil breaker must not report a fresh window")
	}
	if err := b.wait(context.Background()); err != nil {
		t.Errorf("nil breaker wait = %v, want nil", err)
	}
	b.clear()
}

// 孤立失败只等首档：随便一条流失败就整客户端停 1s 是不可接受的。
func TestSendFaultBreaker_IsolatedFailureStaysAtFirstTier(t *testing.T) {
	b := &sendFaultBreaker{base: 100 * time.Millisecond, max: time.Second}
	if !b.arm() {
		t.Fatal("first failure must open a window")
	}
	if d := time.Until(b.until); d > 200*time.Millisecond {
		t.Errorf("window = %v, want the first tier", d)
	}
}

// 同一波里的并发失败是严重度信号：窗口内第 5 条失败就把窗口抬到上限——单条流的重试预算
// 只有一次，它最终等多久完全由这个窗口决定。
func TestSendFaultBreaker_BurstExtendsCurrentWindow(t *testing.T) {
	b := &sendFaultBreaker{base: 100 * time.Millisecond, max: time.Second}
	if !b.arm() {
		t.Fatal("first failure must open a window")
	}
	for range 4 {
		if b.arm() {
			t.Fatal("a failure inside the window must not report a fresh window")
		}
	}
	if d := time.Until(b.until); d < 700*time.Millisecond {
		t.Errorf("window = %v, want it extended towards the cap by the burst", d)
	}
}

// 窗口在等待期间被延长后，已经在等的流要重算剩余时长，而不是按第一次读到的时长就醒来。
func TestSendFaultBreaker_WaitRechecksExtendedWindow(t *testing.T) {
	b := &sendFaultBreaker{base: 50 * time.Millisecond, max: time.Second}
	b.arm()

	returned := make(chan time.Duration, 1)
	start := time.Now()
	go func() {
		_ = b.wait(context.Background())
		returned <- time.Since(start)
	}()
	time.Sleep(10 * time.Millisecond)
	for range 3 {
		b.arm() // 同一波里的后续失败，把窗口延长到 400ms 档
	}

	select {
	case elapsed := <-returned:
		if elapsed < 250*time.Millisecond {
			t.Errorf("wait returned after %v, want it to recheck the extended window", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("wait did not return")
	}
}

// clear 是"本机又能发了"：正在等窗口的流要立刻放行，而不是等满整窗。
func TestSendFaultBreaker_RecoveryReleasesWaiters(t *testing.T) {
	b := &sendFaultBreaker{base: time.Second, max: time.Second}
	b.arm()

	returned := make(chan error, 1)
	go func() { returned <- b.wait(context.Background()) }()
	time.Sleep(20 * time.Millisecond)
	b.clear()

	select {
	case err := <-returned:
		if err != nil {
			t.Fatalf("wait = %v, want nil", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("clear() did not release the waiting stream")
	}
}

func TestSendFaultBreaker_WaitHonorsContext(t *testing.T) {
	b := &sendFaultBreaker{base: time.Second, max: time.Second}
	b.arm()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := b.wait(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("wait on a canceled context = %v, want context.Canceled", err)
	}
}
