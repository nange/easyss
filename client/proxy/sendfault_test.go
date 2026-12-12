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
		b.streak = i + 1
		if got := b.backoffLocked(); got != w*time.Millisecond {
			t.Errorf("streak %d: backoff = %v, want %v", i+1, got, w*time.Millisecond)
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

// 升档按窗口：同一波里再多的失败也只算一档，否则 18 条流同时失败会把窗口一步顶到上限。
func TestSendFaultBreaker_EscalatesPerWindow(t *testing.T) {
	const base, max = 100 * time.Millisecond, time.Second
	b := &sendFaultBreaker{base: base, max: max}

	if !b.arm() {
		t.Fatal("first failure must open a window")
	}
	for range 4 {
		if b.arm() {
			t.Fatal("a failure inside the window must not report a fresh window")
		}
	}
	if d := time.Until(b.until); d > 2*base {
		t.Errorf("window = %v, want the first tier ~%v (escalation must not follow the failure count)", d, base)
	}

	time.Sleep(2*base + 10*time.Millisecond)
	if !b.arm() {
		t.Fatal("a failure after the window expired must open a new window")
	}
	if d := time.Until(b.until); d < base+base/2 || d > 4*base {
		t.Errorf("window = %v, want the second tier ~%v", d, 2*base)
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
