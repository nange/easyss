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
		{name: "windows wsasendto", err: errors.New(windowsSendBufferErr), want: true},
		{name: "unix enobufs", err: errors.New("write udp4 10.0.0.2:5000->1.2.3.4:443: sendmsg: no buffer space available"), want: true},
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
		if got := b.backoff(); got != w*time.Millisecond {
			t.Errorf("streak %d: backoff = %v, want %v", i+1, got, w*time.Millisecond)
		}
	}
}

// 零值（base 为 0）不退避：测试里裸构造的 breaker 不该凭空拖慢请求。
func TestSendFaultBreaker_ZeroBaseDoesNotThrottle(t *testing.T) {
	var b sendFaultBreaker
	b.arm()
	start := time.Now()
	if err := b.wait(context.Background()); err != nil {
		t.Fatalf("wait: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Errorf("wait returned after %v, want no throttling", elapsed)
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

func TestSendFaultBreaker_WindowDedupsAndReopens(t *testing.T) {
	b := &sendFaultBreaker{base: 30 * time.Millisecond, max: 30 * time.Millisecond}
	if !b.arm() {
		t.Fatal("first arm must open a fresh window")
	}
	if b.arm() {
		t.Error("a second failure inside the window must not report a fresh window")
	}
	start := time.Now()
	if err := b.wait(context.Background()); err != nil {
		t.Fatalf("wait: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 25*time.Millisecond {
		t.Errorf("wait returned after %v, want >= ~30ms", elapsed)
	}
	if !b.arm() {
		t.Error("arm after the window expired must report a fresh window")
	}
	b.clear()
	if got := b.backoff(); got != 30*time.Millisecond {
		t.Errorf("backoff after clear = %v, want the base", got)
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
