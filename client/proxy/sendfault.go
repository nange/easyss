package proxy

import (
	"context"
	"strings"
	"sync"
	"time"
)

const (
	// 一次系统级发送资源枯竭实测只有 ~1s（Windows/Wi-Fi）。退避取这个量级：短于抖动会白拨
	// 一轮，长于它只是把用户的等待抬高。
	sendFaultBackoffBase = 100 * time.Millisecond
	sendFaultBackoffMax  = time.Second
	// 同一轮抖动里每条流最多多拨一次：堵点在本机，第三次拨号不会比第二次更好。
	sendFaultRetries = 1
)

// isLocalSendResourceError 报告 err 是否表示"本机 UDP 发不出去"：Windows 的 WSASendTo
// 返回 WSAENOBUFS(10055)，Linux 返回 ENOBUFS。quic-go 把这类错误压成 INTERNAL_ERROR 的
// 文本，错误链上不再有 errno 可匹配，只能认文本。
func isLocalSendResourceError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	// 只认 UDP：同一句文案在 TCP 写（h2）上也会出现，而 h2 的写失败由 failover 判死并按它
	// 自己的预算重试，吃掉一次只会让它更早放弃。
	if !strings.Contains(msg, "udp") {
		return false
	}
	return strings.Contains(msg, "lacked sufficient buffer space") || // Windows WSAENOBUFS
		strings.Contains(msg, "no buffer space available") // ENOBUFS
}

// sendFaultBreaker 把"本机发送资源瞬断"折叠成一次短暂停。同一条连接上的流会在同一毫秒
// 一起失败，各自立刻重拨只会把 0.8s 的抖动放大成几十个新 socket（实测 55 个），而这些
// socket 起手仍然发不出去。nil 接收者表示不启用：测试里裸构造的 StreamHandler 走这条。
type sendFaultBreaker struct {
	mu     sync.Mutex
	base   time.Duration
	max    time.Duration
	until  time.Time
	streak int
	// release 在 clear 时关闭：已经睡在 timer 上的流立刻放行。只复位 until 影响不到它们。
	release chan struct{}
}

func newSendFaultBreaker() *sendFaultBreaker {
	return &sendFaultBreaker{base: sendFaultBackoffBase, max: sendFaultBackoffMax}
}

// arm 记一轮故障，返回它是否开启了新窗口（调用方据此只留一条日志）。升档按窗口而不是按
// 失败条数：同一波里几十条流在同一毫秒失败，按条数升档会一步顶到上限，指数阶梯就不存在。
func (b *sendFaultBreaker) arm() (fresh bool) {
	if b == nil {
		return false
	}
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.Before(b.until) {
		return false
	}
	b.streak++
	b.until = now.Add(b.backoffLocked())
	b.release = make(chan struct{})
	return true
}

// wait 把拨号排到熔断窗之后。生产入口传的是 context.Background()，所以取消分支实际只在
// 有 deadline 的调用方生效；窗口被 clear 时不等满。
func (b *sendFaultBreaker) wait(ctx context.Context) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	d := time.Until(b.until)
	release := b.release
	b.mu.Unlock()
	if d <= 0 || release == nil {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// clear 确认恢复：写成功就是本机能发出去的直接证据，复位退避并放行正在等的流。
func (b *sendFaultBreaker) clear() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.streak = 0
	b.until = time.Time{}
	if b.release != nil {
		close(b.release)
		b.release = nil
	}
}

// backoffLocked 按窗口数倍增，上限 b.max；base 为 0 时不退避。调用方必须持有 b.mu。
func (b *sendFaultBreaker) backoffLocked() time.Duration {
	if b.base <= 0 {
		return 0
	}
	delay := b.base << uint(min(max(b.streak-1, 0), 8))
	if delay <= 0 || delay > b.max {
		return b.max
	}
	return delay
}
