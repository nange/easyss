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

// isLocalSendResourceError 报告 err 是否表示"本机发不出去"：Windows 的 WSASendTo 返回
// WSAENOBUFS(10055)，Linux 返回 ENOBUFS。quic-go 把这类错误压成 INTERNAL_ERROR 的文本，
// 错误链上不再有 errno 可匹配，只能认文本。
func isLocalSendResourceError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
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
}

func newSendFaultBreaker() *sendFaultBreaker {
	return &sendFaultBreaker{base: sendFaultBackoffBase, max: sendFaultBackoffMax}
}

// arm 记录一次本地发送失败并（必要时）推后熔断窗；返回它是否开启了一轮新窗口，调用方据此
// 只留一条日志。窗口只延长不缩短：更晚的失败意味着抖动还没过去。
func (b *sendFaultBreaker) arm() (fresh bool) {
	if b == nil {
		return false
	}
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	fresh = !now.Before(b.until)
	b.streak++
	if at := now.Add(b.backoff()); at.After(b.until) {
		b.until = at
	}
	return fresh
}

// wait 把重拨排到熔断窗之后；ctx 取消时立刻返回，调用方不必再拨号。
func (b *sendFaultBreaker) wait(ctx context.Context) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	d := time.Until(b.until)
	b.mu.Unlock()
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// clear 在写成功后复位连续计数，让下一次抖动从小退避重新起步。
func (b *sendFaultBreaker) clear() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.streak = 0
	b.mu.Unlock()
}

// backoff 按连续失败次数倍增，上限 b.max；base 为 0 时不退避。
func (b *sendFaultBreaker) backoff() time.Duration {
	if b.base <= 0 {
		return 0
	}
	delay := b.base << uint(min(max(b.streak-1, 0), 8))
	if delay <= 0 || delay > b.max {
		return b.max
	}
	return delay
}
