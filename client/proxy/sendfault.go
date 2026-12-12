package proxy

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/nange/easyss/v3/log"
)

const (
	// 实测一次系统级发送资源枯竭只有 ~1s。档位按 100ms 起步、最高 1s：孤立失败只等首档，
	// 同一波里的并发失败会把窗口抬到能覆盖这种停顿的量级。
	sendFaultBackoffBase = 100 * time.Millisecond
	sendFaultBackoffMax  = time.Second
	sendFaultMaxTier     = 5
	// 同一窗口内的并发失败按严重度最多抬 4 档：一条流失败可能只是某个槽位的 socket，十几条
	// 同时失败才是系统级枯竭。
	sendFaultBurstStep = 4
	// wait 的上界：窗口被持续延长的长故障里，等满这么久就先放行撞一次，交给调用方收尾。
	sendFaultWaitMax = 2 * sendFaultBackoffMax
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
	mu    sync.Mutex
	base  time.Duration
	max   time.Duration
	until time.Time
	tier  int
	burst int
	// release 在 clear 时关闭：已经睡在 timer 上的流立刻放行。只复位 until 影响不到它们。
	release chan struct{}
}

func newSendFaultBreaker() *sendFaultBreaker {
	return &sendFaultBreaker{base: sendFaultBackoffBase, max: sendFaultBackoffMax}
}

// arm 记一次本地发送失败，返回它是否开启了新窗口（调用方据此只留一条日志）。升档有两种
// 输入：新窗口比上一轮高一档（故障在持续），以及窗口内已经堆了多少条并发失败（严重度）。
// 后者是实测抖动能被覆盖的唯一原因——单条流的重试预算只有一次，重试等多久完全由窗口决定。
func (b *sendFaultBreaker) arm() (fresh bool) {
	if b == nil {
		return false
	}
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	if !now.Before(b.until) {
		b.tier = min(b.tier+1, sendFaultMaxTier)
		b.burst = 0
		b.until = now.Add(b.backoffLocked(b.tier))
		b.release = make(chan struct{})
		return true
	}
	b.burst++
	// 延长对已经在等的流同样生效：wait 醒来后会重算剩余时长。
	if at := now.Add(b.backoffLocked(min(b.tier+min(b.burst, sendFaultBurstStep), sendFaultMaxTier))); at.After(b.until) {
		b.until = at
	}
	return false
}

// wait 把拨号排到熔断窗之后，窗口在等待期间被延长或清除都重新判断。生产入口传的是
// context.Background()，所以取消分支实际只在有 deadline 的调用方生效。
func (b *sendFaultBreaker) wait(ctx context.Context) error {
	if b == nil {
		return nil
	}
	deadline := time.Now().Add(sendFaultWaitMax)
	for {
		b.mu.Lock()
		d := time.Until(b.until)
		release := b.release
		b.mu.Unlock()
		if d <= 0 || release == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return nil
		}
		timer := time.NewTimer(d)
		select {
		case <-timer.C:
			// 窗口可能被同一波失败延长了：回到循环重算。
		case <-release:
			timer.Stop()
			return nil
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
	}
}

// clear 确认恢复：写成功就是本机能发出去的直接证据，复位退避并放行正在等的流。
func (b *sendFaultBreaker) clear() {
	if b == nil {
		return
	}
	b.mu.Lock()
	remaining := time.Until(b.until)
	tier := b.tier
	b.tier, b.burst, b.until = 0, 0, time.Time{}
	if b.release != nil {
		close(b.release)
		b.release = nil
	}
	b.mu.Unlock()
	// 部分故障时健康槽位的成功写会把尚未到期的窗口塌回首档；留一条线索，日志里能看出有过。
	if remaining > 0 {
		log.Debug("[STREAM] send fault window cleared by a successful write",
			"tier", tier, "remaining", remaining.Round(time.Millisecond))
	}
}

// backoffLocked 按档位倍增，上限 b.max；base 为 0 时不退避。调用方必须持有 b.mu。
func (b *sendFaultBreaker) backoffLocked(tier int) time.Duration {
	if b.base <= 0 {
		return 0
	}
	delay := b.base << uint(min(max(tier-1, 0), 8))
	if delay <= 0 || delay > b.max {
		return b.max
	}
	return delay
}
