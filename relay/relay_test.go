package relay

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// blockPair 返回两个会阻塞到 onClose 触发的拷贝函数，以及 onClose 回调本身；
// 该回调恰好关闭一次 block 通道，使拷贝 goroutine 在中继终止后退出。
func blockPair() (func(func()) error, func(func()) error, func()) {
	block := make(chan struct{})
	var once sync.Once
	onClose := func() { once.Do(func() { close(block) }) }
	copyBlock := func(signal func()) error {
		<-block
		return nil
	}
	return copyBlock, copyBlock, onClose
}

func TestBidirectionalCompletion(t *testing.T) {
	closed := 0
	onClose := func() { closed++ }
	result := Bidirectional(time.Minute, onClose,
		func(signal func()) error { return nil },
		func(signal func()) error { return nil },
	)
	require.NoError(t, result.Err, "unexpected result: %+v", result)
	require.False(t, result.TimedOut || result.Drained, "unexpected result: %+v", result)
	require.Equal(t, 1, closed, "onClose called %d times, want 1", closed)
}

func TestBidirectionalFirstError(t *testing.T) {
	sentinel := errors.New("copy failed")
	closed := 0
	_, copy2, onClose := blockPair()
	result := Bidirectional(time.Minute, func() { closed++; onClose() },
		func(signal func()) error { return sentinel },
		copy2,
	)
	require.ErrorIs(t, result.Err, sentinel, "expected sentinel error, got %v", result.Err)
	require.False(t, result.TimedOut || result.Drained, "unexpected flags: %+v", result)
	require.Equal(t, 1, closed, "onClose called %d times, want 1", closed)
}

func TestBidirectionalIdleTimeout(t *testing.T) {
	copy1, copy2, onClose := blockPair()
	closed := 0
	start := time.Now()
	result := Bidirectional(50*time.Millisecond, func() { closed++; onClose() }, copy1, copy2)
	require.True(t, result.TimedOut, "expected TimedOut, got %+v", result)
	require.False(t, result.Drained, "plain Bidirectional must never report Drained")
	require.Equal(t, 1, closed, "onClose called %d times, want 1", closed)
	{
		elapsed := time.Since(start)
		require.LessOrEqual(t, elapsed, time.Second, "timeout took %v, want ~50ms", elapsed)
	}
}

// TestBidirectionalWithDrainFires 验证 drain 机制会在 drainWhen 为 true 时
// 关闭一个空闲超过 drainIdle 的中继。
func TestBidirectionalWithDrainFires(t *testing.T) {
	copy1, copy2, onClose := blockPair()
	closed := 0
	start := time.Now()
	result := BidirectionalWithDrain(time.Minute, func() bool { return true }, 100*time.Millisecond,
		func() { closed++; onClose() }, copy1, copy2)
	require.True(t, result.Drained && result.TimedOut, "expected drained+timed out result, got %+v", result)
	require.Equal(t, 1, closed, "onClose called %d times, want 1", closed)
	{
		elapsed := time.Since(start)
		require.LessOrEqual(t, elapsed, 2*time.Second, "drain took %v, want ~100ms", elapsed)
	}
}

// TestBidirectionalWithDrainNotFiredWithoutSlotMark 验证当 drainWhen 报告
// slot 未到淘汰时机时 drain 永不触发；中继只在某个拷贝出错时结束。
func TestBidirectionalWithDrainNotFiredWithoutSlotMark(t *testing.T) {
	_, copy2, onClose := blockPair()
	closed := 0
	start := time.Now()
	// copy1 持续发送 300ms 的活动信号（远超 drainIdle）然后出错；
	// 没有 slot 标记时，中继必须撑过整个窗口。
	result := BidirectionalWithDrain(time.Minute, func() bool { return false }, 100*time.Millisecond,
		func() { closed++; onClose() },
		func(signal func()) error {
			deadline := time.Now().Add(300 * time.Millisecond)
			for time.Now().Before(deadline) {
				signal()
				// 真实时间心跳：drain 按真实空闲时长判定，持续信号必须跨过多个 drain 检查周期。
				time.Sleep(10 * time.Millisecond)
			}
			return errors.New("copy done")
		},
		copy2,
	)
	require.False(t, result.Drained || result.TimedOut, "expected a plain copy-error result, got %+v", result)
	require.Error(t, result.Err, "expected the copy error")
	require.Equal(t, 1, closed, "onClose called %d times, want 1", closed)
	{
		elapsed := time.Since(start)
		require.LessOrEqual(t, elapsed, 2*time.Second, "relay took %v, want ~300ms", elapsed)
	}
}

// TestBidirectionalWithDrainResetByActivity 验证持续有流量的流永远不会被
// drain：活动会重新启动空闲计时，因此即使 drainWhen 为 true，中继也能
// 远超 drainIdle 存活，只在某个拷贝出错时结束。
func TestBidirectionalWithDrainResetByActivity(t *testing.T) {
	copyBlock, _, onCloseBlock := blockPair()
	closed := 0
	result := BidirectionalWithDrain(time.Minute, func() bool { return true }, 100*time.Millisecond,
		func() { closed++; onCloseBlock() },
		func(signal func()) error {
			// 持续流动 400ms，远超 drainIdle。
			deadline := time.Now().Add(400 * time.Millisecond)
			for time.Now().Before(deadline) {
				signal()
				// 真实时间心跳：drain 按真实空闲时长判定，持续信号必须跨过多个 drain 检查周期。
				time.Sleep(10 * time.Millisecond)
			}
			return errors.New("copy done")
		},
		copyBlock,
	)
	require.False(t, result.Drained, "expected not drained while activity keeps flowing")
	require.Error(t, result.Err, "expected the copy error")
	require.Equal(t, 1, closed, "onClose called %d times, want 1", closed)
}

// TestBidirectionalNilOnClose 覆盖 onClose 的入口归一化：三个终止路径都不允许 nil 回调。
func TestBidirectionalNilOnClose(t *testing.T) {
	t.Run("completion", func(t *testing.T) {
		result := Bidirectional(time.Minute, nil,
			func(func()) error { return nil },
			func(func()) error { return nil },
		)
		require.NoError(t, result.Err, "unexpected result: %+v", result)
	})

	t.Run("idle timeout", func(t *testing.T) {
		block := make(chan struct{})
		defer close(block)
		copyBlock := func(func()) error { <-block; return nil }
		result := Bidirectional(50*time.Millisecond, nil, copyBlock, copyBlock)
		require.True(t, result.TimedOut, "expected TimedOut, got %+v", result)
	})

	t.Run("drain", func(t *testing.T) {
		block := make(chan struct{})
		defer close(block)
		copyBlock := func(func()) error { <-block; return nil }
		result := BidirectionalWithDrain(time.Minute, func() bool { return true }, 50*time.Millisecond,
			nil, copyBlock, copyBlock)
		require.True(t, result.Drained && result.TimedOut, "expected drained+timed out result, got %+v", result)
	})
}
