package connpool

import "sync"

// externalWatches 收集父上下文/传输关闭的 AfterFunc 停止函数。回调可能在注册下一项
// 之前就启动，因此停止与登记都在同一把锁下线性化，已停止后登记的项立即停止。
type externalWatches struct {
	mu      sync.Mutex
	stopped bool
	stops   []func() bool
}

func (w *externalWatches) add(stop func() bool) {
	if stop == nil {
		return
	}
	w.mu.Lock()
	if !w.stopped {
		w.stops = append(w.stops, stop)
		w.mu.Unlock()
		return
	}
	w.mu.Unlock()
	stop()
}

func (w *externalWatches) stopAll() {
	w.mu.Lock()
	w.stopped = true
	stops := w.stops
	w.stops = nil
	w.mu.Unlock()
	for _, stop := range stops {
		stop()
	}
}
