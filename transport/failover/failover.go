package failover

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport"
)

// Config 组合 h2 与 h3 两条传输：h2 是默认路径，只有它被判死时才启用 h3 救援。
type Config struct {
	// Primary 是 h2 传输，始终存在。
	Primary transport.Transport
	// BuildSecondary 惰性创建 h3 传输：h2 正常的常规路径不占 UDP socket。
	BuildSecondary func() (transport.Transport, error)
	// ProbeEndpoint/ProbeToken 用于 h2 恢复探测；token 为空时放弃恢复，h2 保持判死。
	ProbeEndpoint string
	ProbeToken    string
	// RescueTimeout 是恢复探测等待首个响应头的上限。
	RescueTimeout time.Duration
	// ProbeBackoff 覆盖恢复探测的退避序列；为空时用 config.H3ProbeBackoff。
	ProbeBackoff []time.Duration
}

// Transport 是 auto 模式的降级状态机：h2 判死后走 h3，h2 恢复后切回。
//
// Open 绝不等响应头。响应头依赖调用方写出 bootstrap 记录，而 bootstrap 只能在 Open 返回
// 之后写——在 Open 里等会与协议本身死锁（服务端读完首记录才提交 200）。判死因此放在流的
// 失效信号上：代理层确认连接已死时调 InvalidateConn，这里据此切换到 h3。
type Transport struct {
	cfg Config

	mu           sync.Mutex
	secondary    transport.Transport
	secondaryErr error

	// done 在 Close 时关闭，用来打断恢复探测的退避睡眠：否则 h2 判死期间关闭客户端会
	// 留下一个永远对已关闭传输重试的 goroutine。
	done      chan struct{}
	closeOnce sync.Once

	h2Down        atomic.Bool
	h3Unsupported atomic.Bool
	recovering    atomic.Bool
	warnedH3      atomic.Bool
}

func New(cfg Config) *Transport {
	return &Transport{cfg: cfg, done: make(chan struct{})}
}

// closing 报告传输是否已关闭。
func (t *Transport) closing() bool {
	select {
	case <-t.done:
		return true
	default:
		return false
	}
}

func (t *Transport) Open(ctx context.Context, req transport.OpenRequest) (transport.Stream, error) {
	if t.h2Down.Load() {
		return t.openSecondary(ctx, req, errH2Unavailable)
	}

	stream, err := t.cfg.Primary.Open(ctx, req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		// 开流阶段失败就是 h2 不可用：本次把错误如实返回，代理层按自己的重试预算重来时
		// 会直接走 h3。
		t.markH2Down(err)
		return nil, err
	}
	return &watchStream{inner: stream, onDead: t.markH2Down, onWriteError: t.markH2Down}, nil
}

func (t *Transport) openSecondary(ctx context.Context, req transport.OpenRequest, cause error) (transport.Stream, error) {
	if t.h3Unsupported.Load() {
		return nil, cause
	}
	secondary, err := t.secondaryTransport()
	if err != nil {
		t.markH3Unsupported(err)
		return nil, cause
	}
	stats.RecordH3Rescue()
	if t.warnedH3.CompareAndSwap(false, true) {
		log.Warn("[TRANSPORT] h3 is an experimental transport: it is only used while h2 is down")
	}
	stream, err := secondary.Open(ctx, req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		t.markH3Unsupported(err)
		return nil, cause
	}
	stats.RecordH3RescueOK()
	// 这里不挂 onDead：某条 QUIC 连接死掉由连接池自己换代重拨，判成"服务端不支持 h3"
	// 会让一次网络切换永久关掉救援路径。
	return &watchStream{inner: stream}, nil
}

func (t *Transport) secondaryTransport() (transport.Transport, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.secondary != nil {
		return t.secondary, nil
	}
	if t.secondaryErr != nil {
		return nil, t.secondaryErr
	}
	if t.cfg.BuildSecondary == nil {
		t.secondaryErr = errH3Unavailable
		return nil, t.secondaryErr
	}
	secondary, err := t.cfg.BuildSecondary()
	if err != nil {
		t.secondaryErr = err
		return nil, err
	}
	t.secondary = secondary
	return secondary, nil
}

func (t *Transport) markH2Down(cause error) {
	if !t.h2Down.CompareAndSwap(false, true) {
		return
	}
	stats.RecordH2Down()
	log.Warn("[TRANSPORT] h2 transport failed, falling back to h3", "err", cause.Error())
	t.startRecovery()
}

func (t *Transport) markH3Unsupported(cause error) {
	if !t.h3Unsupported.CompareAndSwap(false, true) {
		return
	}
	stats.RecordH3Unsupported()
	log.Warn("[TRANSPORT] h3 transport unavailable on this server, not retrying", "err", cause.Error())
}

// startRecovery 在 h2 判死期间按退避序列探测它是否恢复。退出与判死的竞态由
// recoveryLoop 尾部复查处理：清掉 recovering 之后若 h2Down 又变回 true，重新起一轮。
func (t *Transport) startRecovery() {
	if t.cfg.ProbeToken == "" || t.cfg.ProbeEndpoint == "" {
		// 没有探测令牌就只能等进程重启：盲试会让每个请求都多付一次握手超时。
		return
	}
	if t.closing() || !t.recovering.CompareAndSwap(false, true) {
		return
	}
	go t.recoveryLoop()
}

func (t *Transport) recoveryLoop() {
	backoff := t.cfg.ProbeBackoff
	if len(backoff) == 0 {
		backoff = config.H3ProbeBackoff
	}
	for i := 0; t.h2Down.Load() && !t.closing(); i++ {
		delay := backoff[len(backoff)-1]
		if i < len(backoff) {
			delay = backoff[i]
		}
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-t.done:
			timer.Stop()
			t.recovering.Store(false)
			return
		}
		if !t.h2Down.Load() {
			break
		}
		if t.probePrimary() {
			t.h2Down.Store(false)
			stats.RecordH2Recovered()
			log.Info("[TRANSPORT] h2 transport recovered, switching back")
			break
		}
	}
	// 先清标志再复查：清标志与判死之间的窗口里若又发生一次 markH2Down，它的
	// startRecovery 会因为 recovering 仍为 true 而退出，h2 就永久停在 down。
	t.recovering.Store(false)
	if t.h2Down.Load() && !t.closing() {
		t.startRecovery()
	}
}

func (t *Transport) probePrimary() bool {
	timeout := t.cfg.RescueTimeout
	if timeout <= 0 {
		timeout = config.HTTP3RescueTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	stream, err := t.cfg.Primary.Open(ctx, transport.OpenRequest{
		Endpoint: t.cfg.ProbeEndpoint,
		Salt:     t.cfg.ProbeToken,
	})
	if err != nil {
		return false
	}
	defer stream.Close() //nolint:errcheck
	awaiter, ok := stream.(transport.ResponseAwaiter)
	if !ok {
		return true
	}
	return awaiter.AwaitResponse(ctx) == nil
}

func (t *Transport) CloseIdle() {
	t.cfg.Primary.CloseIdle()
	if secondary := t.loadSecondary(); secondary != nil {
		secondary.CloseIdle()
	}
}

func (t *Transport) Close() error {
	t.closeOnce.Do(func() { close(t.done) })
	err := t.cfg.Primary.Close()
	if secondary := t.loadSecondary(); secondary != nil {
		if cerr := secondary.Close(); err == nil {
			err = cerr
		}
	}
	return err
}

func (t *Transport) loadSecondary() transport.Transport {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.secondary
}

func (t *Transport) Stats() transport.TransportStats {
	ts := t.cfg.Primary.Stats()
	secondary := t.loadSecondary()
	if secondary == nil {
		// h3 池是惰性创建的：还没建就仍是待命状态，没有构建能力则明确报 off。
		ts.H3State = "standby"
		if t.cfg.BuildSecondary == nil {
			ts.H3State = "off"
		}
		return ts
	}
	h3 := secondary.Stats()
	ts.H3Conns = h3.Conns
	ts.H3ActiveStreams = h3.ActiveStreams
	switch {
	case t.h3Unsupported.Load():
		ts.H3State = "unsupported"
	case t.h2Down.Load():
		ts.H3State = "active"
	default:
		ts.H3State = "standby"
	}
	return ts
}

// watchStream 把底层流的失效信号转成降级判定：引擎在判死时调 InvalidateConn，读写错误里
// 带 transport.ErrConnRetired 说明这一代连接已作废。两种都只发生一次（由 failover 侧 CAS）。
type watchStream struct {
	inner transport.Stream
	// onDead 由失效信号触发（InvalidateConn / ErrConnRetired）；nil 表示这一侧没有降级动作。
	onDead func(error)
	// onWriteError 只在 h2 侧设置，且只在 bootstrap 记录写出去之前生效：那时还写不进去，
	// 说明这一代连接根本建不起来；bootstrap 之后写失败属于流级收尾（目标先关、服务端
	// handler 返回），是常规事件，判死会误伤整条传输。
	onWriteError func(error)
	// bootstrapped 由代理层在首记录冲刷完成后标记。
	bootstrapped atomic.Bool
}

func (s *watchStream) Read(p []byte) (int, error) {
	n, err := s.inner.Read(p)
	s.observe(err)
	return n, err
}

func (s *watchStream) Write(p []byte) (int, error) {
	n, err := s.inner.Write(p)
	if err != nil && s.onWriteError != nil && !s.bootstrapped.Load() &&
		!errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) {
		// 首记录都写不出去，说明这一代连接建不起来。报成 io.ErrClosedPipe 让代理层换一条流
		// 重试，而 h2 已判死，重试自然落到 h3。错误原文保留在包装里。
		s.onWriteError(err)
		return n, fmt.Errorf("%w: %w", io.ErrClosedPipe, err)
	}
	s.observe(err)
	return n, err
}

func (s *watchStream) CloseWrite() error { return s.inner.CloseWrite() }
func (s *watchStream) Close() error      { return s.inner.Close() }

func (s *watchStream) observe(err error) {
	if err == nil || errors.Is(err, io.EOF) {
		return
	}
	// onDead 为 nil 表示这一侧没有降级动作（h3 救援路径）：连接换代由连接池自己重拨，
	// 这里什么都不做，绝不能对 nil 求值。
	if s.onDead != nil && errors.Is(err, transport.ErrConnRetired) {
		s.onDead(err)
	}
}

func (s *watchStream) AwaitResponse(ctx context.Context) error {
	awaiter, ok := s.inner.(transport.ResponseAwaiter)
	if !ok {
		return nil
	}
	return awaiter.AwaitResponse(ctx)
}

func (s *watchStream) ConnAlive(ctx context.Context) (alive, ok bool) {
	liveness, ok := s.inner.(transport.ConnLiveness)
	if !ok {
		return false, false
	}
	return liveness.ConnAlive(ctx)
}

func (s *watchStream) InvalidateConn() {
	if inv, ok := s.inner.(transport.ConnInvalidator); ok {
		inv.InvalidateConn()
	}
	if s.onDead != nil {
		s.onDead(errInvalidated)
	}
}

func (s *watchStream) MarkBootstrapSent() {
	s.bootstrapped.Store(true)
	if m, ok := s.inner.(transport.BootstrapSentMarker); ok {
		m.MarkBootstrapSent()
	}
}

func (s *watchStream) SlotDraining() bool {
	if d, ok := s.inner.(transport.SlotDrainingStream); ok {
		return d.SlotDraining()
	}
	return false
}

var (
	_ transport.Stream              = (*watchStream)(nil)
	_ transport.ResponseAwaiter     = (*watchStream)(nil)
	_ transport.ConnLiveness        = (*watchStream)(nil)
	_ transport.ConnInvalidator     = (*watchStream)(nil)
	_ transport.BootstrapSentMarker = (*watchStream)(nil)
	_ transport.SlotDrainingStream  = (*watchStream)(nil)
)
