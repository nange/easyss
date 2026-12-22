package connpool

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport"
)

type roundTripResult struct {
	resp *http.Response
	err  error
}

type poolStream struct {
	transport.StreamBase

	w      *io.PipeWriter
	cancel context.CancelFunc
	done   func()
	slot   *transportSlot

	// respReady 在 RoundTrip 结果落定后关闭：Read 与 AwaitResponse 都等它，但只有 Read 消费响应体。
	respReady chan struct{}
	readyOnce sync.Once

	// endpoint/target 只为日志归因，不参与任何调度或协议决策。
	endpoint string
	target   string

	// bootstrapSentAt 是 bootstrap 记录冲刷完成的时刻（UnixNano，0 表示未打戳）。服务端在
	// 拨号源端之前就应答，因此到响应到达的差值就是纯路径 RTT，不含源端耗时。
	bootstrapSentAt atomic.Int64

	// gen 是本流提交请求时所用的那一代连接，由发起 RoundTrip 的 goroutine 在提交前写入。
	gen atomic.Pointer[slotTransport]
	// genRefMu 保护 heldGen/ended/attemptActive：本流持有的那一代 inflight 计数必须等
	// RoundTrip 与流结束都完成后才释放，这样退役代的旧池 Close 不会早于 net/http 的流清理。
	genRefMu      sync.Mutex
	heldGen       *slotTransport
	ended         bool
	attemptActive bool

	// trace 由本流独占。适配器在写出请求之前回报身份（h2 经 IdentityConn，h3 经池按
	// GotConn 的 LocalAddr 解析），因此这条流实际落在哪条连接上不靠猜。
	trace httptrace.ClientTrace
	// conn 是 trace 记录的身份；nil 表示这条流尚未拿到连接，或适配器无法解析身份。
	conn atomic.Pointer[Conn]

	// onResponse 观察响应头（服务端能力发现），nil 表示不观察。
	onResponse func(*http.Response)

	// probe 表示质量探针流：不进入槽位健康、重流与槽位字节统计。
	probe bool

	// liveness 为 nil 时 ConnAlive 报无法判定。
	liveness func(ctx context.Context, gen *slotTransport) (alive, ok bool)

	// slowRTT 为 nil（测试里裸构造的流）时越界样本照常逐条打印。
	slowRTT *slowRTTLogLimiter

	mu      sync.Mutex
	r       io.ReadCloser
	respErr error
	closed  bool

	rtErrMu sync.Mutex
	rtErr   error // RoundTrip 错误，捕获以便在 Write() 中提供更好的诊断

	// heavy 流跟踪：流够格成为 heavy 后标记自己的槽位，使新流避开那条连接。
	startTime   time.Time
	transferred atomic.Int64
	heavyMu     sync.Mutex
	heavyState  atomic.Int32
}

// heavy 流状态机：首次够格时 idle→marked，关闭时 marked→released。互斥锁把每次转换与槽位
// 计数更新配对，因此 Read/Write/Close 怎么交错都不会泄漏计数。
const (
	heavyIdle     int32 = iota // 流从未够格成为 heavy
	heavyMarked                // 已够格：slot.heavy 已递增
	heavyReleased              // 已关闭：若曾标记则 slot.heavy 已递减
)

// 累计下载字节数：计入槽位（健康与轮换信号）和 heavy 检测器；探针流不参与这些统计。
func (s *poolStream) trackRead(n int) {
	if n <= 0 {
		return
	}
	if s.probe || s.slot == nil {
		return
	}
	s.slot.bytesRecv.Add(int64(n))
	s.countConnBytes(n)
	s.accumulate(n)
}

// 中间设备按任一方向的总字节数限速，上传密集的连接也必须触发轮换。
func (s *poolStream) trackWrite(n int) {
	if n <= 0 {
		return
	}
	if s.probe || s.slot == nil {
		return
	}
	s.countConnBytes(n)
	s.accumulate(n)
}

// 连接令牌支持连接级统计时优先记到该连接，避免同代旧连接上的流污染新连接的字节预算。
func (s *poolStream) countConnBytes(n int) {
	if conn := s.conn.Load(); conn != nil && conn.AddBytes(int64(n)) {
		return
	}
	s.slot.connBytes.Add(int64(n))
}

// 首次够格时标记槽位：跨越快速大小阈值，或存活足够久且承载了慢速阈值。
func (s *poolStream) accumulate(n int) {
	if s.slot == nil || n <= 0 {
		return
	}
	total := s.transferred.Add(int64(n))
	if s.heavyState.Load() != heavyIdle {
		return
	}
	fast := total >= config.HeavyStreamThresholdBytes
	slow := total >= config.HeavyStreamSlowThresholdBytes &&
		time.Since(s.startTime) >= config.HeavyStreamMinAge
	if !fast && !slow {
		return
	}
	s.heavyMu.Lock()
	defer s.heavyMu.Unlock()
	if s.heavyState.CompareAndSwap(heavyIdle, heavyMarked) {
		s.slot.heavy.Add(1)
	}
}

// 每条流恰好释放一次槽位的 heavy 标记；它与 accumulate 可能并发。
func (s *poolStream) releaseHeavy() {
	if s.slot == nil {
		return
	}
	s.heavyMu.Lock()
	defer s.heavyMu.Unlock()
	switch s.heavyState.Load() {
	case heavyMarked:
		s.heavyState.Store(heavyReleased)
		s.slot.heavy.Add(-1)
	case heavyIdle:
		s.heavyState.Store(heavyReleased)
	}
}

func (s *poolStream) setRoundTripErr(err error) {
	s.rtErrMu.Lock()
	s.rtErr = err
	s.rtErrMu.Unlock()
}

func (s *poolStream) MarkBootstrapSent() {
	s.bootstrapSentAt.Store(time.Now().UnixNano())
}

func (s *poolStream) Read(p []byte) (int, error) {
	// Close 会取消请求，使 RoundTrip 返回并落定结果。
	if s.respReady != nil {
		<-s.respReady
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	r := s.r
	respErr := s.respErr
	s.mu.Unlock()

	if r == nil {
		s.done()
		if respErr != nil {
			return 0, s.wrapRetired(respErr)
		}
		return 0, io.EOF
	}

	n, err := r.Read(p)
	if n > 0 {
		s.trackRead(n)
	}
	if err != nil {
		s.done()
		err = s.wrapRetired(err)
	}
	return n, err
}

func (s *poolStream) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	if n > 0 {
		s.trackWrite(n)
	}
	if err != nil {
		s.done()
		if errors.Is(err, io.ErrClosedPipe) {
			if rtErr := s.awaitRoundTripErr(); rtErr != nil {
				// 同时包裹两个错误，调用方仍能匹配 io.ErrClosedPipe 做重试决策。
				return n, s.wrapRetired(fmt.Errorf("%w: %w", io.ErrClosedPipe, rtErr))
			}
		}
		return n, s.wrapRetired(err)
	}
	return n, err
}

// writeErrSettleTimeout 是写方被管道关闭唤醒后等结果落定的上限。
const writeErrSettleTimeout = 100 * time.Millisecond

// awaitRoundTripErr 等结果落定后回读 RoundTrip 的错误。管道可能被两个地方关闭：我们自己的
// CloseWithError（结果已先落定），以及 h2 传输层在非 2xx 响应到达时关闭请求体（结果还没
// 落定）。写方在这两种情况下拿到的都是裸 ErrClosedPipe，没有结果就分不清"服务端拒绝"与
// "连接坏了"。等待有界：RoundTrip 永远不返回时退回原错误。
func (s *poolStream) awaitRoundTripErr() error {
	if s.respReady != nil {
		timer := time.NewTimer(writeErrSettleTimeout)
		defer timer.Stop()
		select {
		case <-s.respReady:
		case <-timer.C:
		}
	}
	s.rtErrMu.Lock()
	defer s.rtErrMu.Unlock()
	return s.rtErr
}

// 给连接代已作废的读写错误加上 transport.ErrConnRetired：判死与池的自然回收都会换代，
// 代不一致即说明这条流不可能再健康。io.EOF 是正常结束，不能包装。
func (s *poolStream) wrapRetired(err error) error {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, transport.ErrConnRetired) ||
		errors.Is(err, transport.ErrPoolRetired) || errors.Is(err, transport.ErrDialRetired) {
		return err
	}
	gen := s.gen.Load()
	if gen == nil || s.slot == nil || s.slot.generation() == gen {
		return err
	}
	return fmt.Errorf("%w: %w", transport.ErrConnRetired, err)
}

// 流若已在上层被放弃，响应体不会有人读取，必须在这里关闭，避免遗留一条无人读取的流。
func (s *poolStream) deliver(res roundTripResult) {
	// 探针流也观察响应头：h2 的 /v3/probe 响应同样携带 Alt-Svc，升级后的后台复核需要它
	// 保持宣告不过期；RTT/字节质量仍由 s.probe 排除在统计之外。
	if res.resp != nil && s.onResponse != nil {
		s.onResponse(res.resp)
	}
	var body io.ReadCloser
	if res.resp != nil {
		body = res.resp.Body
	}
	s.mu.Lock()
	s.r = body
	s.respErr = res.err
	if s.closed && s.r != nil {
		_ = s.r.Close()
		s.r = nil
		if s.respErr == nil {
			s.respErr = io.ErrClosedPipe
		}
	}
	s.mu.Unlock()

	s.setRoundTripErr(res.err)
	if res.err == nil && res.resp != nil && !s.probe {
		// 在结果落定的时刻采样，避免把代理层的等待与调度算进路径 RTT。
		if t0 := s.bootstrapSentAt.Load(); t0 > 0 {
			d := time.Since(time.Unix(0, t0))
			stats.RecordRTT(d)
			// 越界样本额外记 Warn 并限流：平均值只能看出变慢，日志回答是谁慢。
			s.slowRTT.log(d, slowRTTSample{
				source:   slowRTTSourceStream,
				endpoint: s.endpoint,
				target:   s.target,
				slot:     s.slot,
			})
		}
	}
	s.readyOnce.Do(func() { close(s.respReady) })
}

func (s *poolStream) roundTripErr() error {
	s.rtErrMu.Lock()
	defer s.rtErrMu.Unlock()
	return s.wrapRetired(s.rtErr)
}

// 服务端以非 200 拒绝握手同样是结果已就绪，重试决策不应把它当作网络故障。
func (s *poolStream) AwaitResponse(ctx context.Context) error {
	if s.respReady == nil {
		return nil
	}
	select {
	case <-s.respReady:
		if err := s.roundTripErr(); err != nil && !transport.IsHandshakeRejected(err) {
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ok=false 表示无法判定：未配置探测令牌、尚未绑定连接身份，或 HEAD 只能落在同代的另一条
// 连接上。探测只在流实际使用的连接仍是这一代当前连接、且探测期间身份未变时采信。
func (s *poolStream) ConnAlive(ctx context.Context) (alive, ok bool) {
	if s.liveness == nil {
		return false, false
	}
	gen := s.gen.Load()
	if gen == nil {
		return false, false
	}
	conn := s.conn.Load()
	if conn == nil || gen.conn.Load() != conn {
		// 同代重拨已经换了当前连接：对池当前连接的 HEAD 成功能证明另一条连接可用，
		// 不能证明本流所在的旧连接可用；反过来也是一样。此时把结论交给调用方的
		// InvalidateConn 兜底，它按本流身份精确失效。
		return false, false
	}
	alive, ok = s.liveness(ctx, gen)
	if !ok || ctx.Err() != nil || gen.conn.Load() != conn {
		// 探测期间发生重拨或探测预算到期：HEAD 可能落在替代连接上或没有结论，
		// 不能把结果归因给本流所在的连接。
		return false, false
	}
	return alive, ok
}

// GotConn 在写出请求前触发。一次 RoundTrip 可能因 errClientConnUnusable 带未读 body
// 重试并再次触发，记最后一条：那才是这条流实际承载在的那条连接。h3 的 GotConn 回报
// 适配器自己的 net.Conn，由该代的池按连接身份解析出令牌。
func (s *poolStream) noteConn(info httptrace.GotConnInfo) {
	if ic, ok := info.Conn.(IdentityConn); ok {
		if tok := ic.TransportConn(); tok != nil {
			s.conn.Store(tok)
		}
		return
	}
	gen := s.gen.Load()
	if gen == nil || gen.pool == nil {
		return
	}
	resolver, ok := gen.pool.(ConnResolver)
	if !ok {
		return
	}
	if tok := resolver.ResolveConn(info.Conn); tok != nil {
		s.conn.Store(tok)
	}
}

// beginAttempt 在提交 RoundTrip 前把本流计入这一代的在飞数；流已结束则不计数。
// 计数由 afterRoundTrip 在入口拒绝改投新一代或流已结束时释放，否则由 finish 在流结束时释放。
func (s *poolStream) beginAttempt(gen *slotTransport) {
	if gen == nil {
		return
	}
	var old *slotTransport
	s.genRefMu.Lock()
	if s.ended {
		s.genRefMu.Unlock()
		return
	}
	if s.heldGen != gen {
		old = s.heldGen
		s.heldGen = gen
		gen.inflight.Add(1)
	}
	s.attemptActive = true
	s.genRefMu.Unlock()
	if old != nil {
		old.inflight.Add(-1)
		old.closeRetiredIfDrained()
	}
}

// afterRoundTrip 在 RoundTrip 返回后清除进行中标记：入口拒绝改投新一代（release=true）时
// 立刻释放本代计数；流在 RoundTrip 期间已被调用方结束（ended）时也在这里补释放——最后
// 一步必须发生在 RoundTrip 返回之后，旧池的 Close 才不会早于 net/http 对流/连接的清理。
func (s *poolStream) afterRoundTrip(release bool) {
	var gen *slotTransport
	s.genRefMu.Lock()
	s.attemptActive = false
	if s.heldGen != nil && (release || s.ended) {
		gen = s.heldGen
		s.heldGen = nil
	}
	s.genRefMu.Unlock()
	if gen != nil {
		gen.inflight.Add(-1)
		gen.closeRetiredIfDrained()
	}
}

// finish 标记流已结束并释放它持有的代计数；若 RoundTrip 仍在进行，计数改由
// afterRoundTrip 在它返回后释放。
func (s *poolStream) finish() {
	var gen *slotTransport
	s.genRefMu.Lock()
	s.ended = true
	if !s.attemptActive && s.heldGen != nil {
		gen = s.heldGen
		s.heldGen = nil
	}
	s.genRefMu.Unlock()
	if gen != nil {
		gen.inflight.Add(-1)
		gen.closeRetiredIfDrained()
	}
}

// RetireConn 只退役本流提交时的那一代，不关闭任何连接：旧代不再接收新流或新拨号，
// 本流的下一次 Open 落在新一代，旧连接上的其他在飞流继续运行。返回 false 表示流还没
// 提交、槽位已封存或没有可换的新代，调用方需走兜底。
func (s *poolStream) RetireConn() bool {
	gen := s.gen.Load()
	if s.slot == nil || gen == nil {
		return false
	}
	return s.slot.retireConnForRetry(gen)
}

// 身份来自 GotConn，是本流最后一次尝试落到的连接：本流自己重试换到的连接会被关（那正是
// 实际承载它的那条），其他流拨出的替代者不受影响。尚未拿到连接或适配器无法解析身份时，
// 才退回按代失效。
func (s *poolStream) InvalidateConn() bool {
	gen := s.gen.Load()
	if s.slot == nil || gen == nil {
		return false
	}
	if conn := s.conn.Load(); conn != nil {
		if conn.invalidationClaimed() {
			return true
		}
		if s.slot.invalidateConnIf(gen, conn, "stream dead") {
			return true
		}
		// 并发流已经认领并关闭了同一条连接：对本流而言同样是已失效，不能退回全局回收。
		return conn.invalidationClaimed()
	}
	return s.slot.invalidatePool(gen, "stream dead")
}

func (s *poolStream) CloseWrite() error {
	return s.w.Close()
}

func (s *poolStream) Close() error {
	defer s.done()
	s.cancel()
	_ = s.w.Close()

	s.mu.Lock()
	s.closed = true
	// 结果已交付但无人读取（判死重试、上层取消）时关闭它，避免遗留一条 HTTP 流；
	// 结果迟到的情形由 deliver 处理。
	r := s.r
	s.r = nil
	if s.respErr == nil {
		s.respErr = io.ErrClosedPipe
	}
	s.mu.Unlock()

	if r != nil {
		return r.Close()
	}
	return nil
}

var (
	_ transport.Stream = (*poolStream)(nil)
)

// 代理层据此用 relay.BidirectionalWithDrain 提前关闭空闲流，使 keep-alive 与半关闭连接
// 无法推迟轮换。
func (s *poolStream) SlotDraining() bool {
	return s.slot != nil && (s.slot.expiring.Load() || s.slot.degraded.Load())
}
