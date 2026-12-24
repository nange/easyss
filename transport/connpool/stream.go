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
	w      *io.PipeWriter
	cancel context.CancelFunc
	done   func()
	slot   *transportSlot
	// terminal 只表示数据面尝试已经结束；连接故障证据独立于它，不随后续错误次数变化。
	terminal atomic.Uint32
	// localEnded 表示本流已确定不会再产生连接故障证据（正常 EOF、取消、拒绝或流级结果）。
	// 它与 terminal 不同：首个普通错误只结束数据面，不能关闭连接级证据。
	localEnded atomic.Bool
	// cancelSource 记录首次取消请求上下文的来源。context.Canceled 本身不能区分调用方取消、
	// 流内 I/O 收尾与正常结果，需与 localEnded/retainFailure 一起判定。
	cancelSource atomic.Uint32
	// evidence 是适配器判定出站 RST 是否只是本地收尾流量的流级状态。
	evidence *streamEvidence
	// external 停止父上下文与传输关闭的 AfterFunc；等待所有者结论的流延后到收尾。
	external *externalWatches

	failureObsMu     sync.Mutex
	failureObservers map[*poolFailureObserver]struct{}
	failureDone      bool
	failureResult    error
	retainFailure    atomic.Bool
	watchMu          sync.Mutex
	watchClosed      bool
	watchedToken     *Conn
	watchStop        func()
	retainTimer      atomic.Pointer[time.Timer]
	retentionWindow  time.Duration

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
	// leaseMu 保护 heldGen/attemptActive/ended：租约覆盖 RoundTrip 与整条流的生命周期，
	// 最后一步必须在 RoundTrip 返回且流结束后释放，旧池才不会在仍被引用时关闭。
	leaseMu       sync.Mutex
	heldGen       *slotTransport
	attemptActive bool
	ended         bool

	// trace 由本流独占。适配器在写出请求之前经池的 ResolveConn 回报身份，这条流实际
	// 落在哪条连接上不靠猜。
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

const (
	streamActive uint32 = iota
	streamEnded
)

type cancelSource uint32

const (
	cancelSourceNone cancelSource = iota
	// cancelSourceInternal 是流内 I/O 收尾为唤醒阻塞调用而取消请求上下文。
	cancelSourceInternal
	// cancelSourceExternal 是调用方 Close、父上下文或传输关闭引起的取消。
	cancelSourceExternal
	// cancelSourceLocalResult 是正常 EOF、流级结果或所有者正常终态引起的收尾。
	cancelSourceLocalResult
)

const connectionFailureRetention = 30 * time.Second

type poolFailureObserver struct {
	fn func(error)
}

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

// 拿到连接身份后记到该连接令牌，避免同代旧连接上的流污染新连接的字节预算；拿到身份前
// 的字节只记在槽位上，作为无法归属时的轮换兜底。
func (s *poolStream) countConnBytes(n int) {
	if conn := s.conn.Load(); conn != nil {
		conn.AddBytes(int64(n))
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

// endLocally 登记确定性的本地收尾（正常 EOF、调用方取消、流级结果）；这些结果不需要
// 再等待连接所有者结论。所有者已确认故障后的本地结果不能反过来压制已确认结论，
// 因此 localEnded 只在故障尚未确认时置位。
func (s *poolStream) endLocally() {
	s.markCancelSource(cancelSourceLocalResult)
	s.retainFailure.Store(false)
	s.terminal.CompareAndSwap(streamActive, streamEnded)
	s.stopConnectionWatch()
}

func (s *poolStream) markCancelSource(src cancelSource) {
	s.cancelSource.CompareAndSwap(uint32(cancelSourceNone), uint32(src))
}

func (s *poolStream) cancelWithSource(src cancelSource) {
	s.markCancelSource(src)
	s.cancel()
}

// cancelForTeardown 由 done 的收尾路径调用；显式 Close/外部取消已登记来源时不会覆盖。
func (s *poolStream) cancelForTeardown() {
	s.cancelWithSource(cancelSourceInternal)
}

// connectionFailureDelivered 报告连接所有者的故障结论是否已送达本流。调用方必须在
// 退订返回后读取：令牌已终结时退订会同步补送故障，未终结时退订已保证不会再有故障。
func (s *poolStream) connectionFailureDelivered() bool {
	s.failureObsMu.Lock()
	defer s.failureObsMu.Unlock()
	return s.failureDone && s.failureResult != nil
}

func (s *poolStream) markLocalEnded() {
	if s.evidence != nil {
		s.evidence.markLocalEnded()
	}
	s.localEnded.Store(true)
}

func (s *poolStream) stopExternalWatches() {
	if s.external != nil {
		s.external.stopAll()
	}
}

// awaitingVerdict 报告数据面已结束、仍在等待连接所有者终态以保留证据。
func (s *poolStream) awaitingVerdict() bool {
	if s.localEnded.Load() {
		return false
	}
	tok := s.conn.Load()
	return s.retainFailure.Load() && tok != nil && !tok.Ended()
}

// cancelFromExternal 登记一次调用方/父上下文（或传输关闭）的取消：这是明确的本地结束，
// 即使流还在等待所有者终态，后续到达的故障证据也不得再改判本流。
func (s *poolStream) cancelFromExternal() {
	s.markCancelSource(cancelSourceExternal)
	s.endLocally()
	s.cancel()
}

// finishFailureSignal 通知已确认的连接故障；流自身正常收尾时传 nil，只结束订阅。
func (s *poolStream) finishFailureSignal(cause error) {
	if cause != nil && !transport.IsConnectionFailure(cause) {
		cause = &transport.ConnectionFailureError{Cause: cause}
	}
	if timer := s.retainTimer.Swap(nil); timer != nil {
		timer.Stop()
	}
	s.failureObsMu.Lock()
	if s.failureDone {
		s.failureObsMu.Unlock()
		return
	}
	s.failureDone = true
	s.failureResult = cause
	observers := s.failureObservers
	s.failureObservers = nil
	s.failureObsMu.Unlock()
	if cause != nil {
		for observer := range observers {
			observer.fn(cause)
		}
	}
}

// OnConnectionFailure 供 failover 注册故障回调；确认故障时同步调用，正常收尾只释放订阅。
func (s *poolStream) OnConnectionFailure(fn func(error)) (stop func()) {
	if fn == nil {
		return func() {}
	}
	observer := &poolFailureObserver{fn: fn}
	s.failureObsMu.Lock()
	if s.failureDone {
		cause := s.failureResult
		s.failureObsMu.Unlock()
		if cause != nil {
			fn(cause)
		}
		return func() {}
	}
	if s.failureObservers == nil {
		s.failureObservers = make(map[*poolFailureObserver]struct{})
	}
	s.failureObservers[observer] = struct{}{}
	s.failureObsMu.Unlock()
	return func() {
		s.failureObsMu.Lock()
		delete(s.failureObservers, observer)
		s.failureObsMu.Unlock()
	}
}

func (s *poolStream) retainFailureForError(err error) {
	if err == nil || transport.IsConnectionFailure(err) || s.localEnded.Load() ||
		s.streamResultEndsEvidence(err) {
		return
	}
	if tok := s.conn.Load(); tok != nil && tok.Failure() == nil && !tok.Ended() {
		// 正常半关闭必须同时满足：已拿到成功响应头、协议层无未完成流、写端只看到裸
		// 管道关闭。缺少任一条件都可能只是观测滞后，仍需等待连接所有者终态。
		if err == io.ErrClosedPipe && tok.ActiveStreams() == 0 && s.responseDeliveredOK() {
			return
		}
		s.retainFailure.Store(true)
	}
}

func (s *poolStream) responseDeliveredOK() bool {
	if s.respReady == nil {
		return false
	}
	select {
	case <-s.respReady:
	default:
		return false
	}
	return s.roundTripErr() == nil
}

func (s *poolStream) watchConn(tok *Conn) {
	if tok == nil {
		return
	}
	s.watchMu.Lock()
	if s.watchClosed {
		s.watchMu.Unlock()
		return
	}
	if s.watchedToken == tok {
		s.watchMu.Unlock()
		return
	}
	oldStop := s.watchStop
	s.watchStop = tok.OnEnded(func(cause error) {
		if cause != nil {
			s.retainFailure.Store(false)
			s.finishFailureSignal(cause)
			s.stopExternalWatches()
			return
		}
		if s.localEnded.Load() {
			// 流已收尾且当前连接正常结束：不会再重试到替代连接，可以结束等待。
			s.finishFailureSignal(nil)
			s.stopExternalWatches()
		} else if s.terminal.Load() == streamEnded && s.retainFailure.Swap(false) {
			// 等待结论的流得到正常终态：结论已定，不再改判为本地取消或故障。
			s.markLocalEnded()
			s.finishFailureSignal(nil)
			s.stopExternalWatches()
		}
		// 旧 token 正常结束不代表仍在飞、可能重试到替代连接的流可以结束等待。
	})
	s.watchedToken = tok
	s.watchMu.Unlock()
	if oldStop != nil {
		oldStop()
	}
}

func (s *poolStream) stopConnectionWatch() {
	s.watchMu.Lock()
	if s.watchClosed {
		s.watchMu.Unlock()
		return
	}
	s.watchClosed = true
	stop := s.watchStop
	s.watchStop = nil
	s.watchedToken = nil
	timer := s.retainTimer.Swap(nil)
	s.watchMu.Unlock()
	if timer != nil {
		timer.Stop()
	}
	if stop != nil {
		stop()
	}
	if !s.connectionFailureDelivered() {
		if stop != nil {
			// 退订是线性化点：退订成功且未补送故障，说明本地结论先于后续故障。
			s.markLocalEnded()
		} else if tok := s.conn.Load(); tok != nil && tok.Failure() != nil {
			// 尚无订阅（例如 noteConn 写入令牌与注册之间被 Close 抢先）：令牌既有
			// 故障必须补送，不能因没有 watcher 可退订就当成没有故障。
			s.finishFailureSignal(tok.Failure())
		} else {
			// 无订阅且令牌尚未确认故障：以本次检查为线性化点，本地结论先到。
			s.markLocalEnded()
		}
	}
	s.finishFailureSignal(nil)
	s.stopExternalWatches()
}

func (s *poolStream) armRetentionTimeout() {
	s.watchMu.Lock()
	if s.watchClosed || s.watchStop == nil || s.retainTimer.Load() != nil {
		s.watchMu.Unlock()
		return
	}
	delay := s.retentionWindow
	if delay <= 0 {
		delay = connectionFailureRetention
	}
	s.retainTimer.Store(time.AfterFunc(delay, func() { s.stopConnectionWatch() }))
	s.watchMu.Unlock()
}

func (s *poolStream) watchedTokenEnded() bool {
	s.watchMu.Lock()
	defer s.watchMu.Unlock()
	return s.watchedToken != nil && s.watchedToken.Ended()
}

func (s *poolStream) streamResultEndsEvidence(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, transport.ErrPoolRetired) || errors.Is(err, transport.ErrDialRetired) ||
		errors.Is(err, transport.ErrInternalDialTimeout) ||
		transport.IsHandshakeRejected(err) || transport.IsServerAnsweredWithPage(err) ||
		transport.IsProbeContentTypeMismatch(err) {
		return true
	}
	gen := s.gen.Load()
	if gen == nil || gen.pool == nil {
		return false
	}
	classifier, ok := gen.pool.(interface{ IsStreamResult(error) bool })
	return ok && classifier.IsStreamResult(err)
}

// finishError 只结束数据面，不再用首个错误决定连接归因。连接故障是连接所有者的独立事实：
// 已确认的故障优先于流级分类和调用方取消；故障确认前已发生的本地收尾不会被后续证据改判。
func (s *poolStream) finishError(err error) error {
	if err == nil {
		return nil
	}
	if transport.IsConnectionFailure(err) {
		return err
	}
	if s.localEnded.Load() {
		return err
	}
	if tok := s.conn.Load(); tok != nil && tok.Failure() != nil {
		return &transport.ConnectionFailureError{Cause: err}
	}
	if s.streamResultEndsEvidence(err) {
		if s.retainFailure.Load() && isContextCancel(err) && s.cancellationIsTeardown() {
			// 内部 I/O 收尾或等待结论期间的收尾会把错误变成 context.Canceled；
			// 取消不是新的流级结果，保留监听等待连接所有者终态。
			s.terminal.CompareAndSwap(streamActive, streamEnded)
			return err
		}
		s.endLocally()
		return err
	}
	s.terminal.CompareAndSwap(streamActive, streamEnded)
	// 这是尚未归因的普通错误。保留到连接所有者给出终态，避免调用方立刻 Close
	// 时错过紧随其后的故障证据。
	s.retainFailureForError(err)
	return err
}

func isContextCancel(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func (s *poolStream) cancellationIsTeardown() bool {
	switch cancelSource(s.cancelSource.Load()) {
	case cancelSourceInternal, cancelSourceExternal:
		return true
	case cancelSourceNone:
		// 未登记的取消只可能是尚未进入收尾登记的外部取消，保留状态决定是否继续等待。
		return s.retainFailure.Load()
	default:
		return false
	}
}

func (s *poolStream) Read(p []byte) (int, error) {
	// Close 会取消请求，使 RoundTrip 返回并落定结果。
	if s.respReady != nil {
		<-s.respReady
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, s.finishError(io.ErrClosedPipe)
	}
	r := s.r
	respErr := s.respErr
	s.mu.Unlock()

	if r == nil {
		if respErr != nil {
			err := s.finishError(respErr)
			s.done()
			return 0, err
		}
		s.endLocally()
		s.done()
		return 0, io.EOF
	}

	n, err := r.Read(p)
	if n > 0 {
		s.trackRead(n)
	}
	if err != nil {
		if errors.Is(err, io.EOF) {
			s.endLocally()
		} else {
			err = s.finishError(err)
		}
		s.done()
	}
	return n, err
}

func (s *poolStream) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	if n > 0 {
		s.trackWrite(n)
	}
	if err != nil {
		if errors.Is(err, io.ErrClosedPipe) {
			if rtErr := s.awaitRoundTripErr(); rtErr != nil {
				// 同时包裹两个错误，调用方仍能匹配 io.ErrClosedPipe 做重试决策。
				err = fmt.Errorf("%w: %w", io.ErrClosedPipe, rtErr)
			}
		}
		err = s.finishError(err)
		s.done()
		return n, err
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
	s.retainFailureForError(res.err)
	if res.err == nil && res.resp != nil && !s.probe {
		// 在结果落定的时刻采样，避免把会话层的等待与调度算进路径 RTT。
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
	return s.rtErr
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

// ok=false 表示无法判定：未配置探测令牌、尚未绑定连接身份，HEAD 只能落在同代的另一条
// 连接上，或这一代已不是槽位当前活动代。探测只在流实际使用的连接仍是这一代当前连接、
// 这一代仍是当前活动代且探测期间身份未变时采信。
func (s *poolStream) ConnAlive(ctx context.Context) (alive, ok bool) {
	if s.liveness == nil {
		return false, false
	}
	gen := s.gen.Load()
	if gen == nil {
		return false, false
	}
	if s.slot == nil || !s.slot.isCurrentActive(gen) {
		// 这一代已软退役：旧连接可能仍在承载其他租约流，不能拿它的探活结果做硬失效。
		return false, false
	}
	conn := s.conn.Load()
	if conn == nil || gen.conn.Load() != conn {
		// 同代重拨已经换了当前连接：对池当前连接的 HEAD 成功能证明另一条连接可用，
		// 不能证明本流所在的旧连接可用；反过来也是一样。此时把结论交给调用方的
		// Abort(AbortDead) 兜底，它按本流身份精确失效。
		return false, false
	}
	alive, ok = s.liveness(ctx, gen)
	if !ok || ctx.Err() != nil || gen.conn.Load() != conn || !s.slot.isCurrentActive(gen) {
		// 探测期间发生重拨或探测预算到期：HEAD 可能落在替代连接上或没有结论，
		// 不能把结果归因给本流所在的连接。
		return false, false
	}
	return alive, ok
}

// GotConn 在写出请求前触发。一次 RoundTrip 可能因 errClientConnUnusable 带未读 body
// 重试并再次触发，记最后一条：那才是这条流实际承载在的那条连接。连接身份只经池的
// ResolveConn 一个通道解析，h2 由 trackedConn 返回令牌，h3 按 fakeConn 解析。
func (s *poolStream) noteConn(info httptrace.GotConnInfo) {
	if info.Conn == nil {
		return
	}
	gen := s.gen.Load()
	if gen == nil || gen.pool == nil {
		return
	}
	if tok := gen.pool.ResolveConn(info.Conn); tok != nil {
		s.conn.Store(tok)
		s.watchConn(tok)
	}
}

// beginAttempt 记录本次 RoundTrip 使用的租约。租约由槽位的 acquireGeneration 原子
// 登记，这里只接管本流对它的释放责任。
func (s *poolStream) beginAttempt(gen *slotTransport) {
	s.leaseMu.Lock()
	s.heldGen = gen
	s.attemptActive = true
	s.leaseMu.Unlock()
}

// endAttempt 在 RoundTrip 返回后结束本次尝试。入口拒绝（release=true）时立即归还
// 租约给下一次尝试；否则保留到流结束，或若流已结束则在这里补释放。
func (s *poolStream) endAttempt(release bool) {
	var gen *slotTransport
	s.leaseMu.Lock()
	s.attemptActive = false
	if s.heldGen != nil && (release || s.ended) {
		gen = s.heldGen
		s.heldGen = nil
	}
	s.leaseMu.Unlock()
	if gen != nil {
		gen.slot.releaseLease(gen)
	}
}

// finish 标记流已结束并归还仍由本流持有的租约；RoundTrip 仍在进行时，释放延迟到
// endAttempt，确保 HTTP 栈完成收尾前旧池不会被关闭。
func (s *poolStream) finish() {
	var gen *slotTransport
	s.leaseMu.Lock()
	s.ended = true
	if !s.attemptActive && s.heldGen != nil {
		gen = s.heldGen
		s.heldGen = nil
	}
	s.leaseMu.Unlock()
	if gen != nil {
		gen.slot.releaseLease(gen)
	}
}

// Abort 按 disposition 治理本流所用的连接；两种动作分别只退役一代或失效一条连接，
// 不关闭仍承载其他在飞流的旧连接。返回 false 表示没有实际治理到连接，调用方需走兜底。
func (s *poolStream) Abort(disposition transport.AbortDisposition) bool {
	switch disposition {
	case transport.AbortDead:
		return s.invalidateConn()
	case transport.AbortUnresponsive:
		return s.retireConn()
	default:
		return false
	}
}

// retireConn 只退役本流提交时的那一代，不关闭任何连接：旧代不再接收新流或新拨号，
// 本流的下一次 Open 落在新一代，旧连接上的其他在飞流继续运行。返回 false 表示流还没
// 提交、槽位已封存或没有可换的新代，调用方需走兜底。
func (s *poolStream) retireConn() bool {
	gen := s.gen.Load()
	if s.slot == nil || gen == nil {
		return false
	}
	return s.slot.retireConnForRetry(gen)
}

// invalidateConn 的身份来自 GotConn，是本流最后一次尝试落到的连接：本流自己重试换到的
// 连接会被关（那正是实际承载它的那条），其他流拨出的替代者不受影响。尚未拿到连接或适配器
// 无法解析身份时，才退回按代失效。
func (s *poolStream) invalidateConn() bool {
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
		// 并发流已经认领关闭了同一连接，或已让本流所用的一代退役（h3 同代多连接时另一条流
		// 失效了当前连接并推进了换代）：对本流而言都已处理，不能退回全局 CloseIdle。
		return conn.invalidationClaimed() || !s.slot.isCurrentActive(gen)
	}
	if s.slot.invalidatePool(gen, "stream dead") {
		return true
	}
	// 没有精确连接身份时同样：本代已被其他流退役就说明兜底治理已由对方完成。
	return !s.slot.isCurrentActive(gen)
}

func (s *poolStream) CloseWrite() error {
	return s.w.Close()
}

func (s *poolStream) Close() error {
	s.terminal.CompareAndSwap(streamActive, streamEnded)
	tok := s.conn.Load()
	confirmed := tok != nil && tok.Failure() != nil
	awaiting := s.awaitingVerdict()
	s.markCancelSource(cancelSourceExternal)
	// 所有者已确认故障或流正在等待终态时，Close 只是调用方停止数据面；不能标成本地结论，
	// 否则后续错误会吞掉已确认或即将到达的故障。
	if !confirmed && !awaiting {
		// 先停止订阅再发布本地结论，避免本地已结束的可见状态与迟到故障通知并存。
		s.stopConnectionWatch()
	} else if !s.retainFailure.Load() || s.watchedTokenEnded() {
		s.stopConnectionWatch()
	} else {
		s.armRetentionTimeout()
	}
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
	_ transport.Attempt = (*poolStream)(nil)
)

// Draining 让中继用 relay.BidirectionalWithDrain 提前关闭空闲流，使 keep-alive 与半关闭
// 连接无法推迟轮换。
func (s *poolStream) Draining() bool {
	return s.slot != nil && (s.slot.expiring.Load() || s.slot.degraded.Load())
}
