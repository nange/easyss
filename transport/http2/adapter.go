package http2

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	xhttp2 "golang.org/x/net/http2"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/connpool"
	"github.com/nange/easyss/v3/transport/internal/browser"
)

// Config 是 h2 适配器的输入：调度参数交给 connpool，这里只管 uTLS 与拨号。
type Config struct {
	ServerURL         string
	TLSConfig         *utls.Config
	MaxSlotCount      int
	StreamThreshold   int
	PrioritySlotRatio float64
	// Timeouts 由调用方派生：Base 派生空闲与 h2 ping，Dial 是单次 TCP 拨号上限，
	// IdleConn 是连接空闲阈值（net/http 自发计时器已禁用，空闲回收走上层 CloseIdle
	// 周期与证据闸门；仍用于挂起淘汰判定），ConnLifetime 是轮换前的最大存活时长。
	// 零值只由 config.Timeouts.Normalize 填充。
	Timeouts     config.Timeouts
	ConnMaxBytes int64 // 轮换前连接在任一方向承载的最大字节数（0 表示默认值）
	DialContext  func(ctx context.Context, network, addr string) (net.Conn, error)
	// ProbeToken 是 /v3/probe 的能力令牌（由主密钥派生）；为空则禁用主动探测。
	ProbeToken string
	// OnResponse 观察响应头；nil 表示不观察。
	OnResponse func(*http.Response)
	// closeHook 仅用于测试在连接关闭取证前制造确定的调度窗口，生产为 nil。
	closeHook func()
}

// New 构建 HTTP/2 传输。nil 的 TLSConfig 会让拨号 panic，直接拒绝。
func New(cfg Config) (transport.Transport, error) {
	if cfg.TLSConfig == nil {
		return nil, errors.New("http2: TLSConfig is required")
	}

	dialContext := cfg.DialContext
	if dialContext == nil {
		dialContext = defaultDialContext
	}
	timeouts := cfg.Timeouts.Normalize()

	return connpool.NewH2(connpool.H2Config{
		Factory: &factory{
			tlsCfg:    cfg.TLSConfig,
			timeouts:  timeouts,
			dial:      dialContext,
			closeHook: cfg.closeHook,
		},
		ServerURL:         cfg.ServerURL,
		MaxSlotCount:      cfg.MaxSlotCount,
		StreamThreshold:   cfg.StreamThreshold,
		PrioritySlotRatio: cfg.PrioritySlotRatio,
		Timeouts:          timeouts,
		ConnMaxBytes:      cfg.ConnMaxBytes,
		ProbeToken:        cfg.ProbeToken,
		UserAgent:         browser.ChromeUserAgent(),
		OnResponse:        cfg.OnResponse,
	})
}

// factory 为引擎的每个槽位造一代 net/http 池。
type factory struct {
	tlsCfg    *utls.Config
	timeouts  config.Timeouts
	dial      func(context.Context, string, string) (net.Conn, error)
	closeHook func()
}

func (f *factory) NewPool(g connpool.Gen) connpool.Pool {
	gate := &dialGate{}
	gate.beforeClose = f.closeHook
	return &netHTTPPool{
		t:    buildTransportWithGate(g, gate, f.tlsCfg, f.timeouts, f.dial),
		gate: gate,
	}
}

// dialGate 串行化旧池退役与收尾登记的临界区：退役之后不得再启动拨号，也不能把
// 已经完成握手的连接登记回旧代。conns 记录仍由 net/http 持有的连接，Close 时需要
// 越过 net/http 的异步流清理直接关闭它们。
type dialGate struct {
	mu          sync.Mutex
	retired     bool
	conns       map[*trackedConn]struct{}
	beforeClose func()
	dialCtx     context.Context
	dialCancel  context.CancelFunc
	dials       sync.WaitGroup
}

func (g *dialGate) retire() {
	g.mu.Lock()
	g.retired = true
	g.mu.Unlock()
}

func (g *dialGate) allowsDial() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.retired
}

// beginDial 登记一次进行中的拨号并返回关闭时会被取消的上下文。Add 与 Wait 由 g.mu
// 和 retired 串行化：closeConnections 置 retired 后不会再有新的 Add。
func (g *dialGate) beginDial() (context.Context, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.retired {
		return nil, false
	}
	if g.dialCtx == nil {
		g.dialCtx, g.dialCancel = context.WithCancel(context.Background())
	}
	g.dials.Add(1)
	return g.dialCtx, true
}

func (g *dialGate) registerIfActive(gen connpool.Gen, conn *utls.UConn) (*trackedConn, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.retired || gen == nil || conn == nil {
		return nil, false
	}
	// 令牌的 closer 必须是完整构造的 trackedConn：槽位失效或令牌 Close 都要走同一个
	// 关闭实现，因此在向代公开之前先构造 tc/tok/health 并回填互相引用。
	tc := &trackedConn{Conn: conn, g: gen, gate: g}
	tok := connpool.NewConnOwned(tc)
	tc.tok = tok
	tc.health = newH2ConnHealth(tok)
	if gen.RegisterConn(tok) == nil {
		return nil, false
	}
	if g.conns == nil {
		g.conns = make(map[*trackedConn]struct{})
	}
	g.conns[tc] = struct{}{}
	return tc, true
}

func (g *dialGate) forget(conn *trackedConn) {
	g.mu.Lock()
	delete(g.conns, conn)
	g.mu.Unlock()
}

// closeConnections 先封住登记、取消并等待在途拨号，再关闭已登记的连接：net/http 仍可能
// 把这些连接视为在飞，不能等它的空闲回收来触发断开。底层 Close 会经 Gen.Retire 回到
// g.retire/forget，所以等待和关闭都在 g.mu 之外。
func (g *dialGate) closeConnections() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.retired = true
	if g.dialCtx == nil {
		g.dialCtx, g.dialCancel = context.WithCancel(context.Background())
	}
	cancel := g.dialCancel
	g.mu.Unlock()
	cancel()
	g.dials.Wait()

	g.mu.Lock()
	conns := make([]*trackedConn, 0, len(g.conns))
	for conn := range g.conns {
		conns = append(conns, conn)
	}
	g.mu.Unlock()
	for _, conn := range conns {
		_ = conn.forceClose()
	}
}

var (
	// errHTTP2PoolRetired 只用于 RoundTrip 入口拒绝：请求体未被读取，引擎可换新一代重试。
	errHTTP2PoolRetired = fmt.Errorf("%w: %w", transport.ErrPoolRetired, net.ErrClosed)
	// errHTTP2DialRetired 用于拨号/收尾登记拒绝：net/http 在 getConn 失败后会关闭请求体，
	// 不能拿原请求重试，也不是路径故障。
	errHTTP2DialRetired = fmt.Errorf("%w: %w", transport.ErrDialRetired, net.ErrClosed)
)

// netHTTPPool 把 *http.Transport 适配成 connpool.Pool。
type netHTTPPool struct {
	t    *http.Transport
	gate *dialGate
}

func (p *netHTTPPool) RoundTrip(req *http.Request) (*http.Response, error) {
	if p.gate != nil && !p.gate.allowsDial() {
		return nil, errHTTP2PoolRetired
	}
	ev := connpool.StreamEvidenceFromContext(req.Context())
	if ev == nil {
		ev = alwaysActiveEvidence{}
	}
	binding := newH2StreamBinding(ev)
	req = withH2StreamEvidence(req, binding)
	resp, err := p.t.RoundTrip(req)
	if resp != nil {
		// 响应读取与请求写入并发：把绑定发布放在响应可见之前，避免调用方先形成本地结论。
		<-binding.headersDone
	}
	return resp, err
}

type alwaysActiveEvidence struct{}

func (alwaysActiveEvidence) LocalEnded() bool { return false }

type h2StreamBinding struct {
	ev          connpool.StreamEvidence
	conn        atomic.Pointer[trackedConn]
	bound       atomic.Bool
	headersDone chan struct{}
	headersOnce sync.Once
}

func newH2StreamBinding(ev connpool.StreamEvidence) *h2StreamBinding {
	return &h2StreamBinding{ev: ev, headersDone: make(chan struct{})}
}

func (b *h2StreamBinding) markHeadersWritten() {
	b.headersOnce.Do(func() { close(b.headersDone) })
}

// withH2StreamEvidence 在请求头编码与写出期间把流身份绑定到池的本地结论状态：先经
// WroteHeaderField 登记，健康器观察到新 HEADERS 帧头时立即发布，不等待 WroteHeaders。
func withH2StreamEvidence(req *http.Request, binding *h2StreamBinding) *http.Request {
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if conn, ok := info.Conn.(*trackedConn); ok {
				binding.conn.Store(conn)
			}
		},
		WroteHeaderField: func(string, []string) {
			if conn := binding.conn.Load(); conn != nil && conn.health != nil {
				conn.health.reserveStreamEvidence(binding)
			}
		},
		WroteHeaders: func() {
			defer binding.markHeadersWritten()
			if conn := binding.conn.Load(); conn != nil && conn.health != nil {
				conn.health.finishHeaderBinding(binding)
			}
		},
	}
	return req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
}

// RetireNewDials 关闭旧池的拨号入口：已在 t.RoundTrip 内排队或重试的请求会在下一次
// DialTLSContext/收尾登记处被拒绝。不在这里调用 CloseIdleConnections，因为本方法可能
// 从 net/http 的关闭路径重入；stdlib 的 IdleConnTimeout 已禁用，空闲连接由上层既有
// CloseIdle 周期经本适配器的证据闸门回收（或随世代收尾强制关闭）。
func (p *netHTTPPool) RetireNewDials() {
	if p.gate != nil {
		p.gate.retire()
	}
}

// CloseIdleConnections 只在没有未决连接证据/未完成出站头时下发普通空闲关闭。带证据
// 的连接上，普通 Close 会被健康器当作故障归因；这些连接留给上层既有周期在证据落定
// （LocalEnded/Failed 或保留超时）后再正常回收，期间仍可被新请求复用。
func (p *netHTTPPool) CloseIdleConnections() {
	if p.gate != nil && !p.gate.idleCloseAllowed() {
		return
	}
	p.t.CloseIdleConnections()
}

// DeferIdleClose 实现 connpool.IdleCloseDeferrer：未决证据存续期间推迟整个空闲回收，
// 既不让普通 Close 误判故障，也不让代退役/强关吞掉仍可能到达的连接结论。
func (p *netHTTPPool) DeferIdleClose() bool {
	return p.gate != nil && !p.gate.idleCloseAllowed()
}

func (g *dialGate) idleCloseAllowed() bool {
	g.mu.Lock()
	conns := make([]*trackedConn, 0, len(g.conns))
	for conn := range g.conns {
		conns = append(conns, conn)
	}
	g.mu.Unlock()
	for _, conn := range conns {
		if conn.health != nil && conn.health.pendingForIdleClose() {
			return false
		}
	}
	return true
}

// Close 直接关闭本池登记过的连接：net/http 的 CloseIdleConnections 依赖流完成异步清理，
// 已取消或处于收尾窗口的旧流仍可能被它视为活跃，不能作为退役代/Transport.Close 的兜底。
func (p *netHTTPPool) Close() error {
	p.RetireNewDials()
	if p.gate != nil {
		p.gate.closeConnections()
	}
	p.t.CloseIdleConnections()
	return nil
}

// SameGenerationRedial 报告同代第二连接是否仍应计入异常指标：net/http 的
// MaxConnsPerHost=1 下，新连接顶替旧连接属于异常路径。
func (p *netHTTPPool) SameGenerationRedial() bool { return false }

// ConnAlive 恒为 false：h2 的连接身份由 adapters 经 GotConn 精确回报，池本身不持有
// "当前连接"的视图，因此引擎把"没有身份"当成无法判定，而不是当成池已死。
func (p *netHTTPPool) ConnAlive() bool { return false }

// ResolveConn 把 net/http 交给 GotConn 的连接经 trackedConn 映射回身份令牌。
func (p *netHTTPPool) ResolveConn(c net.Conn) *connpool.Conn {
	tc, ok := c.(*trackedConn)
	if !ok {
		return nil
	}
	return tc.tok
}

// IsStreamResult 由 h2 适配器识别标准库暴露的流级错误，供 poolStream 将其视为
// 正常流结果而不是连接故障症状；该类型判断不读取错误文本。
func (p *netHTTPPool) IsStreamResult(err error) bool {
	var streamErr xhttp2.StreamError
	return errors.As(err, &streamErr)
}

// buildTransport 构建一代连接池（MaxConnsPerHost=1）及其拨号路径，并把连接身份登记到
// 这一代上，使身份与池同源。判死会重建一代，因此这里必须是纯配置。
func buildTransport(g connpool.Gen, utlsCfg *utls.Config, timeouts config.Timeouts, dialContext func(context.Context, string, string) (net.Conn, error)) *http.Transport {
	return buildTransportWithGate(g, &dialGate{}, utlsCfg, timeouts, dialContext)
}

func buildTransportWithGate(g connpool.Gen, gate *dialGate, utlsCfg *utls.Config, timeouts config.Timeouts, dialContext func(context.Context, string, string) (net.Conn, error)) *http.Transport {
	if gate == nil {
		gate = &dialGate{}
	}
	protos := &http.Protocols{}
	protos.SetHTTP2(true)
	protos.SetUnencryptedHTTP2(true)

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			NextProtos: config.NextProtos,
		},
		Protocols: protos,
		HTTP2: &http.HTTP2Config{
			MaxReadFrameSize:              config.HTTP2ClientMaxReadFrameSize,
			MaxReceiveBufferPerConnection: config.HTTP2ClientReceiveBufferPerConnection,
			MaxReceiveBufferPerStream:     config.HTTP2ClientReceiveBufferPerStream,
			MaxDecoderHeaderTableSize:     config.HTTP2ClientMaxDecoderHeaderTableSize,
			SendPingTimeout:               2 * timeouts.Base,
			PingTimeout:                   timeouts.Base / 3,
			// 每条流的 shaper 写最终都排进这条连接唯一的写循环；没有上界的网络写
			// 会让一个停住的对端把整条连接上的流和收尾路径一起钉住。
			WriteByteTimeout: timeouts.Base,
		},
		ForceAttemptHTTP2: true,
		MaxConnsPerHost:   1,
		// stdlib 的空闲计时器会在未决流证据仍存在时直接关闭连接，健康器无法区分这是
		// 空闲回收还是故障；由上层既有 CloseIdle 周期经本适配器的证据闸门接管回收。
		IdleConnTimeout:        0,
		MaxResponseHeaderBytes: config.HTTP2ClientMaxResponseHeaderBytes,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			baseCtx, ok := gate.beginDial()
			if !ok {
				return nil, errHTTP2DialRetired
			}
			defer gate.dials.Done()
			// 拨号预算覆盖 TCP 建连与 TLS 握手：net/http 给自定义 DialTLSContext 的 ctx
			// 从请求 ctx 脱离且没有 deadline，不能依赖它兜住握手。关闭池会取消 baseCtx。
			dialCtx, cancel := context.WithTimeoutCause(ctx, timeouts.Dial, transport.ErrInternalDialTimeout)
			stopCancel := context.AfterFunc(baseCtx, cancel)
			defer stopCancel()
			defer cancel()
			internalTimeout := func(err error) error {
				if errors.Is(context.Cause(dialCtx), transport.ErrInternalDialTimeout) {
					return fmt.Errorf("%w: %w: %w", transport.ErrInternalDialTimeout, dialCtx.Err(), err)
				}
				return err
			}

			tcpConn, err := dialContext(dialCtx, network, addr)
			if err != nil {
				return nil, internalTimeout(err)
			}

			ucfg := utlsCfg.Clone()
			if ucfg.ServerName == "" {
				host, _, err := net.SplitHostPort(addr)
				if err == nil {
					ucfg.ServerName = host
				}
			}

			uconn := utls.UClient(tcpConn, ucfg, utls.HelloChrome_Auto)
			if err := uconn.HandshakeContext(dialCtx); err != nil {
				_ = tcpConn.Close()
				return nil, internalTimeout(err)
			}
			if proto := uconn.ConnectionState().NegotiatedProtocol; proto != "h2" {
				_ = uconn.Close()
				return nil, fmt.Errorf("server negotiated %q, want h2", proto)
			}
			tc, ok := gate.registerIfActive(g, uconn)
			if !ok {
				_ = uconn.Close()
				return nil, errHTTP2DialRetired
			}
			return tc, nil
		},
	}
	return tr
}

// trackedConn 是 DialTLSContext 返回给 net/http 的连接：转发关闭是它的契约，关闭即整代
// 作废；清身份与换代走 CAS，因为 net/http 关闭的可能是一条早已被轮换掉的连接。
type trackedConn struct {
	net.Conn
	g    connpool.Gen
	tok  *connpool.Conn
	gate *dialGate

	// ioMu 串行化关闭意图与在途 I/O 登记：意图建立后新 I/O 直接被拒绝。
	ioMu     sync.Mutex
	closing  bool
	inflight int
	// interruptSeq 只在首个关闭者在 ioMu 内建立关闭意图时递增；I/O 进入时快照、底层
	// 返回后比较，序列变化表示关闭中断与这笔调用重叠，其 deadline 错误归因于本地打断。
	interruptSeq atomic.Uint64
	ioDrained    chan struct{}
	closeStarted bool
	closeDone    chan struct{}
	closeErr     error
	forced       bool
	// health 观察本连接的 h2 流边界并产生连接故障结论；它不解释流错误文本。
	health *h2ConnHealth
}

func (c *trackedConn) token() *connpool.Conn {
	if c.tok != nil {
		return c.tok
	}
	if c.health != nil {
		return c.health.tok
	}
	return nil
}

func (c *trackedConn) beginIO() (uint64, bool) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	if c.closing {
		return 0, false
	}
	c.inflight++
	return c.interruptSeq.Load(), true
}

func (c *trackedConn) endIO() {
	c.ioMu.Lock()
	c.inflight--
	if c.closing && c.inflight == 0 && c.ioDrained != nil {
		close(c.ioDrained)
		c.ioDrained = nil
	}
	c.ioMu.Unlock()
}

// beginClosingLocked 建立关闭意图；已有在途 I/O 时在 ioMu 内递增 interruptSeq 并登记
// 等待，I/O 返回后以其进入时的序列快照比较归因，底层中断调用在 ioMu 之外执行。
// ioMu 必须已持有。
func (c *trackedConn) beginClosingLocked() (bool, chan struct{}) {
	c.closing = true
	if c.inflight == 0 {
		return false, nil
	}
	c.interruptSeq.Add(1)
	c.ioDrained = make(chan struct{})
	return true, c.ioDrained
}

func (c *trackedConn) Read(p []byte) (int, error) {
	startSeq, ok := c.beginIO()
	if !ok {
		return 0, net.ErrClosed
	}
	n, err := c.Conn.Read(p)
	interrupted := c.interruptSeq.Load() != startSeq
	var cause error
	if c.health != nil {
		if n > 0 {
			cause = c.health.scanRead(p[:n])
		}
		if err != nil {
			if classified := c.health.classifyReadError(err, interrupted); classified != nil {
				cause = classified
			}
		}
	}
	var notify func()
	if cause != nil {
		if tok := c.token(); tok != nil {
			notify = tok.ClaimEnd(cause)
		}
	}
	c.endIO()
	if notify != nil {
		notify()
	}
	return n, err
}

func (c *trackedConn) Write(p []byte) (int, error) {
	startSeq, ok := c.beginIO()
	if !ok {
		return 0, net.ErrClosed
	}
	n, err := c.Conn.Write(p)
	interrupted := c.interruptSeq.Load() != startSeq
	var cause error
	if c.health != nil {
		if n > 0 {
			cause = c.health.scanWrite(p[:n])
		}
		if err != nil {
			if classified := c.health.classifyWriteError(err, n, interrupted); classified != nil {
				cause = classified
			}
		}
	}
	var notify func()
	if cause != nil {
		if tok := c.token(); tok != nil {
			notify = tok.ClaimEnd(cause)
		}
	}
	c.endIO()
	if notify != nil {
		notify()
	}
	return n, err
}

func (c *trackedConn) Close() error {
	return c.close(false)
}

func (c *trackedConn) forceClose() error {
	return c.close(true)
}

// close 是本连接唯一的关闭实现：首个调用者建立关闭意图、可靠中断在途 I/O 并等待它们
// 完成字节观察和错误归因，再形成一次健康终态；并发/重入调用者等待已发布的关闭结果。
// 关闭原因也由首个调用者决定：后续 forceClose 只等待结果，不会把已经开始的普通关闭
// 改成本地豁免，避免并发回收把 lost-ping 的活跃证据误判成正常关闭。
func (c *trackedConn) close(force bool) error {
	c.ioMu.Lock()
	if c.closeStarted {
		done := c.closeDone
		c.ioMu.Unlock()
		<-done
		c.ioMu.Lock()
		err := c.closeErr
		c.ioMu.Unlock()
		return err
	}
	c.closeStarted = true
	c.closeDone = make(chan struct{})
	c.forced = force
	hook := c.gate != nil && c.gate.beforeClose != nil
	var interrupt bool
	var drained chan struct{}
	if !hook {
		interrupt, drained = c.beginClosingLocked()
	}
	c.ioMu.Unlock()

	if force {
		// 池已决定回收这条连接：本地强制关闭不让 close_notify 等对端配合到写截止时间。
		if c.health != nil {
			c.health.localCloseRequested()
		}
		_ = c.SetWriteDeadline(time.Now())
	}
	if hook {
		// closeHook 仅用于测试在取证前保留标准库清理窗口；生产（nil）在首个锁内即封住 I/O。
		c.gate.beforeClose()
		c.ioMu.Lock()
		interrupt, drained = c.beginClosingLocked()
		c.ioMu.Unlock()
	}
	if interrupt {
		_ = c.SetDeadline(time.Now())
		<-drained
		c.ioMu.Lock()
		forced := c.forced
		c.ioMu.Unlock()
		if !forced {
			_ = c.SetDeadline(time.Time{})
		}
	}

	var notify func()
	if c.health != nil {
		cause := c.health.closeVerdict()
		if tok := c.token(); tok != nil {
			notify = tok.ClaimEnd(cause)
		}
	} else if tok := c.token(); tok != nil {
		notify = tok.ClaimEnd(nil)
	}
	if c.g != nil && c.tok != nil {
		// 先换届再关：uTLS 的 Close 会先发 close_notify，对端不响应时最坏要等到写截止时间。
		c.g.Retire(c.tok)
	}
	err := error(nil)
	if c.Conn != nil {
		err = c.Conn.Close()
	}
	if c.gate != nil {
		c.gate.forget(c)
	}
	c.ioMu.Lock()
	c.closeErr = err
	close(c.closeDone)
	c.ioMu.Unlock()
	if notify != nil {
		notify()
	}
	return err
}

func defaultDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		KeepAlive: 30 * time.Second,
	}
	return dialer.DialContext(ctx, network, addr)
}
