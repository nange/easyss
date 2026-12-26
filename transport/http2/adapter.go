package http2

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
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
	// IdleConn 是策略层空闲阈值；ConnLifetime 是轮换前的最大存活时长。net/http 自身
	// 的空闲计时器不启用，避免 owner 内存在两套退役时钟。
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
	if g.retired || gen == nil {
		return nil, false
	}
	tok := gen.RegisterConn(conn)
	tc := &trackedConn{Conn: conn, g: gen, tok: tok, gate: g, health: newH2ConnHealth(tok)}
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
// DialTLSContext/收尾登记处被拒绝。这里不做池级网络调用，旧代由 slot owner 封存后关闭。
func (p *netHTTPPool) RetireNewDials() {
	if p.gate != nil {
		p.gate.retire()
	}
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
		ForceAttemptHTTP2:      true,
		MaxConnsPerHost:        1,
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

	closeOnce sync.Once
	closeErr  error
	// health 观察本连接的 h2 流边界并产生连接故障结论；它不解释流错误文本。
	health *h2ConnHealth

	ioMu         sync.Mutex
	ioClosed     bool
	inflight     int
	interruptSeq uint64
	drained      chan struct{}
}

func (c *trackedConn) Read(p []byte) (int, error) {
	startSeq, ok := c.beginIO()
	if !ok {
		return 0, net.ErrClosed
	}
	n, err := c.Conn.Read(p)
	c.ioMu.Lock()
	interrupted := c.interruptSeq != startSeq
	var cause error
	if c.health != nil {
		if n > 0 {
			cause = c.health.feedRead(p[:n])
		}
		if err != nil {
			if classified := c.health.registerReadError(err, interrupted); classified != nil {
				cause = classified
			}
		}
	}
	c.finishIOLocked()
	c.ioMu.Unlock()
	if cause != nil && c.health != nil {
		c.health.reportCause(cause)
	}
	return n, err
}

func (c *trackedConn) Write(p []byte) (int, error) {
	startSeq, ok := c.beginIO()
	if !ok {
		return 0, net.ErrClosed
	}
	n, err := c.Conn.Write(p)
	c.ioMu.Lock()
	interrupted := c.interruptSeq != startSeq
	var cause error
	if c.health != nil && n > 0 {
		cause = c.health.feedWrite(p[:n])
	}
	// writeWithByteTimeout 会在已写出部分字节后延长 deadline 并重试同一帧的剩余部分；
	// 这种中间错误不是连接结论，剩余字节会在下一次 Write 中按实际成功量继续观察。
	if err != nil && c.health != nil && (n == 0 || !errors.Is(err, os.ErrDeadlineExceeded)) {
		if classified := c.health.registerWriteError(err, interrupted); classified != nil {
			cause = classified
		}
	}
	c.finishIOLocked()
	c.ioMu.Unlock()
	if cause != nil && c.health != nil {
		c.health.reportCause(cause)
	}
	return n, err
}

func (c *trackedConn) Close() error {
	return c.close(false)
}

func (c *trackedConn) forceClose() error {
	return c.close(true)
}

func (c *trackedConn) close(force bool) error {
	// 先换届再关：uTLS 的 Close 会先发 close_notify，对端不响应时最坏要等到写截止时间
	// （5s）。这期间旧身份若还在，迟到的拨号会在同一代里再拨一条。
	c.closeOnce.Do(func() {
		if c.gate != nil && c.gate.beforeClose != nil {
			c.gate.beforeClose()
		}
		drained, interrupted := c.stopNewIO()
		if force {
			// 池已决定回收这条连接，不能让 close_notify 等对端配合到写截止时间。
			_ = c.SetWriteDeadline(time.Now())
		}
		if interrupted {
			_ = c.SetDeadline(time.Now())
			<-drained
		}
		if c.health != nil {
			if force {
				c.health.beginForceClose()
			}
			c.health.closing()
		}
		if c.g != nil {
			c.g.Retire(c.tok)
		}
		c.closeErr = c.Conn.Close()
		if c.gate != nil {
			c.gate.forget(c)
		}
	})
	return c.closeErr
}

func (c *trackedConn) beginIO() (uint64, bool) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	if c.ioClosed {
		return 0, false
	}
	c.inflight++
	return c.interruptSeq, true
}

func (c *trackedConn) finishIOLocked() {
	c.inflight--
	if c.ioClosed && c.inflight == 0 && c.drained != nil {
		close(c.drained)
		c.drained = nil
	}
}

func (c *trackedConn) stopNewIO() (<-chan struct{}, bool) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	c.ioClosed = true
	if c.inflight == 0 {
		return nil, false
	}
	c.interruptSeq++
	c.drained = make(chan struct{})
	return c.drained, true
}

func defaultDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		KeepAlive: 30 * time.Second,
	}
	return dialer.DialContext(ctx, network, addr)
}
