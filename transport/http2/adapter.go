package http2

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"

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
	// IdleConn 是 net/http 的空闲连接阈值，ConnLifetime 是轮换前的最大存活时长。
	// 零值只由 config.Timeouts.Normalize 填充。
	Timeouts     config.Timeouts
	ConnMaxBytes int64 // 轮换前连接在任一方向承载的最大字节数（0 表示默认值）
	DialContext  func(ctx context.Context, network, addr string) (net.Conn, error)
	// ProbeToken 是 /v3/probe 的能力令牌（由主密钥派生）；为空则禁用主动探测。
	ProbeToken string
	// OnResponse 观察响应头；nil 表示不观察。
	OnResponse func(*http.Response)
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
			tlsCfg:   cfg.TLSConfig,
			timeouts: timeouts,
			dial:     dialContext,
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
	tlsCfg   *utls.Config
	timeouts config.Timeouts
	dial     func(context.Context, string, string) (net.Conn, error)
}

func (f *factory) NewPool(g connpool.Gen) connpool.Pool {
	gate := &dialGate{}
	return &netHTTPPool{
		t:    buildTransportWithGate(g, gate, f.tlsCfg, f.timeouts, f.dial),
		gate: gate,
	}
}

// dialGate 串行化旧池退役与收尾登记的临界区：退役之后不得再启动拨号，也不能把
// 已经完成握手的连接登记回旧代。conns 记录仍由 net/http 持有的连接，Close 时需要
// 越过 net/http 的异步流清理直接关闭它们。
type dialGate struct {
	mu         sync.Mutex
	retired    bool
	conns      map[*trackedConn]struct{}
	dialCtx    context.Context
	dialCancel context.CancelFunc
	dials      sync.WaitGroup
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
	tc := &trackedConn{Conn: conn, g: gen, tok: gen.RegisterConn(conn), gate: g}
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
	return p.t.RoundTrip(req)
}

// RetireNewDials 关闭旧池的拨号入口：已在 t.RoundTrip 内排队或重试的请求会在下一次
// DialTLSContext/收尾登记处被拒绝。不在这里调用 CloseIdleConnections，因为本方法可能
// 从 net/http 的关闭路径重入；空闲连接由正常关闭与 IdleConnTimeout 回收。
func (p *netHTTPPool) RetireNewDials() {
	if p.gate != nil {
		p.gate.retire()
	}
}

func (p *netHTTPPool) CloseIdleConnections() { p.t.CloseIdleConnections() }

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

// IsConnectionFailure 由 h2 适配器把连接级错误与流级/应用层错误区分开。连接后来正常
// 关闭、代际变化或任意流错误都不能作为判死证据。
func (p *netHTTPPool) IsConnectionFailure(err error) bool {
	return isH2ConnectionFailure(err)
}

func isH2ConnectionFailure(err error) bool {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, transport.ErrPoolRetired) ||
		errors.Is(err, transport.ErrDialRetired) || errors.Is(err, transport.ErrInternalDialTimeout) ||
		transport.IsHandshakeRejected(err) || transport.IsServerAnsweredWithPage(err) ||
		transport.IsProbeContentTypeMismatch(err) || transport.IsConnectionFailure(err) {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "stream error") || strings.Contains(msg, "stream closed") ||
		strings.Contains(msg, "rst_stream") || strings.Contains(msg, "response body closed") {
		return false
	}
	for _, marker := range []string{
		"client connection lost",
		"force closed via clientconn.close",
		"connection error:",
		"http2: server sent goaway",
		"http2: frame too large",
		"connection reset by peer",
		"broken pipe",
		"connection was aborted",
		"software caused connection abort",
		"use of closed network connection",
		"unexpected eof",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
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
		IdleConnTimeout:        timeouts.IdleConn,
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
}

func (c *trackedConn) Close() error {
	// 先换届再关：uTLS 的 Close 会先发 close_notify，对端不响应时最坏要等到写截止时间
	// （5s）。这期间旧身份若还在，迟到的拨号会在同一代里再拨一条。
	c.closeOnce.Do(func() {
		c.g.Retire(c.tok)
		c.closeErr = c.Conn.Close()
		if c.gate != nil {
			c.gate.forget(c)
		}
	})
	return c.closeErr
}

func (c *trackedConn) forceClose() error {
	// 池已决定回收这条连接，不能让 close_notify 等对端配合到写截止时间。
	_ = c.SetWriteDeadline(time.Now())
	return c.Close()
}

func defaultDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		KeepAlive: 30 * time.Second,
	}
	return dialer.DialContext(ctx, network, addr)
}
