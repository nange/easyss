package http2

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/connpool"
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
		UserAgent:         chromeUserAgent(),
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
	return &netHTTPPool{t: buildTransport(g, f.tlsCfg, f.timeouts, f.dial)}
}

// netHTTPPool 把 *http.Transport 适配成 connpool.Pool。
type netHTTPPool struct {
	t *http.Transport
}

func (p *netHTTPPool) RoundTrip(req *http.Request) (*http.Response, error) { return p.t.RoundTrip(req) }
func (p *netHTTPPool) CloseIdleConnections()                               { p.t.CloseIdleConnections() }
func (p *netHTTPPool) Close() error                                        { p.t.CloseIdleConnections(); return nil }

// ConnAlive 恒为 false：h2 的连接身份由 adapters 经 GotConn 精确回报，池本身不持有
// "当前连接"的视图，因此引擎把"没有身份"当成无法判定，而不是当成池已死。
func (p *netHTTPPool) ConnAlive() bool { return false }

// buildTransport 构建一代连接池（MaxConnsPerHost=1）及其拨号路径，并把连接身份登记到
// 这一代上，使身份与池同源。判死会重建一代，因此这里必须是纯配置。
func buildTransport(g connpool.Gen, utlsCfg *utls.Config, timeouts config.Timeouts, dialContext func(context.Context, string, string) (net.Conn, error)) *http.Transport {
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
			// 拨号预算只包住 TCP 建连，TLS 握手由 ctx 约束。
			dialCtx, cancel := context.WithTimeout(ctx, timeouts.Dial)
			defer cancel()

			tcpConn, err := dialContext(dialCtx, network, addr)
			if err != nil {
				return nil, err
			}

			ucfg := utlsCfg.Clone()
			if ucfg.ServerName == "" {
				host, _, err := net.SplitHostPort(addr)
				if err == nil {
					ucfg.ServerName = host
				}
			}

			uconn := utls.UClient(tcpConn, ucfg, utls.HelloChrome_Auto)
			if err := uconn.HandshakeContext(ctx); err != nil {
				_ = tcpConn.Close()
				return nil, err
			}
			if proto := uconn.ConnectionState().NegotiatedProtocol; proto != "h2" {
				_ = uconn.Close()
				return nil, fmt.Errorf("server negotiated %q, want h2", proto)
			}
			tok := g.RegisterConn(uconn)
			return &trackedConn{Conn: uconn, g: g, tok: tok}, nil
		},
	}
	return tr
}

// trackedConn 是 DialTLSContext 返回给 net/http 的连接：转发关闭是它的契约，关闭即整代
// 作废；清身份与换代走 CAS，因为 net/http 关闭的可能是一条早已被轮换掉的连接。
type trackedConn struct {
	net.Conn
	g   connpool.Gen
	tok *connpool.Conn
}

func (c *trackedConn) Close() error {
	// 先换届再关：uTLS 的 Close 会先发 close_notify，对端不响应时最坏要等到写截止时间
	// （5s）。这期间旧身份若还在，迟到的拨号会在同一代里再拨一条。
	c.g.Retire(c.tok)
	return c.Conn.Close()
}

// TransportConn 实现 connpool.IdentityConn：httptrace.GotConn 回报的连接经它映射回身份。
func (c *trackedConn) TransportConn() *connpool.Conn { return c.tok }

func defaultDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		KeepAlive: 30 * time.Second,
	}
	return dialer.DialContext(ctx, network, addr)
}

func chromeUserAgent() string {
	ver := utls.HelloChrome_Auto.Version
	switch runtime.GOOS {
	case "windows":
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + ver + ".0.0.0 Safari/537.36"
	case "darwin":
		return "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + ver + ".0.0.0 Safari/537.36"
	case "android":
		return "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + ver + ".0.0.0 Mobile Safari/537.36"
	default:
		return "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + ver + ".0.0.0 Safari/537.36"
	}
}
