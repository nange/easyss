package http3

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/connpool"
	"github.com/nange/easyss/v3/transport/diag"
	"github.com/nange/easyss/v3/transport/http3/congestion"
	"github.com/nange/easyss/v3/transport/internal/browser"
)

// Config 是 h3 适配器的输入：调度参数交给 connpool，这里只管 QUIC 与拨号。
type Config struct {
	ServerURL  string
	TLSConfig  *tls.Config
	Timeouts   config.Timeouts
	ProbeToken string
	OnResponse func(*http.Response)
	// Congestion 是 h3 拥塞控制模式（auto/bbr/brutal，空值按 auto）。MaxTxBPS/MaxRxBPS
	// 是每条 QUIC 连接的发送/接收目标（bytes/sec），不是整个传输的总量；多条连接会叠加。
	// 0 表示未配置，客户端按 30/50 Mbps 补齐。
	Congestion string
	MaxTxBPS   uint64
	MaxRxBPS   uint64
	// ListenPacket 造一个已绑定物理网卡的未连接 UDP socket（TUN 模式下必须绑定，
	// 否则包会回环进隧道）。nil 时用 net.ListenPacket。
	ListenPacket func(network, addr string) (net.PacketConn, error)
	// ResolveAddrs 返回服务端的 UDP 地址候选（预解析优先）。nil 时解析 ServerURL。
	ResolveAddrs func(ctx context.Context) ([]*net.UDPAddr, error)
}

// New 构建 HTTP/3 传输。每个槽位一条 QUIC 连接，流复用见 connpool。
func New(cfg Config) (transport.Transport, error) {
	if cfg.TLSConfig == nil {
		return nil, errors.New("http3: TLSConfig is required")
	}
	timeouts := cfg.Timeouts.Normalize()

	txBPS, rxBPS := config.ResolveClientH3BandwidthBPS(cfg.MaxTxBPS, cfg.MaxRxBPS)
	// 写回解析后的默认值：RoundTrip 用它发 x-es-rx，避免控制器目标与请求头两份真相。
	cfg.MaxTxBPS, cfg.MaxRxBPS = txBPS, rxBPS
	cc, err := congestion.New(congestion.Config{
		Mode:     congestion.Mode(cfg.Congestion),
		MaxTxBPS: txBPS,
		MaxRxBPS: rxBPS,
	})
	if err != nil {
		return nil, fmt.Errorf("http3: congestion: %w", err)
	}
	log.Info("[TRANSPORT] h3 congestion control", "mode", cc.Mode(), "max_tx_mbps", config.BPSToMbps(cc.EffectiveMaxTxBPS()), "max_rx_mbps", config.BPSToMbps(cc.MaxRxBPS()))

	f := &factory{cfg: cfg, timeouts: timeouts, cc: cc}
	// h3 没有字节轮换预算：ConnMaxBytes 在这里不参与调度。
	return connpool.NewH3(connpool.Config{
		Factory:    f,
		ServerURL:  cfg.ServerURL,
		Timeouts:   timeouts,
		ProbeToken: cfg.ProbeToken,
		UserAgent:  browser.ChromeUserAgent(),
		OnResponse: cfg.OnResponse,
		Protocol:   config.ProtocolH3,
	})
}

type factory struct {
	cfg      Config
	timeouts config.Timeouts
	cc       *congestion.Factory
}

func (f *factory) NewPool(g connpool.Gen) connpool.Pool {
	p := &quicPool{g: g, cfg: f.cfg, timeouts: f.timeouts, ccFactory: f.cc}
	p.tr = &http3.Transport{
		TLSClientConfig: f.cfg.TLSConfig,
		QUICConfig: &quic.Config{
			// ChromeParrot 覆盖窗口的初始值、流数、空闲与包长，并改用 uTLS 的 Chrome
			// ClientHello；接收窗口的自动调窗上限不在覆盖范围内，单流吞吐正卡在这里。
			// KeepAlivePeriod 与握手超时也只有这里能给。
			ChromeParrot:               true,
			MaxStreamReceiveWindow:     config.HTTP3ClientMaxStreamRecvWindow,
			MaxConnectionReceiveWindow: config.HTTP3ClientMaxConnRecvWindow,
			KeepAlivePeriod:            config.HTTP3KeepAlivePeriod,
			HandshakeIdleTimeout:       handshakeTimeout(f.timeouts.Dial),
		},
		MaxResponseHeaderBytes: config.HTTP2ClientMaxResponseHeaderBytes,
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, quicCfg *quic.Config) (*quic.Conn, error) {
			return p.dial(ctx, addr, tlsCfg, quicCfg)
		},
	}
	p.rt = p.tr
	return p
}

func handshakeTimeout(dial time.Duration) time.Duration {
	if dial <= 0 || dial > config.HTTP3HandshakeTimeoutMax {
		return config.HTTP3HandshakeTimeoutMax
	}
	return dial
}

// managedQuicConn 是一条已拨出的 QUIC 连接及其独占的 quic.Transport/UDP socket。
// 连接身份随连接结束作废；换代只让槽位不再选中这一代，不关闭仍在承载旧流的连接。
type managedQuicConn struct {
	pool *quicPool
	qt   *quic.Transport
	pc   net.PacketConn
	conn *quic.Conn
	tok  *connpool.Conn
	// localAddr 是 GotConn 回报的 fakeConn 对应的连接地址，用来反查这条连接的身份。
	localAddr string
	bytes     atomic.Int64

	closeOnce  sync.Once
	retireOnce sync.Once
}

// Close 是 Gen 持有的连接身份：按身份关闭只影响这一条连接，同代更新的连接不会被连带关闭。
func (m *managedQuicConn) Close() error {
	if m.pool != nil {
		p := m.pool
		p.mu.Lock()
		if p.connMgr == m {
			p.connMgr = nil
			p.udp, p.pc, p.conn, p.cc = nil, nil, nil, nil
			p.peerBPS = 0
			p.retired = true
		}
		p.mu.Unlock()
	}
	if m.conn != nil {
		_ = m.conn.CloseWithError(0, "")
	}
	return nil
}

func (m *managedQuicConn) closeResources() {
	m.closeOnce.Do(func() {
		_ = m.Close()
		if m.qt != nil {
			_ = m.qt.Close()
		}
		if m.pc != nil {
			_ = m.pc.Close()
		}
	})
}

func (m *managedQuicConn) watch() {
	<-m.conn.Context().Done()
	m.pool.connEnded(m)
}

func (m *managedQuicConn) AddBytes(n int64) {
	if n > 0 {
		m.bytes.Add(n)
	}
}

func (m *managedQuicConn) BytesUsed() int64 { return m.bytes.Load() }

// quicPool 是一代 QUIC 连接池：一个 http3.Transport（每 host 一条当前连接），但同代内可因
// 重试并存多条连接，每条连接各自持有一套 quic.Transport/UDP socket，直到该连接结束。
type quicPool struct {
	g         connpool.Gen
	cfg       Config
	timeouts  config.Timeouts
	ccFactory *congestion.Factory
	tr        *http3.Transport
	// rt 是 RoundTrip 的入口；生产路径等于 tr，测试可注入 stub 验证头协商契约。
	rt http.RoundTripper

	mu   sync.Mutex
	udp  *quic.Transport
	pc   net.PacketConn
	conn *quic.Conn
	// cc 挂在当前这一代连接上；重拨会换新控制器，旧连接关闭后不再被更新。
	cc *congestion.Conn
	// peerBPS 只为日志去重：同一协商值只在变化时记一条 Debug。
	peerBPS uint64
	// conns 保存这一代所有尚存活连接（包括已被新连接顶替但仍承载旧流的连接）。
	conns   map[*managedQuicConn]struct{}
	connMgr *managedQuicConn
	// closed 由 Close 置位：拨号与关闭是并发路径，握手收尾可能晚于 Close，装进来的
	// socket 之后再也没人能关。
	closed bool
	// retired 表示这一代已被槽位换代退役，或当前连接已结束；inflight 归零后残余连接必须关闭。
	retired bool
	// identityMu 串行化登记新连接与退役旧身份：两者都调用 connpool.Gen，先后顺序决定换代归属。
	identityMu sync.Mutex
	// retireGuard 让 Retire 同步回调 CloseIdleConnections 时直接返回，避免等待正在 install 的拨号。
	retireGuard atomic.Int32
	// inflight 是这一代还在飞的请求数：从 RoundTrip 开始，到响应体读完、关闭或请求
	// 上下文结束为止。
	// http3.Transport 用 useCount 判空闲，而它在 RoundTrip 一返回（响应头到达）就归零，
	// 流式读响应体的连接会被 CloseIdleConnections 整条关掉，同连接的流一起断。
	inflight atomic.Int64
}

func (p *quicPool) RoundTrip(req *http.Request) (*http.Response, error) {
	// 声明本连接的接收目标，让对端的 Brutal/auto 按本端下行目标调整。仅 h3 路径会走到这里。
	if p.cfg.MaxRxBPS > 0 && req.Header.Get(congestion.HeaderRX) == "" {
		req.Header.Set(congestion.HeaderRX, strconv.FormatUint(p.cfg.MaxRxBPS, 10))
	}
	rt := p.rt
	if rt == nil {
		rt = p.tr
	}
	p.inflight.Add(1)
	// 调用方既不读也不关时，请求上下文结束必须兜底归还：否则这一代的空闲回收永久失效。
	var once sync.Once
	release := func() {
		once.Do(func() {
			if p.inflight.Add(-1) == 0 {
				p.closeDrained()
			}
		})
	}
	stopCancel := context.AfterFunc(req.Context(), release)
	resp, err := rt.RoundTrip(req)
	if err != nil || resp == nil {
		stopCancel()
		release()
		return resp, err
	}
	if resp.Body != nil {
		resp.Body = &inflightBody{
			ReadCloser: resp.Body,
			release:    func() { stopCancel(); release() },
		}
	} else {
		stopCancel()
		release()
	}
	if bps, ok := congestion.ParseBPS(resp.Header.Get(congestion.HeaderTX)); ok {
		p.applyPeerBPS(bps)
	}
	return resp, nil
}

func (p *quicPool) applyPeerBPS(bps uint64) {
	p.mu.Lock()
	cc := p.cc
	changed := bps != p.peerBPS
	if changed {
		p.peerBPS = bps
	}
	p.mu.Unlock()
	if cc != nil {
		cc.SetPeerBPS(bps)
	}
	if changed {
		log.Debug("[TRANSPORT] h3 peer receive bandwidth", "bytes_per_sec", bps)
	}
}

// inflightBody 把"这一代还有流在飞"持有到响应体结束：EOF、任何读错误与 Close 都算
// 流结束。只释放一次：重复 Close 不能把计数减成负数。
type inflightBody struct {
	io.ReadCloser
	release func()
	once    sync.Once
}

func (b *inflightBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		// 读错误即终态（EOF、RST、ctx 取消）：不在这里释放的话，调用方忘了 Close
		// 会让这一代的空闲回收永久失效，方向与守卫本身相反。
		b.once.Do(b.release)
	}
	return n, err
}

func (b *inflightBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.release)
	return err
}

func (p *quicPool) CloseIdleConnections() {
	// 有流在飞时这一代不空闲：http3.Transport 的 useCount 在响应头到达时就归零，
	// 交给它会把承载流式响应体的连接整条关掉（CONNECTION_CLOSE 0x0）。判死与退役
	// 路径不经过引擎的 active 守卫，这里是那些调用唯一的防线。
	if p.inflight.Load() != 0 || p.retireGuard.Load() != 0 {
		return
	}
	p.tr.CloseIdleConnections()
	p.closeDrained()
}

// RetireNewDials 让槽位换代与旧池拒收迟到拨号原子于同一把锁：安装路径持 identityMu→p.mu，
// 这里同序置 retired，随后由 closeDrained 收走换代窗口内已经滑入的连接。
func (p *quicPool) RetireNewDials() {
	p.identityMu.Lock()
	p.mu.Lock()
	p.retired = true
	p.mu.Unlock()
	p.identityMu.Unlock()
	p.closeDrained()
}

func (p *quicPool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	conns := make([]*managedQuicConn, 0, len(p.conns))
	for m := range p.conns {
		conns = append(conns, m)
	}
	p.conns = nil
	p.connMgr = nil
	p.udp, p.pc, p.conn, p.cc = nil, nil, nil, nil
	p.peerBPS = 0
	p.mu.Unlock()
	err := p.tr.Close()
	for _, m := range conns {
		m.closeResources()
		p.identityMu.Lock()
		m.retireLocked()
		p.identityMu.Unlock()
	}
	return err
}

// ConnAlive 报告这一代当前登记的那条 QUIC 连接是否仍然可用。
func (p *quicPool) ConnAlive() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.conn != nil && p.conn.Context().Err() == nil
}

// CongestionStats 实现 connpool.CongestionReporter：把当前连接的控制器快照映射成传输层
// 统计类型。cc 会随关闭与重拨被替换，读之前必须先拿 p.mu。
func (p *quicPool) CongestionStats() (diag.CongestionStats, bool) {
	p.mu.Lock()
	cc := p.cc
	p.mu.Unlock()
	if cc == nil {
		return diag.CongestionStats{}, false
	}
	s := cc.Snapshot()
	return diag.CongestionStats{
		Mode:          s.Mode,
		Active:        s.Active,
		TargetBPS:     s.TargetBPS,
		PeerBPS:       s.PeerBPS,
		CapBPS:        s.CapBPS,
		LocalBinds:    s.LocalBinds,
		EstimateBPS:   s.EstimateBPS,
		PacingBPS:     s.PacingBPS,
		CwndBytes:     s.Cwnd,
		InflightBytes: s.Inflight,
		SlowStart:     s.SlowStart,
		LossPct:       s.LossPct,
		LossSamples:   s.Samples,
		DeliveredBPS:  s.DeliveredBPS,
		SRTTMs:        durationMs(s.SRTT),
		MinRTTMs:      durationMs(s.MinRTT),
		RTTBaseMs:     durationMs(s.RTTBase),
		Switches:      s.Switches,
		LastReason:    s.LastReason,
	}, true
}

// durationMs 把 RTT 换成毫秒浮点：JSON 里的 time.Duration 是纳秒整数，读者容易看错单位。
func durationMs(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}

// retireLocked 由持有 identityMu 的调用方执行：Retire 会在当前代仍有效时同步回调
// CloseIdleConnections，retireGuard 使该回调不进入可能等待 install 的路径。
func (m *managedQuicConn) retireLocked() {
	m.retireOnce.Do(func() {
		if m.pool.g == nil || m.tok == nil {
			return
		}
		m.pool.retireGuard.Add(1)
		defer m.pool.retireGuard.Add(-1)
		m.pool.g.Retire(m.tok)
	})
}

// connEnded 在连接上下文结束后回收该连接独占的 transport/socket，并把旧身份交给 Gen
// 做 CAS：只有仍是当前身份时才会换代，迟到的旧连接关闭不会淘汰新连接所在的新代。
func (p *quicPool) connEnded(m *managedQuicConn) {
	p.identityMu.Lock()
	p.mu.Lock()
	if p.connMgr == m {
		p.connMgr = nil
		p.udp, p.pc, p.conn, p.cc = nil, nil, nil, nil
		p.peerBPS = 0
		p.retired = true
	}
	p.mu.Unlock()

	m.closeResources()
	m.retireLocked()
	p.mu.Lock()
	delete(p.conns, m)
	p.mu.Unlock()
	p.identityMu.Unlock()
	p.closeDrained()
}

// closeDrained 在 inflight 归零后关闭不再用于新请求的连接：正常代里只清掉被顶替的旧连接；
// 已退役的代则全部收走。当前连接仍存活的正常代不受影响。
func (p *quicPool) closeDrained() {
	p.mu.Lock()
	if p.closed || p.inflight.Load() != 0 {
		p.mu.Unlock()
		return
	}
	var closers []*managedQuicConn
	for m := range p.conns {
		if p.retired || m != p.connMgr {
			closers = append(closers, m)
		}
	}
	p.mu.Unlock()
	for _, m := range closers {
		m.closeResources()
	}
}

// dial 是 http3.Transport 的拨号钩子：每个候选地址一个 UDP socket，失败立刻回收，
// 保证 UDP 文件描述符不随重拨泄漏。
func (p *quicPool) dial(ctx context.Context, addr string, tlsCfg *tls.Config, quicCfg *quic.Config) (*quic.Conn, error) {
	addrs, err := p.serverAddrs(ctx)
	if err != nil {
		return nil, err
	}

	var lastErr error
	for _, ua := range addrs {
		if ctx.Err() != nil {
			break
		}
		network := "udp4"
		if ua.IP != nil && ua.IP.To4() == nil {
			network = "udp6"
		}
		pc, err := p.listenPacket(network, ua)
		if err != nil {
			lastErr = err
			continue
		}
		qt := &quic.Transport{Conn: pc}
		conn, err := qt.Dial(ctx, ua, tlsCfg, quicCfg)
		if err != nil {
			_ = qt.Close()
			_ = pc.Close()
			lastErr = err
			continue
		}
		var connCC *congestion.Conn
		if p.ccFactory != nil {
			connCC = p.ccFactory.NewConn()
			connCC.Install(conn)
			// 每条连接打一条：轮换或同代重拨后，auto 的起始算法与本端目标都会重新开始。
			snap := connCC.Snapshot()
			log.Info("[TRANSPORT] h3 congestion installed",
				"mode", snap.Mode,
				"active", snap.Active,
				"target_mbps", config.BPSToMbps(snap.TargetBPS),
				"remote", ua.String())
		}
		if !p.installOrClose(qt, pc, conn, connCC) {
			// Close/退役已经发生：这一代不再接受新连接，socket 必须就地回收。
			return nil, net.ErrClosed
		}
		return conn, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("http3: no usable address for %s", addr)
	}
	return nil, lastErr
}

// ResolveConn 把 h3 GotConn 回报的 fakeConn 解析成这次请求实际使用的连接令牌。
// 每条连接各自绑定一个 UDP socket，因此 LocalAddr 在池内唯一。
func (p *quicPool) ResolveConn(c net.Conn) *connpool.Conn {
	if c == nil {
		return nil
	}
	addr := c.LocalAddr()
	if addr == nil {
		return nil
	}
	local := addr.String()
	p.mu.Lock()
	defer p.mu.Unlock()
	var fallback *connpool.Conn
	for m := range p.conns {
		if m.localAddr == local {
			if m == p.connMgr {
				return m.tok
			}
			if fallback == nil {
				fallback = m.tok
			}
		}
	}
	return fallback
}

func closeQuicConn(conn *quic.Conn, qt *quic.Transport, pc net.PacketConn) {
	if conn != nil {
		_ = conn.CloseWithError(0, "")
	}
	if qt != nil {
		_ = qt.Close()
	}
	if pc != nil {
		_ = pc.Close()
	}
}

// installOrClose 在池已关闭或退役时拒收迟到的拨号，并就地回收这次拨号的连接与 socket。
func (p *quicPool) installOrClose(qt *quic.Transport, pc net.PacketConn, conn *quic.Conn, cc *congestion.Conn) bool {
	if p.install(qt, pc, conn, cc) {
		return true
	}
	closeQuicConn(conn, qt, pc)
	return false
}

// install 收下这次拨号的 socket 与连接；池已关闭或退役时拒绝，由调用方就地回收。
// 旧连接不在这里关闭：http3.Transport 可能因 GOAWAY/可重试错误重拨，旧连接仍承载活动流。
func (p *quicPool) install(qt *quic.Transport, pc net.PacketConn, conn *quic.Conn, cc *congestion.Conn) bool {
	p.identityMu.Lock()
	p.mu.Lock()
	if p.closed || p.retired {
		p.mu.Unlock()
		p.identityMu.Unlock()
		return false
	}
	localAddr := ""
	if conn != nil && conn.LocalAddr() != nil {
		localAddr = conn.LocalAddr().String()
	}
	m := &managedQuicConn{pool: p, qt: qt, pc: pc, conn: conn, localAddr: localAddr}
	if p.g != nil {
		m.tok = p.g.RegisterConn(m)
	}
	if p.conns == nil {
		p.conns = make(map[*managedQuicConn]struct{})
	}
	p.conns[m] = struct{}{}
	p.connMgr = m
	p.udp, p.pc, p.conn, p.cc = qt, pc, conn, cc
	// 协商值按连接记：新连接协商到与上一条相同的值时，日志与快照都要重新出现。
	p.peerBPS = 0
	p.mu.Unlock()
	p.identityMu.Unlock()
	if conn != nil {
		go m.watch()
	}
	return true
}

// listenPacket 造 QUIC 用的未连接 UDP socket。回环目标必须绕开绑定物理网卡的拨号器：
// Windows 上带 IP_UNICAST_IF 的 socket 对 127.0.0.1 sendto 直接报 WSAEADDRNOTAVAIL，
// 而回环流量本来也不会进 TUN，无需绑定。
func (p *quicPool) listenPacket(network string, dst *net.UDPAddr) (net.PacketConn, error) {
	if dst == nil || !dst.IP.IsLoopback() {
		if p.cfg.ListenPacket != nil {
			return p.cfg.ListenPacket(network, ":0")
		}
	}
	lc := net.ListenConfig{}
	return lc.ListenPacket(context.Background(), network, ":0")
}

func (p *quicPool) serverAddrs(ctx context.Context) ([]*net.UDPAddr, error) {
	if p.cfg.ResolveAddrs != nil {
		return p.cfg.ResolveAddrs(ctx)
	}
	u, err := url.Parse(p.cfg.ServerURL)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return nil, err
	}
	ua, err := net.ResolveUDPAddr("udp", net.JoinHostPort(u.Hostname(), strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	return []*net.UDPAddr{ua}, nil
}

var (
	_ connpool.Pool         = (*quicPool)(nil)
	_ connpool.ByteUsage    = (*managedQuicConn)(nil)
	_ connpool.ConnResolver = (*quicPool)(nil)
)
