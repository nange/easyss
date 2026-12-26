package http3

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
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
	"github.com/nange/easyss/v3/transport/internal/lifecycle"
	"github.com/nange/easyss/v3/util"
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
	// h3 的字节预算固定取 config.HTTP3ConnMaxBytes，不读 Config.ConnMaxBytes。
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
	// inflight 是仍实际使用这条连接的请求数（含响应体读取）；旧连接靠它独立排空，
	// 不能被同代新连接上的长流拖住。conn/draining 由 pool.mu 保护，所有转换经同一入口。
	inflight atomic.Int64
	lc       lifecycle.ConnState
	draining bool
	// cc 与 peerBPS 归连接所有，避免旧连接的协商改到替代连接。peerMu 串行化同一连接
	// 的协商去重与控制器写入，使 peerBPS 只用于日志去重且与 cc 的最终值一致。
	cc      *congestion.Conn
	peerMu  sync.Mutex
	peerBPS uint64

	closeOnce  sync.Once
	retireOnce sync.Once
}

func (m *managedQuicConn) openLocked() bool     { return m.lc.Phase() == lifecycle.ConnOpen }
func (m *managedQuicConn) activeLocked() bool   { return m.openLocked() && !m.draining }
func (m *managedQuicConn) drainingLocked() bool { return m.openLocked() && m.draining }
func (m *managedQuicConn) closedLocked() bool   { return m.lc.Phase() == lifecycle.ConnClosed }

// quicInflightEvidence 在强制关闭仍有在飞请求的连接时记入未归因证据：物理关闭后裁决为
// Inconclusive，不把本地关闭产生的错误算成路径故障。
const quicInflightEvidence lifecycle.EvidenceID = 1

// Close 是 Gen 持有的连接身份：按身份关闭只影响这一条连接，同代更新的连接不会被连带关闭。
func (m *managedQuicConn) Close() error {
	if m.pool != nil {
		p := m.pool
		p.mu.Lock()
		p.startCloseLocked(m, true)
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

// startDrainLocked 只让仍活跃的连接停止接新请求，物理连接继续由 inflight 排空。
func (p *quicPool) startDrainLocked(m *managedQuicConn) bool {
	if m == nil || !m.activeLocked() {
		return false
	}
	m.draining = true
	if p.connMgr == m {
		p.connMgr = nil
	}
	return true
}

// startCloseLocked 经 lifecycle.ConnState 进入 Closing；graceful 关闭必须等 inflight 归零。
func (p *quicPool) startCloseLocked(m *managedQuicConn, force bool) bool {
	if m == nil || !m.openLocked() || (!force && m.inflight.Load() != 0) {
		return false
	}
	if m.inflight.Load() > 0 {
		if _, exists := m.lc.EvidenceState(quicInflightEvidence); !exists {
			m.lc, _ = m.lc.OpenEvidence(quicInflightEvidence)
		}
	}
	next, status := m.lc.BeginClose(force)
	if status != lifecycle.CloseAccepted {
		return false
	}
	m.lc = next
	m.draining = false
	if p.connMgr == m {
		p.connMgr = nil
	}
	return true
}

// markClosedLocked 把已关闭资源的连接封存为终态；非 Closing 状态拒绝重复关闭。
func (p *quicPool) markClosedLocked(m *managedQuicConn) bool {
	if m == nil || m.lc.Phase() != lifecycle.ConnClosing {
		return false
	}
	next, ok := m.lc.ObserveClosed()
	if !ok {
		return false
	}
	m.lc = next
	m.draining = false
	return true
}

// drainConnLocked 把不再接收新请求的连接转入 draining 或 closing；返回是否开始关闭。
func (p *quicPool) drainConnLocked(m *managedQuicConn) bool {
	if m == nil {
		return false
	}
	switch {
	case m.activeLocked():
		if m.inflight.Load() > 0 {
			p.startDrainLocked(m)
			return false
		}
		return p.startCloseLocked(m, false)
	case m.drainingLocked():
		if m.inflight.Load() == 0 {
			return p.startCloseLocked(m, false)
		}
	}
	return false
}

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

	mu sync.Mutex
	// conns 保存这一代所有尚存活连接（包括已被新连接顶替但仍承载旧流的连接）。
	conns   map[*managedQuicConn]struct{}
	connMgr *managedQuicConn
	// closed 由 Close 置位：拨号与关闭是并发路径，握手收尾可能晚于 Close，装进来的
	// socket 之后再也没人能关。closeDone/closeErr 让并发 Close 等待同一关闭完成。
	closed    bool
	closeDone chan struct{}
	closeErr  error
	// dialCtx/dialCancel 取消在途拨号；dials 的 Add 与 Wait 由 p.mu 和 closed 串行化。
	dialCtx    context.Context
	dialCancel context.CancelFunc
	dials      sync.WaitGroup
	// retired 表示这一代已被槽位换代退役；仍可能有请求在旧连接上收尾。
	retired bool
	// identityMu 串行化登记新连接与退役旧身份：两者都调用 connpool.Gen，先后顺序决定换代归属。
	identityMu sync.Mutex
	// inflight 是这一代还在飞的请求数：从 RoundTrip 开始，到响应体读完、关闭或请求
	// 上下文结束为止。
	// http3.Transport 用 useCount 判空闲，而它在 RoundTrip 一返回（响应头到达）就归零，
	// 流式读响应体的连接会被 CloseIdleConnections 整条关掉，同连接的流一起断。
	inflight atomic.Int64
	// unbound 是已通过准入、但当前没有绑定到某条连接的请求数，由 p.mu 保护。
	// 这类请求仍可能被 http3.Transport 选中任意连接，存在时 closeDrained 不回收连接。
	unbound int
	// selecting 是已收到上游 GetConn、尚未收到 GotConn 的选择次数，由 p.mu 保护。
	// 重试请求仍把引用记在旧连接上，这段窗口必须单独保护它即将绑定的新连接。
	selecting int
	// dialWait 是此刻仍在 rt.RoundTrip 里等待连接/响应的请求数。已退役池只接收还有请求
	// 在等的拨号（同代重拨），其余迟到拨号仍须拒绝，否则没有在飞请求会再触发排空。
	dialWait atomic.Int64
}

func (p *quicPool) RoundTrip(req *http.Request) (*http.Response, error) {
	p.mu.Lock()
	if p.closed || p.retired {
		p.mu.Unlock()
		return nil, errH3PoolRetired
	}
	p.inflight.Add(1)
	p.dialWait.Add(1)
	p.unbound++
	p.mu.Unlock()
	// 声明本连接的接收目标，让对端的 Brutal/auto 按本端下行目标调整。仅 h3 路径会走到这里。
	if p.cfg.MaxRxBPS > 0 && req.Header.Get(congestion.HeaderRX) == "" {
		req.Header.Set(congestion.HeaderRX, strconv.FormatUint(p.cfg.MaxRxBPS, 10))
	}
	rt := p.rt
	if rt == nil {
		rt = p.tr
	}
	tracker := &requestConnTracker{pool: p}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GetConn: tracker.getConn,
		GotConn: tracker.gotConn,
	}))
	// 调用方既不读也不关时，请求上下文结束必须兜底归还：否则这一代的空闲回收永久失效。
	var once sync.Once
	release := func() {
		once.Do(func() {
			tracker.release()
			if p.inflight.Add(-1) == 0 {
				p.closeDrained()
			}
		})
	}
	stopCancel := context.AfterFunc(req.Context(), release)
	resp, err := rt.RoundTrip(req)
	p.dialWait.Add(-1)
	p.closeDrained()
	if err != nil || resp == nil {
		if err != nil {
			tracker.evictIfSingleAttempt(err)
		}
		stopCancel()
		release()
		return resp, err
	}
	if bps, ok := congestion.ParseBPS(resp.Header.Get(congestion.HeaderTX)); ok {
		tracker.applyPeerBPS(bps)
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
	return resp, nil
}

// errH3PoolRetired 只用于 RoundTrip 入口拒绝：请求体未被读取，引擎可换新一代重试。
var errH3PoolRetired = fmt.Errorf("%w: %w", transport.ErrPoolRetired, net.ErrClosed)

// requestConnTracker 首次绑定把请求从池级 unbound 转给实际连接；同一次 RoundTrip 因
// quic-go 内部重试改换连接时，引用从旧连接转给新连接。
type requestConnTracker struct {
	pool     *quicPool
	mu       sync.Mutex
	conn     *managedQuicConn
	bindings int
	attempts int
	pending  int
	released bool
}

func (t *requestConnTracker) getConn(string) {
	t.mu.Lock()
	if t.released {
		t.mu.Unlock()
		return
	}
	t.attempts++
	t.pending++
	t.pool.mu.Lock()
	t.pool.selecting++
	t.pool.mu.Unlock()
	t.mu.Unlock()
}

func (t *requestConnTracker) gotConn(info httptrace.GotConnInfo) {
	t.mu.Lock()
	if t.released {
		t.mu.Unlock()
		return
	}
	selecting := t.pending > 0
	if selecting {
		t.pending--
	}
	old := t.conn
	m := t.pool.bindManagedConn(info.Conn, old, selecting)
	t.conn = m
	if m != old && m != nil {
		t.bindings++
	}
	t.mu.Unlock()
	if selecting || m != old {
		t.pool.closeDrained()
	}
}

func (t *requestConnTracker) release() {
	t.mu.Lock()
	if t.released {
		t.mu.Unlock()
		return
	}
	t.released = true
	m := t.conn
	pending := t.pending
	t.pending = 0
	t.mu.Unlock()
	t.pool.releaseRequestRef(m, pending)
	t.pool.closeDrained()
}

// evictIfSingleAttempt 处理 quic-go 在第一次请求失败时移除 client 的路径。GetConn 次数
// 说明发生过内部重试；纯取消错误不能说明上游已移除连接。
func (t *requestConnTracker) evictIfSingleAttempt(err error) {
	t.mu.Lock()
	if t.bindings != 1 || t.conn == nil {
		t.mu.Unlock()
		return
	}
	retried := t.attempts > 1
	m := t.conn
	t.mu.Unlock()
	if !retried && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		return
	}
	t.pool.evictConn(m)
}

func (t *requestConnTracker) applyPeerBPS(bps uint64) {
	t.mu.Lock()
	m := t.conn
	t.mu.Unlock()
	m.applyPeerBPS(bps)
}

func (m *managedQuicConn) applyPeerBPS(bps uint64) {
	if m == nil {
		return
	}
	m.peerMu.Lock()
	if bps == m.peerBPS {
		m.peerMu.Unlock()
		return
	}
	m.peerBPS = bps
	if m.cc != nil {
		m.cc.SetPeerBPS(bps)
	}
	m.peerMu.Unlock()
	log.Debug("[TRANSPORT] h3 peer receive bandwidth", "bytes_per_sec", bps)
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

// RetireNewDials 在 p.mu 下与 install 的检查/发布串行，置 retired 后由 closeDrained
// 收走已经滑入且自身在飞流归零的连接。这里只取 p.mu：适配器的连接关闭回调可能在
// 持有 identityMu 时进入本方法，重取 identityMu 会自锁。
func (p *quicPool) RetireNewDials() {
	p.mu.Lock()
	p.retired = true
	p.mu.Unlock()
	p.closeDrained()
}

func (p *quicPool) Close() error {
	p.mu.Lock()
	if p.closed {
		done := p.closeDone
		p.mu.Unlock()
		if done != nil {
			<-done
		}
		p.mu.Lock()
		err := p.closeErr
		p.mu.Unlock()
		return err
	}
	p.closed = true
	p.closeDone = make(chan struct{})
	if p.dialCtx == nil {
		p.dialCtx, p.dialCancel = context.WithCancel(context.Background())
	}
	cancelDials := p.dialCancel
	conns := make([]*managedQuicConn, 0, len(p.conns))
	for m := range p.conns {
		p.startCloseLocked(m, true)
		conns = append(conns, m)
	}
	p.conns = nil
	p.connMgr = nil
	p.mu.Unlock()
	cancelDials()
	p.dials.Wait()
	err := p.tr.Close()
	tokens := make([]*connpool.Conn, 0, len(conns))
	for _, m := range conns {
		m.closeResources()
		p.identityMu.Lock()
		m.retireLocked()
		p.mu.Lock()
		p.markClosedLocked(m)
		p.mu.Unlock()
		p.identityMu.Unlock()
		if m.tok != nil {
			tokens = append(tokens, m.tok)
		}
	}
	for _, tok := range tokens {
		tok.Finish()
	}
	p.mu.Lock()
	p.closeErr = err
	done := p.closeDone
	p.mu.Unlock()
	close(done)
	return err
}

// ConnAlive 报告这一代当前登记的那条 QUIC 连接是否仍然可用。
func (p *quicPool) ConnAlive() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	m := p.connMgr
	return m != nil && m.activeLocked() && m.conn != nil && m.conn.Context().Err() == nil
}

// CongestionStats 实现 connpool.CongestionReporter：只报告池当前连接自己的控制器；
// 旧连接上的迟到响应只更新旧控制器，不会改变这里读取的 connMgr。
func (p *quicPool) CongestionStats() (diag.CongestionStats, bool) {
	p.mu.Lock()
	m := p.connMgr
	active := m != nil && m.activeLocked()
	p.mu.Unlock()
	if !active || m.cc == nil {
		return diag.CongestionStats{}, false
	}
	s := m.cc.Snapshot()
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

// retireLocked 由持有 identityMu 的调用方执行：只有仍是当前身份的令牌才会换代。
func (m *managedQuicConn) retireLocked() {
	m.retireOnce.Do(func() {
		if m.pool.g == nil || m.tok == nil {
			return
		}
		m.pool.g.Retire(m.tok)
	})
}

// connEnded 在连接上下文结束后先停止接收新请求，再关闭资源并通知 Gen 换代。换代完成前
// 池不能先以 retired 拒绝新请求，否则引擎重试仍会命中同一个旧代。
func (p *quicPool) connEnded(m *managedQuicConn) {
	p.mu.Lock()
	p.startCloseLocked(m, true)
	p.mu.Unlock()
	p.finishConn(m)
}

func (p *quicPool) finishConn(m *managedQuicConn) {
	p.identityMu.Lock()
	p.mu.Lock()
	if m.closedLocked() {
		p.mu.Unlock()
		p.identityMu.Unlock()
		if m.tok != nil {
			m.tok.Finish()
		}
		return
	}
	p.startCloseLocked(m, true)
	p.mu.Unlock()

	m.closeResources()
	m.retireLocked()
	p.mu.Lock()
	delete(p.conns, m)
	p.markClosedLocked(m)
	p.mu.Unlock()
	p.identityMu.Unlock()
	if m.tok != nil {
		m.tok.Finish()
	}
	p.closeDrained()
}

// closeDrained 回收已排空的连接；退役池还要在无请求等待拨号时驱逐当前连接。
// unbound 未归零时可能仍有请求已选中某条连接但尚未触发 GotConn，不能关闭任何连接。
func (p *quicPool) closeDrained() {
	p.mu.Lock()
	if p.closed || p.unbound > 0 || p.selecting > 0 {
		p.mu.Unlock()
		return
	}
	waiting := p.retired && p.dialWait.Load() > 0
	var closers []*managedQuicConn
	if p.retired && !waiting {
		if m := p.connMgr; m != nil && p.drainConnLocked(m) {
			closers = append(closers, m)
		}
	}
	for m := range p.conns {
		if m.drainingLocked() && m.inflight.Load() == 0 {
			if p.startCloseLocked(m, false) {
				closers = append(closers, m)
			}
		}
	}
	p.mu.Unlock()
	for _, m := range closers {
		m.closeResources()
	}
}

// beginDial 登记一次在途拨号并返回 Close 时会取消的上下文。Add 与 Wait 由 p.mu 和
// closed 串行化：Close 置 closed 后不会再有新的 Add。
func (p *quicPool) beginDial() (context.Context, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, false
	}
	if p.dialCtx == nil {
		p.dialCtx, p.dialCancel = context.WithCancel(context.Background())
	}
	p.dials.Add(1)
	return p.dialCtx, true
}

// dial 是 http3.Transport 的拨号钩子：每个候选地址一个 UDP socket，失败立刻回收，
// 保证 UDP 文件描述符不随重拨泄漏。
func (p *quicPool) dial(ctx context.Context, addr string, tlsCfg *tls.Config, quicCfg *quic.Config) (*quic.Conn, error) {
	baseCtx, ok := p.beginDial()
	if !ok {
		return nil, fmt.Errorf("%w: %w", transport.ErrDialRetired, net.ErrClosed)
	}
	defer p.dials.Done()
	dialCtx, cancel := context.WithCancel(ctx)
	stopCancel := context.AfterFunc(baseCtx, cancel)
	defer stopCancel()
	defer cancel()
	ctx = dialCtx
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
			return nil, fmt.Errorf("%w: %w", transport.ErrDialRetired, net.ErrClosed)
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
	p.mu.Lock()
	defer p.mu.Unlock()
	m := p.resolveManagedConnLocked(c)
	if m == nil {
		return nil
	}
	return m.tok
}

func (p *quicPool) resolveManagedConnLocked(c net.Conn) *managedQuicConn {
	if c == nil {
		return nil
	}
	addr := c.LocalAddr()
	if addr == nil {
		return nil
	}
	local := addr.String()
	var fallback *managedQuicConn
	for m := range p.conns {
		if m.localAddr != local {
			continue
		}
		if m == p.connMgr {
			return m
		}
		if fallback == nil {
			fallback = m
		}
	}
	return fallback
}

// evictConn 标记上游已不再使用这条连接；仍被请求引用的连接先排空，空闲后由 closeDrained 关闭。
func (p *quicPool) evictConn(m *managedQuicConn) {
	var closeNow bool
	p.mu.Lock()
	if m != nil && m.activeLocked() {
		if m.inflight.Load() > 0 || p.unbound > 0 || p.selecting > 0 {
			p.startDrainLocked(m)
		} else {
			closeNow = p.startCloseLocked(m, false)
		}
	}
	p.mu.Unlock()
	if closeNow {
		m.closeResources()
	}
	p.closeDrained()
}

// bindManagedConn 在 p.mu 下把请求引用从旧连接或池级 unbound 转到新连接，转移中途不会
// 出现连接与池两边都不计数的窗口；closeDrained 也在此锁下先置 closing 再回收。
func (p *quicPool) bindManagedConn(c net.Conn, old *managedQuicConn, selecting bool) *managedQuicConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	if selecting && p.selecting > 0 {
		p.selecting--
	}
	m := p.resolveManagedConnLocked(c)
	if m != nil {
		if !m.openLocked() {
			m = nil
		} else if _, ok := p.conns[m]; !ok {
			m = nil
		}
	}
	if m == old {
		return m
	}
	if old != nil {
		old.inflight.Add(-1)
	}
	if m != nil {
		m.inflight.Add(1)
	}
	switch {
	case old == nil && m != nil:
		p.unbound--
	case old != nil && m == nil:
		p.unbound++
	}
	return m
}

func (p *quicPool) releaseRequestRef(m *managedQuicConn, selecting int) {
	p.mu.Lock()
	if selecting > 0 {
		p.selecting -= selecting
	}
	if m != nil {
		m.inflight.Add(-1)
	} else {
		p.unbound--
	}
	p.mu.Unlock()
}

// SameGenerationRedial 报告 h3 同代重拨是 GOAWAY/重试下的正常生命周期。
func (p *quicPool) SameGenerationRedial() bool { return true }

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

// install 收下这次拨号的 socket 与连接；池已关闭时拒绝，由调用方就地回收。
// 已退役（但未关闭）的池仍收下同代重拨：拨号是由已在池内的请求发起的，拒绝它会把
// 一次本可透明的重拨变成请求失败；该连接不挂新请求，随最后一条在飞请求排空回收。
// 没有请求在等待的迟到拨号（例如触发它的请求已取消）仍拒绝并就地回收。
// 仍有在飞流的旧连接不在这里关闭；已被顶替且自身已排空的旧连接会立即回收。
func (p *quicPool) install(qt *quic.Transport, pc net.PacketConn, conn *quic.Conn, cc *congestion.Conn) bool {
	p.identityMu.Lock()
	p.mu.Lock()
	if p.closed || (p.retired && p.dialWait.Load() == 0) {
		p.mu.Unlock()
		p.identityMu.Unlock()
		return false
	}
	localAddr := ""
	if conn != nil && conn.LocalAddr() != nil {
		localAddr = conn.LocalAddr().String()
	}
	m := &managedQuicConn{pool: p, qt: qt, pc: pc, conn: conn, localAddr: localAddr, cc: cc}
	if p.g != nil {
		m.tok = p.g.RegisterConn(m)
	}
	if p.conns == nil {
		p.conns = make(map[*managedQuicConn]struct{})
	}
	var closers []*managedQuicConn
	if old := p.connMgr; old != nil && old != m {
		if old.inflight.Load() > 0 || p.unbound > 0 || p.selecting > 0 {
			p.startDrainLocked(old)
		} else if p.startCloseLocked(old, false) {
			closers = append(closers, old)
		}
	}
	p.conns[m] = struct{}{}
	p.connMgr = m
	p.mu.Unlock()
	p.identityMu.Unlock()
	for _, old := range closers {
		old.closeResources()
	}
	p.closeDrained()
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
	return util.ResolveUDPAddrs(ctx, u.Hostname(), port)
}

var (
	_ connpool.Pool = (*quicPool)(nil)
)
