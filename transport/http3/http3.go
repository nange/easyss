package http3

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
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
	"github.com/nange/easyss/v3/transport/diag"
	"github.com/nange/easyss/v3/transport/genpool"
	"github.com/nange/easyss/v3/transport/http3/congestion"
	"github.com/nange/easyss/v3/transport/internal/browser"
	"github.com/nange/easyss/v3/util"
)

// Config 是 h3 适配器的输入：调度由 genpool 负责，这里只管代内 QUIC 连接。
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

// New 构建 HTTP/3 传输。genpool 管理逻辑代；本包管理代内 QUIC 连接。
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

	f := &factory{cfg: cfg, timeouts: timeouts, cc: cc, randReader: rand.Reader}
	// h3 的字节预算固定取 config.HTTP3ConnMaxBytes，不读 Config.ConnMaxBytes；
	// 空闲回收与 h2 一致，寿命按 HTTP3ConnLifetimeFactor 放宽以减少重握手和重新爬坡。
	return genpool.NewH3(genpool.Config{
		Pool:      poolConfig(timeouts, func() genpool.Generation { return f.NewPool() }),
		ServerURL: cfg.ServerURL, UserAgent: browser.ChromeUserAgent(), ProbeToken: cfg.ProbeToken, OnResponse: cfg.OnResponse,
	})
}

func poolConfig(timeouts config.Timeouts, newGeneration func() genpool.Generation) genpool.PoolConfig {
	return genpool.PoolConfig{
		NewGeneration:  newGeneration,
		MaxGenerations: config.HTTP3MaxGenerations,
		GrowAt:         config.HTTP3PerConnStreamBaseline,
		IdleTimeout:    timeouts.IdleConn,
		MaxLifetime:    timeouts.HTTP3ConnLifetime(),
		MaxBytes:       config.HTTP3ConnMaxBytes,
	}
}

type factory struct {
	cfg        Config
	timeouts   config.Timeouts
	cc         *congestion.Factory
	randReader io.Reader
}

const (
	settingQPACKMaxTableCapacity = 0x1
	settingQPACKBlockedStreams   = 0x7

	// Chrome 159 的 QPACK 取值。quic-go 的 QPACK 解码器只有静态表，宣告动态表容量只是对齐
	// 指纹，依赖对端不引用动态表条目（easyss 服务端同为 quic-go，不会使用动态表）。
	chromeQPACKMaxTableCapacity = 65536
	chromeQPACKBlockedStreams   = 100

	// Chrome 的 GREASE 设置 ID 形如 0x1f*N+0x21；quiche 用两个独立 uint32 随机数分别当 N 和值。
	greaseSettingIDMultiplier = 0x1f
	greaseSettingIDOffset     = 0x21
)

// newAdditionalSettings 为一条物理连接生成 Chrome 风格的 HTTP/3 SETTINGS 附加值：
// QPACK 两项加一个 GREASE；每次调用都新建 map 并重新抽取，pool 之间不共享。
func newAdditionalSettings(random io.Reader) map[uint64]uint64 {
	var raw [8]byte
	if _, err := io.ReadFull(random, raw[:]); err != nil {
		// 随机源失败不能退化成固定指纹；生产用的 crypto/rand.Reader 失败时同样会崩溃。
		panic("http3: crypto/rand unavailable: " + err.Error())
	}
	greaseID := greaseSettingIDMultiplier*uint64(binary.BigEndian.Uint32(raw[:4])) + greaseSettingIDOffset
	return map[uint64]uint64{
		settingQPACKMaxTableCapacity: chromeQPACKMaxTableCapacity,
		settingQPACKBlockedStreams:   chromeQPACKBlockedStreams,
		greaseID:                     uint64(binary.BigEndian.Uint32(raw[4:])),
	}
}

func (f *factory) NewPool() *quicPool {
	p := &quicPool{cfg: f.cfg, timeouts: f.timeouts, ccFactory: f.cc}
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
			// http3.Transport.init 在 ChromeParrot 于 quic 层强制开启前检查这里的值。
			EnableDatagrams: true,
		},
		EnableDatagrams:        true,
		AdditionalSettings:     newAdditionalSettings(f.randReader),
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
// 连接身份随连接结束作废；换代只让调度不再选中这一代，不关闭仍在承载旧流的连接。
type managedQuicConn struct {
	pool *quicPool
	qt   *quic.Transport
	pc   net.PacketConn
	conn *quic.Conn
	// localAddr 把 GotConn 回报的 fakeConn 映射回代内连接，仅用于请求引用计数。
	localAddr string
	// inflight 是仍实际使用这条连接的请求数（含响应体读取）；旧连接靠它独立排空，
	// 不能被其他代连接上的长流拖住。state 由 pool.mu 保护，所有转换经同一入口。
	inflight atomic.Int64
	state    connState
	// cc 与 peerBPS 归连接所有，避免旧连接的协商改到替代连接。peerMu 串行化同一连接
	// 的协商去重与控制器写入，使 peerBPS 只用于日志去重且与 cc 的最终值一致。
	cc      *congestion.Conn
	peerMu  sync.Mutex
	peerBPS uint64
	// localEnd 表示由本层主动驱逐或关闭，连接上下文随之结束不算路径故障证据。
	localEnd bool

	closeOnce sync.Once
}

type connState uint8

const (
	connActive connState = iota
	connDraining
	connClosing
	connClosed
)

// Close 是 Gen 持有的连接身份：按身份关闭只影响这一条连接，其他代的新连接不会被连带关闭。
func (m *managedQuicConn) Close() error {
	if m.pool != nil {
		p := m.pool
		p.mu.Lock()
		if m.state == connActive || m.state == connDraining {
			p.transitionConnLocked(m, connClosing, true)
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

// transitionConnLocked 是连接状态的唯一转换入口，调用方必须持有 p.mu。
func (p *quicPool) transitionConnLocked(m *managedQuicConn, next connState, force bool) bool {
	if m == nil {
		return false
	}
	allowed := false
	switch m.state {
	case connActive:
		allowed = next == connDraining || next == connClosing
	case connDraining:
		allowed = next == connClosing
	case connClosing:
		allowed = next == connClosed
	}
	if !allowed || (next == connClosing && !force && m.inflight.Load() != 0) {
		return false
	}
	m.state = next
	if next != connActive && p.connMgr == m {
		p.connMgr = nil
	}
	return true
}

// quicPool 是一代 QUIC 连接池：一个 http3.Transport（每 host 一条当前连接）；拨号闸门
// 保证同代只允许一条物理连接，重拨请求被拒绝。
type quicPool struct {
	cfg       Config
	timeouts  config.Timeouts
	ccFactory *congestion.Factory
	tr        *http3.Transport
	// rt 是 RoundTrip 的入口；生产路径等于 tr，测试可注入 stub 验证头协商契约。
	rt http.RoundTripper

	mu sync.Mutex
	// conns 至多保存这一代的一条物理连接；保留映射用于 GotConn 身份反查与关闭清理。
	conns   map[*managedQuicConn]struct{}
	connMgr *managedQuicConn
	// closed 由 Close 置位：拨号与关闭是并发路径，握手收尾可能晚于 Close，装进来的
	// socket 之后再也没人能关。closeDone/closeErr 让并发 Close 等待同一关闭完成。
	closed    bool
	closeDone chan struct{}
	closeErr  error
	// 一代只允许一次物理拨号；任何重拨尝试都让这一代不可再接收新流。
	dialClaimed bool
	dialing     bool
	exhausted   bool
	failure     error
	// dialCtx/dialCancel 取消在途拨号；dials 的 Add 与 Wait 由 p.mu 和 closed 串行化。
	dialCtx    context.Context
	dialCancel context.CancelFunc
	dials      sync.WaitGroup
	// inflight 是这一代还在飞的请求数：从 RoundTrip 开始，到响应体读完、关闭或请求
	// 上下文结束为止。
	// http3.Transport 用 useCount 判空闲，而它在 RoundTrip 一返回（响应头到达）就归零，
	// 流式读响应体的连接会被 CloseIdleConnections 整条关掉，同连接的流一起断。
	inflight atomic.Int64
	// unbound 是已通过准入、但当前没有绑定到某条连接的请求数，由 p.mu 保护。
	// 这类请求仍可能被 http3.Transport 选中，存在时 closeDrained 不回收连接。
	unbound int
	// selecting 是已收到上游 GetConn、尚未收到 GotConn 的选择次数，由 p.mu 保护。
	// 重试请求仍把引用记在已选连接上，这段窗口必须单独保护它即将绑定的连接。
	selecting int
}

func (p *quicPool) RoundTrip(req *http.Request) (*http.Response, error) {
	p.mu.Lock()
	if p.closed || p.exhausted {
		p.mu.Unlock()
		return nil, errH3PoolRetired
	}
	p.inflight.Add(1)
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
	if err != nil && req.Context().Err() == nil {
		p.noteRequestError(err)
	}
	p.closeDrained()
	if err != nil || resp == nil {
		if err != nil {
			tracker.evictIfSingleAttempt(err)
		}
		stopCancel()
		release()
		if err != nil && req.Context().Err() == nil &&
			!errors.Is(err, transport.ErrPoolRetired) && !errors.Is(err, transport.ErrDialRetired) &&
			p.failureCause() != nil {
			return nil, &transport.ConnectionFailureError{Cause: err}
		}
		return resp, err
	}
	if bps, ok := congestion.ParseBPS(resp.Header.Get(congestion.HeaderTX)); ok {
		tracker.applyPeerBPS(bps)
	}
	if resp.Body != nil {
		body := &inflightBody{
			ReadCloser: resp.Body,
			release:    func() { stopCancel(); release() },
		}
		resp.Body = &quicFailureBody{ReadCloser: body, pool: p, ctx: req.Context()}
	} else {
		stopCancel()
		release()
	}
	return resp, nil
}

type quicFailureBody struct {
	io.ReadCloser
	pool *quicPool
	ctx  context.Context
}

func (b *quicFailureBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF && b.pool != nil && (b.ctx == nil || b.ctx.Err() == nil) && b.pool.failureCause() != nil {
		if errors.Is(err, transport.ErrPoolRetired) || errors.Is(err, transport.ErrDialRetired) {
			return n, err
		}
		return n, &transport.ConnectionFailureError{Cause: err}
	}
	return n, err
}

func (p *quicPool) failureCause() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	return p.failure
}

// noteRequestError 只在请求报错且它实际绑定的物理连接已经结束时记故障；仍存活的
// QUIC 连接上的流级错误不升级为路径证据。
func (p *quicPool) noteRequestError(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.failure != nil || p.connMgr == nil || p.connMgr.conn == nil {
		return
	}
	if p.connMgr.conn.Context().Err() != nil {
		p.failure = err
		p.exhausted = true
	}
}

func (p *quicPool) Available() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.exhausted {
		return false
	}
	if !p.dialClaimed || p.dialing {
		return true
	}
	return p.connMgr != nil
}

// errH3PoolRetired 只用于 RoundTrip 入口拒绝：请求体未被读取，引擎可换新一代重试。
var errH3PoolRetired = fmt.Errorf("%w: %w", transport.ErrPoolRetired, net.ErrClosed)

// requestConnTracker 首次绑定把请求从池级 unbound 转给实际连接；同一次 RoundTrip 内若
// quic-go 重新上报连接，引用按连接身份转移；同代第二次拨号会被闸门拒绝。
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

func (p *quicPool) CloseIdleConnections() {
	// 有流在飞时这一代不空闲：http3.Transport 的 useCount 在响应头到达时就归零，
	// 交给它会把承载流式响应体的连接整条关掉（CONNECTION_CLOSE 0x0）。判死与退役
	// 路径不经过引擎的 active 守卫，这里是那些调用唯一的防线。
	if p.inflight.Load() != 0 {
		return
	}
	p.tr.CloseIdleConnections()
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
		p.transitionConnLocked(m, connClosing, true)
		conns = append(conns, m)
	}
	p.conns = nil
	p.connMgr = nil
	p.mu.Unlock()
	cancelDials()
	p.dials.Wait()
	err := p.tr.Close()
	for _, m := range conns {
		m.closeResources()
		p.mu.Lock()
		p.transitionConnLocked(m, connClosed, true)
		p.mu.Unlock()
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
	return m != nil && m.state == connActive && m.conn != nil && m.conn.Context().Err() == nil
}

// CongestionStats 只报告池当前连接自己的控制器；
// 旧连接上的迟到响应只更新旧控制器，不会改变这里读取的 connMgr。
func (p *quicPool) CongestionStats() (diag.CongestionStats, bool) {
	p.mu.Lock()
	m := p.connMgr
	active := m != nil && m.state == connActive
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

// connEnded 在连接上下文结束后停止接收新请求并回收该物理连接的资源。
func (p *quicPool) connEnded(m *managedQuicConn) {
	p.mu.Lock()
	if !p.closed && !m.localEnd {
		p.exhausted = true
		if p.failure == nil {
			p.failure = fmt.Errorf("http3: connection ended: %w", m.conn.Context().Err())
		}
	}
	if m.state == connActive || m.state == connDraining {
		p.transitionConnLocked(m, connClosing, true)
	}
	p.mu.Unlock()
	p.finishConn(m)
}

func (p *quicPool) finishConn(m *managedQuicConn) {
	p.mu.Lock()
	if m.state == connClosed {
		p.mu.Unlock()
		return
	}
	p.transitionConnLocked(m, connClosing, true)
	p.mu.Unlock()

	m.closeResources()
	p.mu.Lock()
	delete(p.conns, m)
	p.transitionConnLocked(m, connClosed, true)
	p.mu.Unlock()
	p.closeDrained()
}

// closeDrained 回收已标记 draining 且自身已排空的连接。
// unbound 未归零时可能仍有请求已选中某条连接但尚未触发 GotConn，不能关闭任何连接。
func (p *quicPool) closeDrained() {
	p.mu.Lock()
	if p.closed || p.unbound > 0 || p.selecting > 0 {
		p.mu.Unlock()
		return
	}
	var closers []*managedQuicConn
	for m := range p.conns {
		if m.state == connDraining && m.inflight.Load() == 0 {
			if p.transitionConnLocked(m, connClosing, false) {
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
func (p *quicPool) beginDial() (context.Context, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, fmt.Errorf("%w: %w", transport.ErrDialRetired, net.ErrClosed)
	}
	if p.dialClaimed {
		p.exhausted = true
		return nil, errH3PoolRetired
	}
	if p.dialCtx == nil {
		p.dialCtx, p.dialCancel = context.WithCancel(context.Background())
	}
	p.dialClaimed = true
	p.dialing = true
	p.dials.Add(1)
	return p.dialCtx, nil
}

// dial 是 http3.Transport 的拨号钩子：每个候选地址一个 UDP socket，失败立刻回收，
// 保证 UDP 文件描述符不随失败拨号泄漏。
func (p *quicPool) dial(ctx context.Context, addr string, tlsCfg *tls.Config, quicCfg *quic.Config) (out *quic.Conn, err error) {
	baseCtx, err := p.beginDial()
	if err != nil {
		return nil, err
	}
	defer p.dials.Done()
	defer func() {
		if err == nil {
			return
		}
		p.mu.Lock()
		p.dialing = false
		p.exhausted = true
		if !p.closed && ctx.Err() == nil && p.failure == nil {
			p.failure = err
		}
		p.mu.Unlock()
	}()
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
		// 每个 Transport 只承载这一条连接；Chrome 的 Initial 源 CID 为空，默认生成器会给 4 字节。
		qt := &quic.Transport{
			Conn:                  pc,
			ConnectionIDGenerator: quic.ZeroLengthConnectionIDGenerator{},
		}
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
			// 每条连接打一条：轮换后，auto 的起始算法与本端目标都会重新开始。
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

// 每条连接各自绑定一个 UDP socket，因此 LocalAddr 在池内唯一。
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
	if m != nil {
		m.localEnd = true
	}
	if m != nil && !p.closed {
		p.exhausted = true
	}
	if m != nil && m.state == connActive {
		if m.inflight.Load() > 0 || p.unbound > 0 || p.selecting > 0 {
			p.transitionConnLocked(m, connDraining, false)
		} else {
			closeNow = p.transitionConnLocked(m, connClosing, false)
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
		if m.state != connActive && m.state != connDraining {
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

// Connections reports live QUIC connections held by this generation for stats.
func (p *quicPool) Connections() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.conns)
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

// install 只接收这一代的第一次成功拨号；第二次连接、关闭或已耗尽的一代都拒绝，
// 由调用方就地回收迟到的 socket。
func (p *quicPool) install(qt *quic.Transport, pc net.PacketConn, conn *quic.Conn, cc *congestion.Conn) bool {
	p.mu.Lock()
	if p.closed || p.exhausted || p.connMgr != nil {
		p.mu.Unlock()
		return false
	}
	localAddr := ""
	if conn != nil && conn.LocalAddr() != nil {
		localAddr = conn.LocalAddr().String()
	}
	m := &managedQuicConn{pool: p, qt: qt, pc: pc, conn: conn, localAddr: localAddr, cc: cc, state: connActive}
	if p.conns == nil {
		p.conns = make(map[*managedQuicConn]struct{})
	}
	p.conns[m] = struct{}{}
	p.connMgr = m
	p.dialing = false
	p.mu.Unlock()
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
