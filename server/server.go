package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/crypto"
	"github.com/nange/easyss/v3/log"
	serverconfig "github.com/nange/easyss/v3/server/config"
	"github.com/nange/easyss/v3/server/handler"
	"github.com/nange/easyss/v3/server/nextproxy"
	"github.com/nange/easyss/v3/stats"
	h3congestion "github.com/nange/easyss/v3/transport/http3/congestion"
)

type Server struct {
	cfg *serverconfig.FileConfig
	mux *http.ServeMux

	// mu 串行化启动发布与关闭：Shutdown 可能与 Start 并发。
	mu         sync.Mutex
	httpServer *http.Server
	// h3 的 Server.Serve 不拥有传入的 conn，端口释放只能靠 Shutdown 自己关 h3Conn。
	http3Server *http3.Server
	h3Conn      net.PacketConn
	// h3Monitor 收集服务端 h3 连接的控制器快照，只在 h3 启用时非 nil。
	h3Monitor *h3congestion.Monitor
	certCache *certmagic.Cache
	statsDone chan struct{}
	stopped   bool
}

// acmeProfileShortLived 只为 IP 标识符而设：LE 的 IP 地址证书必须是短生命周期证书，
// shortlived 是唯一允许 ip 标识符的 profile，名称写错会在启动期报 unknown profile name。
const acmeProfileShortLived = "shortlived"

// New 自己校验一次：测试与嵌入式调用会直接手搓 FileConfig，只靠配置加载路径校验等于留一条
// 绕过口子。Validate 是纯内存检查且幂等。
func New(cfg *serverconfig.FileConfig) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	s := &Server{
		cfg: cfg,
	}

	return s, nil
}

func (s *Server) initTLS() (*tls.Config, *certmagic.Cache, error) {
	cfg := s.cfg
	srvCfg := cfg.Server

	if cfg.UsesManualCertificate() {
		cert, err := tls.LoadX509KeyPair(srvCfg.CertPath, srvCfg.KeyPath)
		if err != nil {
			return nil, nil, fmt.Errorf("load cert: %w", err)
		}
		return &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   config.NextProtos,
			MinVersion:   tls.VersionTLS12,
		}, nil, nil
	}

	storagePath, err := certmagicStoragePath()
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(storagePath, 0700); err != nil {
		return nil, nil, fmt.Errorf("create certmagic storage: %w", err)
	}

	s.resolveEmail(storagePath)

	storage := &certmagic.FileStorage{Path: storagePath}

	tlsConfig, cache, err := s.manageCert(storage, false)
	if err != nil && shouldRetryFreshCertificate(err) {
		if cache != nil {
			cache.Stop()
		}
		_ = cleanCertmagicDomainAssets(context.Background(), storage, srvCfg.Host)
		tlsConfig, cache, err = s.manageCert(storage, true)
	}
	if err != nil {
		if cache != nil {
			cache.Stop()
		}
		return nil, nil, fmt.Errorf("certmagic: %w", err)
	}

	tlsConfig.NextProtos = append(slices.Clone(config.NextProtos), tlsConfig.NextProtos...)
	return tlsConfig, cache, nil
}

func (s *Server) manageCert(storage certmagic.Storage, disableARI bool) (*tls.Config, *certmagic.Cache, error) {
	var cmCfg *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) {
			return cmCfg, nil
		},
	})

	cmCfg = s.newCertmagicConfig(cache, storage, disableARI)

	acmeCfg := certmagic.DefaultACME
	acmeCfg.Agreed = true
	acmeCfg.Email = s.cfg.Server.Email
	acmeCfg.DisableHTTPChallenge = true
	// IP 标识符必须显式请求短生命周期 profile：LE 对 ip 标识符会自动选它，但"IP 证书只能是
	// 短生命周期证书"是这个模式的硬约束，写在请求里才不依赖服务端的自动选择。
	if s.cfg.ACMESubjectIsIP() {
		acmeCfg.Profile = acmeProfileShortLived
	}
	cmCfg.Issuers = []certmagic.Issuer{certmagic.NewACMEIssuer(cmCfg, acmeCfg)}

	tlsConfig := cmCfg.TLSConfig()
	err := cmCfg.ManageSync(context.Background(), []string{s.cfg.Server.Host})
	if err != nil {
		return nil, cache, err
	}
	return tlsConfig, cache, nil
}

// newCertmagicConfig 决定握手期的证书配置：IP-only 模式必须设 DefaultServerName，客户端按
// RFC 6066 连 IP 时不发 SNI，而 NAT 部署的本地地址（如 10.0.4.3）不是证书里的公网 IP。
func (s *Server) newCertmagicConfig(cache *certmagic.Cache, storage certmagic.Storage, disableARI bool) *certmagic.Config {
	cmCfg := certmagic.New(cache, certmagic.Config{
		Storage:    storage,
		DisableARI: disableARI,
	})
	if s.cfg.ACMESubjectIsIP() {
		cmCfg.DefaultServerName = s.cfg.Server.Host
	}
	return cmCfg
}

func (s *Server) resolveEmail(storagePath string) {
	if s.cfg.Server.Email != "" {
		return
	}
	if existing := findExistingACMEEmail(storagePath); existing != "" {
		s.cfg.Server.Email = existing
		log.Info("[SERVER] reused existing ACME email", "email", existing)
		return
	}
	s.cfg.Server.Email = randomEmail()
	log.Info("[SERVER] generated random ACME email", "email", s.cfg.Server.Email)
}

func (s *Server) statsLoop(done <-chan struct{}) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			snap := stats.Collect()
			log.Info("[SERVER_STATS]",
				"uptime", snap.Uptime().Round(time.Second),
				"tx", stats.HumanBytes(snap.BytesSent),
				"rx", stats.HumanBytes(snap.BytesRecv),
				"tcp", snap.ServerTCPStreams,
				"udp", snap.ServerUDPStreams,
				"icmp", snap.ServerICMPStreams,
				"hserr", snap.ServerHandshakeErrors,
				"scancel", snap.ServerStreamCancels,
				"fallback", snap.ServerFallbackPages,
				"probe", snap.ServerProbes,
				"padding", stats.HumanBytes(snap.PaddingBytes),
				"records", snap.RecordsWritten,
			)
			s.logH3Congestion()
		case <-done:
			return
		}
	}
}

// h3CongestionLogMax 是每个统计周期最多打印的连接数：未认证的握手连接也会被 Track，
// 日志面不能按连接数线性放大。
const h3CongestionLogMax = 8

// logH3Congestion 打出每条 h3 连接的控制器读数：入场被拦或提前退出只能靠这几行复盘。
// 与 /stats 同源；bbr 没有实测带宽、brutal 没有估算，这类 0 一律不输出。
func (s *Server) logH3Congestion() {
	snaps, elided := s.h3Monitor.Snapshots(h3CongestionLogMax)
	for _, snap := range snaps {
		args := []any{
			"mode", snap.Mode,
			"active", snap.Active,
			"target_mbps", config.BPSToMbps(snap.TargetBPS),
			"loss_pct", snap.LossPct * 100,
			"samples", snap.Samples,
			"srtt_ms", snap.SRTT.Milliseconds(),
			"min_rtt_ms", snap.MinRTT.Milliseconds(),
			"cwnd_kb", snap.Cwnd >> 10,
			"switches", snap.Switches,
		}
		if snap.CapBPS > 0 {
			args = append(args, "cap_mbps", config.BPSToMbps(snap.CapBPS))
		}
		if snap.EstimateBPS > 0 {
			args = append(args, "est_mbps", config.BPSToMbps(snap.EstimateBPS))
		}
		if snap.DeliveredBPS > 0 {
			args = append(args, "delivered_mbps", config.BPSToMbps(snap.DeliveredBPS))
		}
		if snap.RTTBase > 0 {
			args = append(args, "rtt_base_ms", snap.RTTBase.Milliseconds())
		}
		if snap.LastReason != "" {
			args = append(args, "last_reason", snap.LastReason)
		}
		log.Info("[SERVER] h3 congestion", args...)
	}
	if elided > 0 {
		log.Info("[SERVER] h3 congestion elided", "connections", elided)
	}
}

func certmagicStoragePath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("get executable path: %w", err)
	}
	if realExe, err := filepath.EvalSymlinks(exe); err == nil {
		exe = realExe
	}
	return certmagicStoragePathForExecutable(exe), nil
}

func certmagicStoragePathForExecutable(exe string) string {
	return filepath.Join(filepath.Dir(exe), "certmagic")
}

func findExistingACMEEmail(storagePath string) string {
	acmePath := filepath.Join(storagePath, "acme")
	caDirs, err := os.ReadDir(acmePath)
	if err != nil {
		return ""
	}

	var earliestEmail string
	var earliestTime time.Time
	for _, caDir := range caDirs {
		if !caDir.IsDir() {
			continue
		}
		usersPath := filepath.Join(acmePath, caDir.Name(), "users")
		emailDirs, err := os.ReadDir(usersPath)
		if err != nil {
			continue
		}
		for _, emailDir := range emailDirs {
			if !emailDir.IsDir() {
				continue
			}
			info, err := emailDir.Info()
			if err != nil {
				continue
			}
			if earliestEmail == "" || info.ModTime().Before(earliestTime) {
				earliestTime = info.ModTime()
				earliestEmail = emailDir.Name()
			}
		}
	}
	return earliestEmail
}

func randomEmail() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "admin_" + hex.EncodeToString(b) + "@gmail.com"
}

func shouldRetryFreshCertificate(err error) bool {
	if err == nil {
		return false
	}
	// 按类型分类 ACME 失败：detail 文本只在 Problem 类型本身不足以区分时兜底。
	if problem, ok := errors.AsType[acme.Problem](err); ok {
		// 404 在 ACME 语义下基本只来自 ARI（certID 不存在）。它比 detail 文本略宽，
		// 但重签只发生在启动阶段，接受这个已知的宽判据。
		if problem.Type == acme.ProblemTypeAlreadyReplaced ||
			problem.Status == http.StatusNotFound {
			return true
		}
		detail := strings.ToLower(problem.Detail)
		return strings.Contains(detail, "replaces field") ||
			strings.Contains(detail, "could not validate ari") ||
			strings.Contains(detail, "requested certificate was not found")
	}
	// 兼容没有 acme.Problem 包装的路径（上层可能把错误文本重新包装）。
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "replaces field") ||
		strings.Contains(msg, "could not validate ari") ||
		strings.Contains(msg, "requested certificate was not found")
}

func cleanCertmagicDomainAssets(ctx context.Context, storage certmagic.Storage, domain string) error {
	issuerKey := (&certmagic.ACMEIssuer{CA: certmagic.DefaultACME.CA}).IssuerKey()
	keys := []string{
		certmagic.StorageKeys.SiteCert(issuerKey, domain),
		certmagic.StorageKeys.SitePrivateKey(issuerKey, domain),
		certmagic.StorageKeys.SiteMeta(issuerKey, domain),
		certmagic.StorageKeys.CertsSitePrefix(issuerKey, domain),
	}
	var lastErr error
	for _, key := range keys {
		if err := storage.Delete(ctx, key); err != nil {
			lastErr = err
		}
	}
	return lastErr
}

func (s *Server) Start() error {
	cfg := s.cfg
	srvCfg := cfg.Server
	// 这里再算一次（幂等）是为了覆盖不经过配置加载的调用方，启动日志与后续派生看到同一个值。
	timeout := config.TimeoutDuration(cfg.Timeout)
	log.Info("[SERVER] starting", "listen", srvCfg.ListenAddr(), "host", srvCfg.Host, "timeout", int(timeout.Seconds()))

	// 口令是纯配置，必须在任何网络动作之前校验：漏填口令时不能先去碰 ACME，
	// 那会白白消耗一次签发尝试（示例配置里 password 故意留空）。
	masterKey, err := crypto.DeriveMasterKey(srvCfg.Password)
	if err != nil {
		if errors.Is(err, crypto.ErrPasswordEmpty) {
			return fmt.Errorf("derive master key: %w (set server.password to a random string of at least %d characters, e.g. openssl rand -hex 24)", err, config.MinPasswordLen)
		}
		return fmt.Errorf("derive master key: %w", err)
	}

	tlsConfig, certCache, err := s.initTLS()
	if err != nil {
		log.Error("[SERVER] init TLS failed", "err", err)
		return err
	}
	// 提交前缓存还不归 Server 所有：启动失败或 Shutdown 先到时由这里回收。
	committed := false
	defer func() {
		if !committed && certCache != nil {
			certCache.Stop()
		}
	}()
	if cfg.UsesManualCertificate() {
		log.Info("[SERVER] TLS mode: cert files", "cert", srvCfg.CertPath, "key", srvCfg.KeyPath)
	} else if cfg.ACMESubjectIsIP() {
		// IP-only 模式：LE 直接为这个公网 IPv4 签发短生命周期证书，只能用 tls-alpn-01 验证，
		// 因此公网 443 在首次签发与每次续期时都必须可达。
		log.Info("[SERVER] TLS mode: certmagic (Let's Encrypt IP certificate)",
			"subject", srvCfg.Host, "email", srvCfg.Email, "profile", acmeProfileShortLived,
			"challenge", "tls-alpn-01", "acme_requires", "inbound tcp/443 from the internet")
	} else {
		log.Info("[SERVER] TLS mode: certmagic (Let's Encrypt)", "host", srvCfg.Host, "email", srvCfg.Email)
	}

	timeouts := config.NewTimeouts(timeout)

	fallback, err := handler.NewFallback(handler.FallbackConfig{
		Target:       cfg.Fallback.Target,
		PreserveHost: cfg.Fallback.PreserveHost,
		CDNDomains:   cfg.Fallback.CDNDomains,
	})
	if err != nil {
		return fmt.Errorf("fallback target: %w", err)
	}
	if cfg.Fallback.Target != "" {
		log.Info("[SERVER] fallback target configured", "target", cfg.Fallback.Target, "preserve_host", cfg.Fallback.PreserveHost, "cdn_domains", cfg.Fallback.CDNDomains)
	}

	np, err := nextproxy.New(cfg.NextProxy.URL, cfg.NextProxy.EnableUDP, cfg.NextProxy.AllHost)
	if err != nil {
		log.Error("[SERVER] next proxy init failed", "err", err)
		return fmt.Errorf("next proxy: %w", err)
	}
	if np != nil {
		if err := np.LoadProxyFile(cfg.NextProxy.NextProxyFile); err != nil {
			log.Error("[SERVER] next proxy load file failed", "err", err)
			return fmt.Errorf("next proxy load file: %w", err)
		}
		np.SetDialTimeout(timeouts.Dial)
		log.Info("[SERVER] next proxy configured", "url", cfg.NextProxy.URL, "udp", cfg.NextProxy.EnableUDP, "all_host", cfg.NextProxy.AllHost)
	}

	proxyHandler, err := handler.NewProxyHandler(handler.ProxyHandlerConfig{
		MasterKey:             masterKey,
		AllowedMethods:        srvCfg.GetAllowedMethods(),
		Timeouts:              timeouts,
		Shaper:                cfg.Shaper,
		NextProxy:             np,
		Fallback:              fallback,
		DisableFailurePenalty: srvCfg.DisableFailurePenalty,
	})
	if err != nil {
		return fmt.Errorf("proxy handler: %w", err)
	}

	probePayload := make([]byte, config.ProbePayloadSize)
	if _, err := io.ReadFull(rand.Reader, probePayload); err != nil {
		return fmt.Errorf("generate probe payload: %w", err)
	}
	probeHandler, err := handler.NewProbeHandler(masterKey, probePayload, fallback)
	if err != nil {
		return fmt.Errorf("probe handler: %w", err)
	}

	s.mux = http.NewServeMux()
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fallback.Serve(w, r)
	})
	s.mux.Handle(config.EndpointTCP, proxyHandler)
	s.mux.Handle(config.EndpointUDP, proxyHandler)
	s.mux.Handle(config.EndpointICMP, proxyHandler)
	s.mux.Handle(config.EndpointProbe, probeHandler)

	baseHandler := caddyServerHeaderHandler{next: s.mux}
	srv := buildHTTPServer(cfg, tlsConfig, baseHandler, timeout)

	var h3 *h3Runtime
	if cfg.Transport.H3EnabledOrDefault() {
		h3, err = s.initH3(tlsConfig, timeout, baseHandler)
		if err != nil {
			if cfg.Transport.H3ExplicitlyEnabled() {
				return err
			}
			h3 = nil
			log.Warn("[SERVER] h3 disabled: initialize failed", "err", err)
		} else {
			// 与 TCP 共用一个端口号；h3 侧挂裸 mux，Alt-Svc 只加在 TCP 响应上。
			altPort := srvCfg.Port
			if altPort == 0 {
				altPort = config.DefaultServerPort
			}
			srv.Handler = altSvcHandler{next: baseHandler, port: altPort}
		}
	}

	statsDone := make(chan struct{})
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		if h3 != nil {
			_ = h3.conn.Close()
		}
		return http.ErrServerClosed
	}
	s.httpServer = srv
	if h3 != nil {
		s.http3Server = h3.server
		s.h3Conn = h3.conn
		s.h3Monitor = h3.monitor
	}
	s.certCache = certCache
	s.statsDone = statsDone
	committed = true
	s.mu.Unlock()

	ln, err := listenTCP(srvCfg.ListenAddr())
	if err != nil {
		// UDP 端口此时已归 Server 所有，但 h3 的 Serve 还没起，Shutdown 未必会被调用。
		if h3 != nil {
			_ = h3.conn.Close()
		}
		return fmt.Errorf("listen %s: %w", srvCfg.ListenAddr(), err)
	}

	// 打进生效的 HTTP/2 参数：上传速度上不去时，第一件事是确认服务端给了多大的窗口与并发流。
	log.Info("[SERVER] listening",
		"addr", ln.Addr().String(),
		"mptcp", false,
		"routes", []string{"/", config.EndpointTCP, config.EndpointUDP, config.EndpointICMP, config.EndpointProbe},
		"probe_payload_bytes", len(probePayload),
		"h2_max_frame_size", srv.HTTP2.MaxReadFrameSize,
		"h2_recv_buf_stream", srv.HTTP2.MaxReceiveBufferPerStream,
		"h2_recv_buf_conn", srv.HTTP2.MaxReceiveBufferPerConnection,
		"h2_max_concurrent_streams", srv.HTTP2.MaxConcurrentStreams)

	if h3 != nil {
		log.Info("[SERVER] listening (h3)", "addr", h3.conn.LocalAddr().String(), "max_concurrent_streams", config.HTTP3ServerMaxConcurrentStreams, "conn_recv_window_max", config.HTTP3ServerMaxConnRecvWindow, "idle_timeout", config.HTTP3ServerMaxIdleTimeout, "congestion", h3.cc.Mode(), "effective_max_tx_mbps", config.BPSToMbps(h3.cc.EffectiveMaxTxBPS()), "max_rx_mbps", config.BPSToMbps(h3.cc.MaxRxBPS()))
		go func() {
			// h3 失败不连坐 TCP：同端口的 TCP 伪装与代理必须继续服务。
			if err := h3.server.Serve(h3.conn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("[SERVER] h3 serve stopped", "err", err)
			}
		}()
	}

	go s.statsLoop(statsDone)
	return srv.ServeTLS(ln, "", "")
}

// listenTCP 绑定监听地址并显式关闭 MPTCP：Go 1.24+ 默认给 listen socket 打开 MPTCP
// （见 go.mod 的 godebug multipathtcp=0），而 MPTCP 监听面是内核 TCP 漏洞的利用入口，
// 本服务端也没有 MPTCP 客户端。
func listenTCP(addr string) (net.Listener, error) {
	lc := net.ListenConfig{}
	lc.SetMultipathTCP(false)
	return lc.Listen(context.Background(), "tcp", addr)
}

// buildHTTPServer 的 HTTP/2 参数按上传吞吐量定尺寸：流级接收窗口决定单条上传流的在途数据量
// （吞吐 ≈ 窗口/RTT），连接级窗口是每连接上界。这里只保留 0 值兜底。
func buildHTTPServer(cfg *serverconfig.FileConfig, tlsConfig *tls.Config, handler http.Handler, timeout time.Duration) *http.Server {
	http2Cfg := &http.HTTP2Config{
		MaxReadFrameSize:              effectiveH2(cfg.Transport.H2MaxFrameSize, config.HTTP2ServerMaxReadFrameSize),
		MaxReceiveBufferPerConnection: effectiveH2(cfg.Transport.H2RecvBufConn, config.HTTP2ServerReceiveBufferPerConnection),
		MaxReceiveBufferPerStream:     effectiveH2(cfg.Transport.H2RecvBufStream, config.HTTP2ServerReceiveBufferPerStream),
		MaxConcurrentStreams:          config.HTTP2ServerMaxConcurrentStreams,
		// 响应写最终都排进这条连接唯一的写循环；没有上界的网络写会让一个停住的
		// 对端拖住整条连接上的 handler 收尾。
		WriteByteTimeout: timeout,
	}

	// 连接级窗口同时是流级窗口的硬上限：配得比流级窗口小，单条流的在途额度就由它决定，
	// 且不会以其他方式暴露。只告警不纠正：压小连接窗口往往是有意的内存收敛。
	if http2Cfg.MaxReceiveBufferPerConnection < http2Cfg.MaxReceiveBufferPerStream {
		log.Warn("[SERVER] h2 connection receive window is smaller than the per-stream window: the effective per-stream in-flight limit is the connection window",
			"h2_recv_buf_conn", http2Cfg.MaxReceiveBufferPerConnection,
			"h2_recv_buf_stream", http2Cfg.MaxReceiveBufferPerStream)
	}

	srv := &http.Server{
		Addr:              cfg.Server.ListenAddr(),
		TLSConfig:         tlsConfig,
		Handler:           handler,
		ErrorLog:          stdErrorLog(),
		Protocols:         &http.Protocols{},
		HTTP2:             http2Cfg,
		IdleTimeout:       8 * timeout,
		ReadHeaderTimeout: min(timeout/2, 10*time.Second),
		MaxHeaderBytes:    config.ServerMaxHeaderBytes,
	}
	srv.Protocols.SetHTTP1(true)
	srv.Protocols.SetHTTP2(true)
	return srv
}

// 越界值由 config.LoadConfig 拒绝；0 值兜底让绕过配置加载的调用方拿到默认值而不是 0。
func effectiveH2(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

type h3Runtime struct {
	server  *http3.Server
	conn    net.PacketConn
	cc      *h3congestion.Factory
	monitor *h3congestion.Monitor
}

// initH3 绑定 UDP 并构造与 TCP 共端口的 h3 server；失败时不发布任何字段。
func (s *Server) initH3(tlsConfig *tls.Config, timeout time.Duration, handler http.Handler) (*h3Runtime, error) {
	cfg := s.cfg
	srvCfg := cfg.Server
	udpAddr, err := net.ResolveUDPAddr("udp", srvCfg.ListenAddr())
	if err != nil {
		return nil, fmt.Errorf("resolve h3 address %s: %w", srvCfg.ListenAddr(), err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("listen udp %s: %w", srvCfg.ListenAddr(), err)
	}
	txBPS, rxBPS := config.ResolveServerH3BandwidthBPS(
		config.MbpsToBPS(cfg.Transport.H3MaxTxMbps),
		config.MbpsToBPS(cfg.Transport.H3MaxRxMbps),
	)
	cc, err := h3congestion.New(h3congestion.Config{
		Mode:     h3congestion.Mode(cfg.Transport.H3Congestion),
		MaxTxBPS: txBPS,
		MaxRxBPS: rxBPS,
	})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("h3 congestion: %w", err)
	}
	// 服务端没有 /stats：ConnContext 登记连接，[SERVER_STATS] 每 30s 打一次快照。
	monitor := h3congestion.NewMonitor()
	// TLSConfig 原样交给 http3.Server：它自行克隆并把 ALPN 换成 h3，TCP 侧的 ALPN 不受影响。
	h3srv := &http3.Server{
		Handler:   handler,
		TLSConfig: tlsConfig,
		// HTTP/3 的 SETTINGS_MAX_FIELD_SECTION_SIZE 用独立上限，对齐 Caddy 的 16KiB。
		MaxHeaderBytes: config.HTTP3ServerMaxHeaderBytes,
		IdleTimeout:    8 * timeout,
		ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
			c := cc.NewConn()
			c.Install(conn)
			monitor.Track(conn.Context(), c)
			// 握手完成即可触发，此时还没做首记录认证：用 Debug，认证后的路径才是 INFO。
			snap := c.Snapshot()
			log.Debug("[SERVER] h3 connection congestion",
				"remote", conn.RemoteAddr().String(),
				"mode", snap.Mode,
				"active", snap.Active,
				"target_mbps", config.BPSToMbps(snap.TargetBPS))
			return h3congestion.WithNegotiator(ctx, c)
		},
		QUICConfig: &quic.Config{
			// QUIC 传输参数对齐 Caddy：初始接收窗口、入站流数与空闲超时都显式传入，自动调窗
			// 上限抬到 32MB。
			MaxIdleTimeout:                 config.HTTP3ServerMaxIdleTimeout,
			InitialStreamReceiveWindow:     config.HTTP3ServerInitialStreamRecvWindow,
			InitialConnectionReceiveWindow: config.HTTP3ServerInitialConnRecvWindow,
			MaxConnectionReceiveWindow:     config.HTTP3ServerMaxConnRecvWindow,
			MaxIncomingStreams:             config.HTTP3ServerMaxConcurrentStreams,
			MaxIncomingUniStreams:          config.HTTP3ServerMaxIncomingUniStreams,
			InitialPacketSize:              config.HTTP3ServerInitialPacketSize,
		},
	}
	return &h3Runtime{server: h3srv, conn: conn, cc: cc, monitor: monitor}, nil
}

// caddyServerHeaderHandler 对应 Caddy HTTP server 在进入路由前设置 Server 头的位置。
// 放在 TCP 与 H3 共用的入口，后续处理程序仍可按各自语义覆盖它。
type caddyServerHeaderHandler struct {
	next http.Handler
}

func (h caddyServerHeaderHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "Caddy")
	h.next.ServeHTTP(w, r)
}

// altSvcHandler 把 TCP 响应指到同端口的 h3；h3 侧直接使用入口 handler，避免 h3 响应自己声明自己。
type altSvcHandler struct {
	next http.Handler
	port int
}

func (h altSvcHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Alt-Svc", fmt.Sprintf(`h3=":%d"; ma=86400`, h.port))
	h.next.ServeHTTP(w, r)
}

func (s *Server) Shutdown(ctx context.Context) error {
	log.Info("[SERVER] shutting down")

	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return nil
	}
	s.stopped = true
	httpServer, certCache, statsDone := s.httpServer, s.certCache, s.statsDone
	h3srv, h3Conn := s.http3Server, s.h3Conn
	s.httpServer, s.certCache, s.statsDone = nil, nil, nil
	s.http3Server, s.h3Conn = nil, nil
	s.mu.Unlock()

	if statsDone != nil {
		close(statsDone)
	}
	if certCache != nil {
		certCache.Stop()
	}
	// 先关 h3 Server 再关 UDP socket：socket 由本进程持有，Server 关闭不会释放它。
	if h3srv != nil {
		_ = h3srv.Close()
	}
	if h3Conn != nil {
		_ = h3Conn.Close()
	}
	if httpServer != nil {
		return httpServer.Shutdown(ctx)
	}
	return nil
}

// stdErrorLog 把 http.Server/HTTP2 的内部日志（连接级错误、PING 超时、TLS 握手错误）转接到
// easyss 的 slog 日志器。
func stdErrorLog() *stdlog.Logger {
	return stdlog.New(slogErrorWriter{}, "", 0)
}

type slogErrorWriter struct{}

func (slogErrorWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	if msg == "" {
		return len(p), nil
	}
	// 公网扫描、客户端主动断开、协议/套件不匹配都会走到这里，但只影响该连接。
	if isTLSHandshakeClientNoise(msg) {
		log.Debug("[HTTP2]", "detail", msg)
	} else {
		log.Error("[HTTP2]", "detail", msg)
	}
	return len(p), nil
}

// isTLSHandshakeClientNoise 识别客户端侧握手失败。标准库只把原因作为 ErrorLog 文本
// 暴露，没有结构化错误；证书获取失败等文本可能也含 EOF，因此这里只匹配握手层前缀。
func isTLSHandshakeClientNoise(msg string) bool {
	const prefix = "http: TLS handshake error from "
	rest, ok := strings.CutPrefix(msg, prefix)
	if !ok {
		return false
	}
	// 对端地址可能含 IPv6 冒号；地址与握手错误文本之间以 ": " 分隔。
	_, errText, ok := strings.Cut(rest, ": ")
	if !ok {
		return false
	}
	switch errText {
	case "EOF", "unexpected EOF", "use of closed network connection":
		return true
	}
	if strings.HasPrefix(errText, "read tcp") || strings.HasPrefix(errText, "write tcp") {
		return true
	}
	for _, s := range tlsHandshakeClientNoisePrefixes {
		if strings.HasPrefix(errText, s) {
			return true
		}
	}
	for _, s := range tlsRemoteClientAlertPrefixes {
		if strings.HasPrefix(errText, s) {
			return true
		}
	}
	return false
}

// 这些前缀都只由客户端输入触发（扫描器、旧客户端、协议参数不兼容），
// 不包含证书获取、配置或内部错误。
var tlsHandshakeClientNoisePrefixes = [...]string{
	"client sent an HTTP request to an HTTPS server",
	"tls: first record does not look like a TLS handshake",
	"tls: unsupported SSLv2 handshake received",
	"tls: oversized record received",
	"tls: received record with version",
	"tls: malformed ",
	"tls: handshake message of length ",
	"tls: client requested unsupported application protocols",
	"tls: client offered only unsupported versions",
	"tls: no cipher suite supported by both client and server",
	"tls: no key exchanges supported by both client and server",
	"tls: client does not support uncompressed connections",
	"tls: client offered only incompatible point formats",
	"tls: client using inappropriate protocol fallback",
}

// 只放行客户端不兼容或取消类 alert；坏证书/过期/未知 CA 等证书类 alert
// 继续留在 ERROR，以免掩盖证书链或续期故障。
var tlsRemoteClientAlertPrefixes = [...]string{
	"remote error: tls: handshake failure",
	"remote error: tls: protocol version not supported",
	"remote error: tls: user canceled",
	"remote error: tls: unsupported extension",
	"remote error: tls: no application protocol",
}
