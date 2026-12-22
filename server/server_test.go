package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/log"
	serverconfig "github.com/nange/easyss/v3/server/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// logRecorder 捕获包级日志器的记录。server 包的用例不并行，替换包级日志器是安全的。
type logRecorder struct {
	mu      sync.Mutex
	records []slog.Record
}

func (r *logRecorder) Enabled(context.Context, slog.Level) bool { return true }

func (r *logRecorder) Handle(_ context.Context, rec slog.Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records = append(r.records, rec.Clone())
	return nil
}

func (r *logRecorder) WithAttrs([]slog.Attr) slog.Handler { return r }
func (r *logRecorder) WithGroup(string) slog.Handler      { return r }

// warnings 返回级别不低于 Warn 的记录。
func (r *logRecorder) warnings() []slog.Record {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []slog.Record
	for _, rec := range r.records {
		if rec.Level >= slog.LevelWarn {
			out = append(out, rec)
		}
	}
	return out
}

func (r *logRecorder) at(level slog.Level) []slog.Record {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []slog.Record
	for _, rec := range r.records {
		if rec.Level == level {
			out = append(out, rec)
		}
	}
	return out
}

func captureServerLogs(t *testing.T) *logRecorder {
	t.Helper()
	rec := &logRecorder{}
	prev := log.Logger()
	log.SetLogger(slog.New(rec))
	t.Cleanup(func() { log.SetLogger(prev) })
	return rec
}

// 客户端握手噪声只影响单个连接，应降为 DEBUG；证书获取失败、panic 等仍是 ERROR。
func TestStdErrorLogClassifiesTLSHandshakeErrors(t *testing.T) {
	rec := captureServerLogs(t)
	writer := slogErrorWriter{}

	clientNoise := []string{
		`http: TLS handshake error from 198.51.100.20:60966: read tcp 203.0.113.10:443->198.51.100.20:60966: read: connection reset by peer`,
		`http: TLS handshake error from 198.51.100.20:15040: EOF`,
		`http: TLS handshake error from 198.51.100.20:47144: tls: client requested unsupported application protocols (["hq" "h2c"])`,
		`http: TLS handshake error from 198.51.100.20:18704: tls: client offered only unsupported versions: [302 301]`,
		`http: TLS handshake error from 198.51.100.20:6204: tls: no cipher suite supported by both client and server; client offered: [16 33 67]`,
		`http: TLS handshake error from 198.51.100.20:33001: tls: first record does not look like a TLS handshake`,
		`http: TLS handshake error from [2001:db8::1]:443: EOF`,
		`http: TLS handshake error from 198.51.100.20:33002: remote error: tls: handshake failure`,
		`http: TLS handshake error from 198.51.100.20:33003: remote error: tls: user canceled`,
		`http: TLS handshake error from 198.51.100.20:33004: remote error: tls: protocol version not supported`,
		`http: TLS handshake error from 198.51.100.20:33005: remote error: tls: unsupported extension`,
		`http: TLS handshake error from 198.51.100.20:33006: remote error: tls: no application protocol`,
	}
	for _, msg := range clientNoise {
		_, err := writer.Write([]byte(msg + "\n"))
		require.NoError(t, err)
	}
	require.Len(t, rec.at(slog.LevelDebug), len(clientNoise))
	require.Empty(t, rec.warnings(), "client-side TLS handshake noise must not be logged at WARN/ERROR")

	serverFaults := []string{
		`http: TLS handshake error from 203.0.113.9:4444: tls: no certificates configured`,
		`http: TLS handshake error from 203.0.113.9:4444: acme: error: 500 :: POST :: https://acme.example/directory :: network error: EOF`,
		`http: TLS handshake error from 203.0.113.9:4444: remote error: tls: bad certificate`,
		`http: TLS handshake error from 203.0.113.9:4444: remote error: tls: expired certificate`,
		`http: TLS handshake error from 203.0.113.9:4444: remote error: tls: unknown certificate authority`,
		`http: panic serving 203.0.113.9:4444: boom`,
	}
	for _, msg := range serverFaults {
		_, err := writer.Write([]byte(msg))
		require.NoError(t, err)
	}
	require.Len(t, rec.at(slog.LevelError), len(serverFaults), "certificate/internal failures and panics must stay ERROR")
}

// logDetail 返回 slogErrorWriter 写入的 detail 属性。
func logDetail(rec slog.Record) string {
	var detail string
	rec.Attrs(func(a slog.Attr) bool {
		if a.Key == "detail" {
			detail = a.Value.String()
			return false
		}
		return true
	})
	return detail
}

func awaitLogDetail(t *testing.T, rec *logRecorder, level slog.Level, want string) {
	t.Helper()
	require.Eventually(t, func() bool {
		for _, r := range rec.at(level) {
			if strings.Contains(logDetail(r), want) {
				return true
			}
		}
		return false
	}, 5*time.Second, 20*time.Millisecond, "missing %s log containing %q", level, want)
}

// TestStdErrorLogRealTLSHandshakeFailures 用真实 http.Server 触发握手失败，避免标准库
// 日志文案变化后分类静默失效；客户端噪声应为 DEBUG，证书类故障仍为 ERROR。
func TestStdErrorLogRealTLSHandshakeFailures(t *testing.T) {
	rec := captureServerLogs(t)
	cert := selfSignedIPCert(t, "127.0.0.1")
	var certUnavailable atomic.Bool
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	ts.Config.ErrorLog = stdErrorLog()
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if certUnavailable.Load() {
				return nil, errors.New("test certificate unavailable")
			}
			return &cert, nil
		},
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	addr := ts.Listener.Addr().String()

	// 客户端未发送 ClientHello 就断开。
	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	awaitLogDetail(t, rec, slog.LevelDebug, ": EOF")

	// 明文 HTTP 请求打到 TLS 端口。
	conn, err = net.Dial("tcp", addr)
	require.NoError(t, err)
	_, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, _ = io.ReadAll(conn)
	require.NoError(t, conn.Close())
	awaitLogDetail(t, rec, slog.LevelDebug, "client sent an HTTP request to an HTTPS server")

	tlsClientConfig := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // 测试专用的自签名证书
		NextProtos:         []string{"h2c"},
		MinVersion:         tls.VersionTLS12,
	}
	_, err = tls.Dial("tcp", addr, tlsClientConfig)
	require.Error(t, err)
	awaitLogDetail(t, rec, slog.LevelDebug, "client requested unsupported application protocols")

	// 客户端主动发送的握手失败/取消 alert 只影响当前连接。
	for _, tc := range []struct {
		desc byte
		want string
	}{
		{desc: 40, want: "remote error: tls: handshake failure"},
		{desc: 90, want: "remote error: tls: user canceled"},
	} {
		conn, err := net.Dial("tcp", addr)
		require.NoError(t, err)
		_, err = conn.Write([]byte{0x15, 0x03, 0x01, 0x00, 0x02, 0x02, tc.desc})
		require.NoError(t, err)
		require.NoError(t, conn.Close())
		awaitLogDetail(t, rec, slog.LevelDebug, tc.want)
	}

	// 客户端不信任服务端证书时发出的证书类 alert 保持 ERROR。
	_, err = tls.Dial("tcp", addr, &tls.Config{MinVersion: tls.VersionTLS12})
	require.Error(t, err)
	awaitLogDetail(t, rec, slog.LevelError, "remote error: tls: bad certificate")

	// 服务端取证书失败同样必须保持 ERROR。
	certUnavailable.Store(true)
	_, err = tls.Dial("tcp", addr, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // 测试专用的自签名证书
		ServerName:         "example.com",
		MinVersion:         tls.VersionTLS12,
	})
	require.Error(t, err)
	awaitLogDetail(t, rec, slog.LevelError, "test certificate unavailable")

	require.Len(t, rec.at(slog.LevelError), 2, "only the certificate alert and certificate failure may be ERROR")
}

func TestCertmagicStoragePathForExecutable(t *testing.T) {
	exe := filepath.Join("tmp", "easyss", "easyss-server")
	require.Equal(t, filepath.Join("tmp", "easyss", "certmagic"), certmagicStoragePathForExecutable(exe))
}

func TestNewDoesNotValidateProtocols(t *testing.T) {
	// 老配置里的 transport.protocols 由 json.Unmarshal 忽略，New 不读它。
	require.NoError(t, mustNewServer(t))
}

// TestNewValidatesConfig 固定 server.New 也是校验入口：导出 API 会被绕过
// config.LoadConfig 的调用方直接手搓 FileConfig，校验不能只留在配置文件路径上。
func TestNewValidatesConfig(t *testing.T) {
	cfg := &serverconfig.FileConfig{
		Server: serverconfig.ServerConfig{
			Host:           "example.com",
			AllowedMethods: []string{"aes-gcm"},
		},
	}
	_, err := New(cfg)
	require.ErrorContains(t, err, "server.allowed_methods")

	cfg = &serverconfig.FileConfig{
		Server:    serverconfig.ServerConfig{Host: "example.com"},
		Transport: serverconfig.TransportConfig{H2MaxFrameSize: 10000},
	}
	_, err = New(cfg)
	require.ErrorContains(t, err, "transport.h2_max_frame_size")

	cfg = &serverconfig.FileConfig{
		Server:    serverconfig.ServerConfig{Host: "example.com"},
		Transport: serverconfig.TransportConfig{H2RecvBufConn: 1000},
	}
	_, err = New(cfg)
	require.ErrorContains(t, err, "transport.h2_recv_buf_conn")

	// 非法端口与带端口的 bind 必须在 New 就失败，而不是留到 Start 的 net.Listen。
	cfg = &serverconfig.FileConfig{
		Server: serverconfig.ServerConfig{Host: "example.com", Port: 70000},
	}
	_, err = New(cfg)
	require.ErrorContains(t, err, "server.port")

	cfg = &serverconfig.FileConfig{
		Server: serverconfig.ServerConfig{Host: "example.com", Bind: "127.0.0.1:443"},
	}
	_, err = New(cfg)
	require.ErrorContains(t, err, "server.bind")
}

func mustNewServer(t *testing.T) error {
	t.Helper()
	_, err := New(&serverconfig.FileConfig{
		Server: serverconfig.ServerConfig{Host: "example.com"},
	})
	return err
}

func TestShouldRetryFreshCertificate(t *testing.T) {
	require.True(t, shouldRetryFreshCertificate(acme.Problem{
		Type:   acme.ProblemTypeAlreadyReplaced,
		Status: http.StatusConflict,
	}))
	require.True(t, shouldRetryFreshCertificate(acme.Problem{
		Type:   acme.ProblemTypeMalformed,
		Status: http.StatusNotFound,
	}))
	// 同一个 Problem 类型下，detail 仍用于区分 ARI replaces 的具体拒绝。
	require.True(t, shouldRetryFreshCertificate(acme.Problem{
		Type:   acme.ProblemTypeMalformed,
		Status: http.StatusBadRequest,
		Detail: "Could not validate ARI 'replaces' field",
	}))
	require.True(t, shouldRetryFreshCertificate(fmt.Errorf("certmagic: %w", acme.Problem{
		Type:   acme.ProblemTypeMalformed,
		Status: http.StatusBadRequest,
		Detail: "Requested certificate was not found",
	})))

	require.True(t, shouldRetryFreshCertificate(errString("Could not validate ARI 'replaces' field")))
	require.True(t, shouldRetryFreshCertificate(errString("Requested certificate was not found")))
	require.False(t, shouldRetryFreshCertificate(errString("dial tcp: i/o timeout")))
	require.False(t, shouldRetryFreshCertificate(acme.Problem{
		Type:   acme.ProblemTypeRateLimited,
		Status: http.StatusTooManyRequests,
	}))
}

// TestCertmagicIPModeServesCertWithoutSNI 守住 IP-only 模式的握手契约：RFC 6066 规定客户端连
// IP 时不发 SNI，而 NAT 部署连进来的本地地址（如 10.0.4.3）不是证书里的公网 IP，没有
// DefaultServerName 兜底就会以 "no certificate available" 拒绝全部握手。
func TestCertmagicIPModeServesCertWithoutSNI(t *testing.T) {
	t.Parallel()

	srv := &Server{cfg: &serverconfig.FileConfig{Server: serverconfig.ServerConfig{Host: "203.0.113.9"}}}
	var cmCfg *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return cmCfg, nil },
	})
	t.Cleanup(cache.Stop)

	cmCfg = srv.newCertmagicConfig(cache, &certmagic.FileStorage{Path: t.TempDir()}, false)
	require.Equal(t, "203.0.113.9", cmCfg.DefaultServerName)

	_, err := cmCfg.CacheUnmanagedTLSCertificate(context.Background(), selfSignedIPCert(t, "203.0.113.9"), nil)
	require.NoError(t, err)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", cmCfg.TLSConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer func() { _ = conn.Close() }()
		serverErr <- conn.(*tls.Conn).Handshake()
	}()

	// 与 easyss 客户端一致：host 是 IP 时 utls 的 hostnameInSNI 会丢弃 IP 字面量，ClientHello 不带 SNI。
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // 测试专用的自签名证书
	})
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	require.NoError(t, <-serverErr)
}

// TestCertmagicDomainModeKeepsDefaultServerNameEmpty 守住另一半契约：域名模式按 SNI 选证书，
// 不能被 IP-only 的空 SNI 兜底规则波及，否则默认证书会悄悄改变域名模式的行为。
func TestCertmagicDomainModeKeepsDefaultServerNameEmpty(t *testing.T) {
	t.Parallel()

	srv := &Server{cfg: &serverconfig.FileConfig{Server: serverconfig.ServerConfig{Host: "example.com"}}}
	var cmCfg *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return cmCfg, nil },
	})
	t.Cleanup(cache.Stop)

	cmCfg = srv.newCertmagicConfig(cache, &certmagic.FileStorage{Path: t.TempDir()}, false)
	require.Empty(t, cmCfg.DefaultServerName)
}

func selfSignedIPCert(t *testing.T, ip string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: ip},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(7 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP(ip)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestCleanCertmagicDomainAssets(t *testing.T) {
	storage := &certmagic.FileStorage{Path: t.TempDir()}
	domain := "example.com"
	issuerKey := (&certmagic.ACMEIssuer{CA: certmagic.DefaultACME.CA}).IssuerKey()

	keys := []string{
		certmagic.StorageKeys.SiteCert(issuerKey, domain),
		certmagic.StorageKeys.SitePrivateKey(issuerKey, domain),
		certmagic.StorageKeys.SiteMeta(issuerKey, domain),
	}
	for _, key := range keys {
		require.NoError(t, storage.Store(context.Background(), key, []byte("test")))
		require.True(t, storage.Exists(context.Background(), key))
	}

	require.NoError(t, cleanCertmagicDomainAssets(context.Background(), storage, domain))
	for _, key := range keys {
		require.False(t, storage.Exists(context.Background(), key))
	}
}

// TestCertmagicAcceptsPublicIPSubject 守住 IP-only 模式的依赖假设：certmagic 用硬编码表
// 判断公网 CA 是否支持 IP 证书，升级 certmagic 时本测试变红；私有地址须与 validateTLS 一致地被拒。
func TestCertmagicAcceptsPublicIPSubject(t *testing.T) {
	var cmCfg *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) {
			return cmCfg, nil
		},
	})
	t.Cleanup(cache.Stop)

	cmCfg = certmagic.New(cache, certmagic.Config{
		Storage: &certmagic.FileStorage{Path: t.TempDir()},
	})

	acmeCfg := certmagic.DefaultACME
	acmeCfg.Agreed = true
	acmeCfg.Email = "admin@example.com"
	issuer := certmagic.NewACMEIssuer(cmCfg, acmeCfg)

	ctx := context.Background()
	require.NoError(t, issuer.PreCheck(ctx, []string{"1.1.1.1"}, false), "LE 必须仍然支持公网 IP 证书")

	err := issuer.PreCheck(ctx, []string{"192.168.1.10"}, false)
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not qualify for a public certificate")
}

type errString string

func (e errString) Error() string { return string(e) }

func TestRandomEmail(t *testing.T) {
	email := randomEmail()
	matched, err := regexp.MatchString(`^admin_[0-9a-f]{16}@gmail\.com$`, email)
	require.NoError(t, err)
	require.True(t, matched, "unexpected email format: %s", email)
}

func TestFindExistingACMEEmail(t *testing.T) {
	tmpDir := t.TempDir()
	storagePath := filepath.Join(tmpDir, "certmagic")

	usersPath := filepath.Join(storagePath, "acme", "acme-v02.api.letsencrypt.org-directory", "users")
	oldEmailDir := filepath.Join(usersPath, "old@example.com")
	newEmailDir := filepath.Join(usersPath, "new@example.com")

	require.NoError(t, os.MkdirAll(oldEmailDir, 0700))
	require.NoError(t, os.MkdirAll(newEmailDir, 0700))

	oldTime := time.Now().Add(-1 * time.Hour)
	require.NoError(t, os.Chtimes(oldEmailDir, oldTime, oldTime))

	result := findExistingACMEEmail(storagePath)
	require.Equal(t, "old@example.com", result)
}

func TestFindExistingACMEEmail_Empty(t *testing.T) {
	tmpDir := t.TempDir()

	result := findExistingACMEEmail(tmpDir)
	require.Empty(t, result)
}

func TestFindExistingACMEEmail_NoUsers(t *testing.T) {
	tmpDir := t.TempDir()

	acmePath := filepath.Join(tmpDir, "acme", "some-ca")
	require.NoError(t, os.MkdirAll(acmePath, 0700))

	result := findExistingACMEEmail(tmpDir)
	require.Empty(t, result)
}

func TestResolveEmail_Configured(t *testing.T) {
	s := &Server{
		cfg: &serverconfig.FileConfig{
			Server: serverconfig.ServerConfig{Email: "user@example.com"},
		},
	}
	s.resolveEmail(t.TempDir())
	require.Equal(t, "user@example.com", s.cfg.Server.Email)
}

func TestResolveEmail_Reuse(t *testing.T) {
	tmpDir := t.TempDir()
	storagePath := filepath.Join(tmpDir, "certmagic")

	usersPath := filepath.Join(storagePath, "acme", "acme-v02.api.letsencrypt.org-directory", "users")
	existingEmail := "reused@example.com"
	require.NoError(t, os.MkdirAll(filepath.Join(usersPath, existingEmail), 0700))

	s := &Server{
		cfg: &serverconfig.FileConfig{
			Server: serverconfig.ServerConfig{Email: ""}, // 未配置
		},
	}
	s.resolveEmail(storagePath)
	require.Equal(t, existingEmail, s.cfg.Server.Email)
}

func TestResolveEmail_Generated(t *testing.T) {
	s := &Server{
		cfg: &serverconfig.FileConfig{
			Server: serverconfig.ServerConfig{Email: ""},
		},
	}
	s.resolveEmail(t.TempDir())

	matched, err := regexp.MatchString(`^admin_[0-9a-f]{16}@gmail\.com$`, s.cfg.Server.Email)
	require.NoError(t, err)
	require.True(t, matched, "unexpected generated email format: %s", s.cfg.Server.Email)
}

// TestBuildHTTPServerUsesListenAddr 固定监听地址只由 ServerConfig.ListenAddr
// 格式化：bind 与 port 必须原样进入 http.Server.Addr。
func TestBuildHTTPServerUsesListenAddr(t *testing.T) {
	srv := buildHTTPServer(&serverconfig.FileConfig{
		Server: serverconfig.ServerConfig{Bind: "127.0.0.1", Port: 8443},
	}, nil, http.NewServeMux(), 30*time.Second)
	require.Equal(t, "127.0.0.1:8443", srv.Addr)

	srv = buildHTTPServer(&serverconfig.FileConfig{
		Server: serverconfig.ServerConfig{Port: 443},
	}, nil, http.NewServeMux(), 30*time.Second)
	require.Equal(t, ":443", srv.Addr)
}

// TestBuildHTTPServerUploadFlowControl 用字面量（而非常量引用）固定上传侧参数，缩小
// 常量同样会让本测试失败：吞吐 ≈ 窗口/RTT，故两窗口都取 4<<20-1，即 net/http 文档
// "小于 4MiB"允许的上界；并发流上限取主流站点的 128，而非 stdlib 默认的 250。
func TestBuildHTTPServerUploadFlowControl(t *testing.T) {
	srv := buildHTTPServer(&serverconfig.FileConfig{Server: serverconfig.ServerConfig{Port: 443}}, nil, http.NewServeMux(), 30*time.Second)
	require.NotNil(t, srv.HTTP2)
	require.Equal(t, (4<<20)-1, srv.HTTP2.MaxReceiveBufferPerStream,
		"per-stream upload window must be the documented upper bound (<4MiB)")
	require.Equal(t, (4<<20)-1, srv.HTTP2.MaxReceiveBufferPerConnection,
		"connection upload window is also the per-connection unconsumed-body bound")
	require.Equal(t, 128, srv.HTTP2.MaxConcurrentStreams,
		"per-connection stream limit should match mainstream servers, not Go's 250")
}

// TestBuildHTTPServerWriteStallBound 固定响应写的上界：写记录在 shaper 的写锁内做
// 网络写，没有这个超时，一条卡死的连接会拖住 handler 收尾和整条连接。
func TestBuildHTTPServerWriteStallBound(t *testing.T) {
	srv := buildHTTPServer(&serverconfig.FileConfig{Server: serverconfig.ServerConfig{Port: 443}}, nil, http.NewServeMux(), 30*time.Second)
	require.NotNil(t, srv.HTTP2)
	require.Equal(t, 30*time.Second, srv.HTTP2.WriteByteTimeout)
}

// TestBuildHTTPServerHeaderBound 固定请求头上限：取 nginx 默认的 32KB（4×8k）；默认的 1MB 既是
// 每连接头缓冲，也是 fallback 路径长度的上界（缓存按 path 做 key）。h2 的
// SETTINGS_MAX_HEADER_LIST_SIZE 由同一字段派生。
func TestBuildHTTPServerHeaderBound(t *testing.T) {
	srv := buildHTTPServer(&serverconfig.FileConfig{Server: serverconfig.ServerConfig{Port: 443}}, nil, http.NewServeMux(), 30*time.Second)
	require.Equal(t, 32<<10, srv.MaxHeaderBytes)
}

// TestBuildHTTPServerH2ConfigOverrides 固定 transport.h2_* 的覆盖语义：显式正值
// 覆盖默认值，0 表示"使用默认值"（文档化的字段语义，兜底在 buildHTTPServer）。
func TestBuildHTTPServerH2ConfigOverrides(t *testing.T) {
	cfg := &serverconfig.FileConfig{
		Server: serverconfig.ServerConfig{Port: 443},
		Transport: serverconfig.TransportConfig{
			H2RecvBufStream: 2 << 20,
			H2RecvBufConn:   8 << 20,
		},
	}
	srv := buildHTTPServer(cfg, nil, http.NewServeMux(), 30*time.Second)
	require.Equal(t, 2<<20, srv.HTTP2.MaxReceiveBufferPerStream)
	require.Equal(t, 8<<20, srv.HTTP2.MaxReceiveBufferPerConnection)

	// 未配置（0 值）时回到共享常量：两处默认值不会各自漂移。
	cfg.Transport = serverconfig.TransportConfig{}
	srv = buildHTTPServer(cfg, nil, http.NewServeMux(), 30*time.Second)
	require.Equal(t, config.HTTP2ServerReceiveBufferPerStream, srv.HTTP2.MaxReceiveBufferPerStream)
	require.Equal(t, config.HTTP2ServerReceiveBufferPerConnection, srv.HTTP2.MaxReceiveBufferPerConnection)
	require.Equal(t, config.HTTP2ServerMaxConcurrentStreams, srv.HTTP2.MaxConcurrentStreams)
}

// TestBuildHTTPServerWarnsOnInvertedWindows 固定"连接级窗口应 ≥ 流级窗口"的可见性：
// 连接窗口是流级窗口的硬上限（每个字节同时扣减两个窗口），配得更小会压死单流在途
// 额度且不报错，故启动必须告警。只告警不纠正：压小窗口常是有意的内存收敛。
func TestBuildHTTPServerWarnsOnInvertedWindows(t *testing.T) {
	rec := captureServerLogs(t)

	// 两个窗口相等不是错误配置，不应有告警。
	buildHTTPServer(&serverconfig.FileConfig{Server: serverconfig.ServerConfig{Port: 443}}, nil, http.NewServeMux(), 30*time.Second)
	require.Empty(t, rec.warnings(), "equal windows must not warn")

	// 连接窗口 < 流级窗口：必须告警，并带上两个生效值供排查。
	cfg := &serverconfig.FileConfig{
		Server: serverconfig.ServerConfig{Port: 443},
		Transport: serverconfig.TransportConfig{
			H2RecvBufConn:   1 << 20,
			H2RecvBufStream: 4<<20 - 1,
		},
	}
	buildHTTPServer(cfg, nil, http.NewServeMux(), 30*time.Second)

	warns := rec.warnings()
	require.Len(t, warns, 1)
	require.Contains(t, warns[0].Message, "smaller than the per-stream window")

	attrs := map[string]string{}
	warns[0].Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.String()
		return true
	})
	require.Equal(t, "1048576", attrs["h2_recv_buf_conn"])
	require.Equal(t, "4194303", attrs["h2_recv_buf_stream"])
}

// TestServerUploadFlowControlWindowsOnWire 守住服务端实际宣告的窗口与配置逐字节一致：
// 4<<20-1 一旦被 Go 校验会静默换成默认 1MB，吞吐掉回 1MB/RTT，因此必须用 Equal 而非下界。
func TestServerUploadFlowControlWindowsOnWire(t *testing.T) {
	built := buildHTTPServer(&serverconfig.FileConfig{Server: serverconfig.ServerConfig{Port: 443}}, nil, http.NewServeMux(), 30*time.Second)
	// 拷一份再交给 httptest：标准库只在装配连接时读该配置不回写，但共享指针暗含
	// 只读借用前提，复制后不再依赖它。
	http2Cfg := *built.HTTP2

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	ts.EnableHTTP2 = true
	ts.Config.Protocols = &http.Protocols{}
	ts.Config.Protocols.SetHTTP2(true)
	ts.Config.HTTP2 = &http2Cfg
	ts.StartTLS()
	t.Cleanup(ts.Close)

	conn, err := tls.Dial("tcp", ts.Listener.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // 测试专用的自签名证书
		NextProtos:         []string{"h2"},
	})
	require.NoError(t, err)
	defer conn.Close() //nolint:errcheck
	require.Equal(t, "h2", conn.ConnectionState().NegotiatedProtocol)

	// 服务端读到客户端 preface 后立即刷新自己的 SETTINGS 与连接级 WINDOW_UPDATE。
	_, err = conn.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))

	const (
		frameSettings     = 0x4
		frameWindowUpd    = 0x8
		settingMaxStreams = 0x3
		settingInitWin    = 0x4
		initialConnWin    = 65535 // RFC 7540 初始连接窗口
		maxFramesToRead   = 16
	)
	var streamWindow, maxStreams, connWindow = 0, 0, initialConnWin
	for range maxFramesToRead {
		var hdr [9]byte
		_, err := io.ReadFull(conn, hdr[:])
		require.NoError(t, err)
		length := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
		streamID := binary.BigEndian.Uint32(hdr[5:9]) & 0x7fffffff

		payload := make([]byte, length)
		_, err = io.ReadFull(conn, payload)
		require.NoError(t, err)

		switch hdr[3] {
		case frameSettings:
			for len(payload) >= 6 {
				id := binary.BigEndian.Uint16(payload[:2])
				val := binary.BigEndian.Uint32(payload[2:6])
				payload = payload[6:]
				switch id {
				case settingInitWin:
					streamWindow = int(val)
				case settingMaxStreams:
					maxStreams = int(val)
				}
			}
		case frameWindowUpd:
			if streamID == 0 && len(payload) == 4 {
				connWindow += int(binary.BigEndian.Uint32(payload))
			}
		}
		if streamWindow > 0 && maxStreams > 0 && connWindow > initialConnWin {
			break
		}
	}

	// 与共享常量同源，生产配置不会各自漂移。
	require.Equal(t, config.HTTP2ServerReceiveBufferPerStream, streamWindow,
		"advertised per-stream upload window")
	require.Equal(t, config.HTTP2ServerReceiveBufferPerConnection, connWindow,
		"advertised connection upload window")
	require.Equal(t, config.HTTP2ServerMaxConcurrentStreams, maxStreams,
		"advertised per-connection concurrency limit")
	// 字面量固定文档允许的上界，防止常量被整体调小。
	require.Equal(t, (4<<20)-1, streamWindow)
	require.Equal(t, (4<<20)-1, connWindow)
	require.Equal(t, 128, maxStreams)
}

// TestServerUploadFlowControlInFlightPerStream 端到端守住流级窗口真的封住请求体：handler
// 故意不读请求体，在途字节数必须停止增长；配置取自 buildHTTPServer，字段接错会失败。
func TestServerUploadFlowControlInFlightPerStream(t *testing.T) {
	built := buildHTTPServer(&serverconfig.FileConfig{Server: serverconfig.ServerConfig{Port: 443}}, nil, http.NewServeMux(), 30*time.Second)
	http2Cfg := *built.HTTP2

	release := make(chan struct{})
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 读到 release 之前不碰 r.Body：能缓冲的字节数由窗口决定。
		<-release
	}))
	ts.EnableHTTP2 = true
	ts.Config.Protocols = &http.Protocols{}
	ts.Config.Protocols.SetHTTP2(true)
	ts.Config.HTTP2 = &http2Cfg
	ts.StartTLS()
	t.Cleanup(func() {
		close(release)
		ts.Close()
	})

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // 测试专用的自签名证书
		Protocols:       &http.Protocols{},
	}
	tr.Protocols.SetHTTP2(true)
	t.Cleanup(tr.CloseIdleConnections)

	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pr.CloseWithError(io.ErrClosedPipe) })

	req, err := http.NewRequest(http.MethodPost, ts.URL+config.EndpointTCP, pr)
	require.NoError(t, err)
	go func() {
		// 结果无关紧要：handler 不读 body，请求会一直停在流控上。
		resp, err := tr.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()

	// 持续写 64KB 块直到被流控阻塞。
	chunk := make([]byte, 64<<10)
	var written atomic.Int64
	go func() {
		for {
			n, err := pw.Write(chunk)
			written.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()

	// 在途量停止增长即额度耗尽（handler 不读就不会再有 WINDOW_UPDATE）。
	var inFlight int64
	stableSince := time.Now()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		cur := written.Load()
		if cur != inFlight {
			inFlight = cur
			stableSince = time.Now()
		}
		// 稳定窗口保持 1s：只有整整 1s 没有新增在途字节，才认为额度已经耗尽。
		assert.GreaterOrEqual(c, time.Since(stableSince), time.Second, "in-flight bytes never stabilized, written=%d", cur)
	}, 20*time.Second, 100*time.Millisecond)

	// 在途上限取两个窗口的较小者：单流受流窗口限制，整条连接不会超过连接窗口。
	window := int64(min(http2Cfg.MaxReceiveBufferPerStream, http2Cfg.MaxReceiveBufferPerConnection))
	require.GreaterOrEqual(t, inFlight, window-256<<10,
		"client must be able to fill the configured per-stream window before backpressure")
	require.LessOrEqual(t, inFlight, window+512<<10,
		"in-flight data must be bounded by the configured per-stream window")
}
