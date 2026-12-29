package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/apernet/quic-go/http3"
	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/crypto"
	serverconfig "github.com/nange/easyss/v3/server/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestH3ServesFallbackPage 守住 h3 侧真的接了同一个 mux：只起 UDP 监听而没挂 handler 时，
// 同一个用例会以 404 或超时失败。
func TestH3ServesFallbackPage(t *testing.T) {
	_, port := startH3TestServer(t)

	tr := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // 测试专用的自签名证书
	t.Cleanup(func() { _ = tr.Close() })
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}

	resp := getWithRetry(t, client, fmt.Sprintf("https://127.0.0.1:%d/about", port))
	defer resp.Body.Close() //nolint:errcheck

	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Contains(t, resp.Header.Get("Content-Type"), "text/html")
	require.Equal(t, "Caddy", resp.Header.Get("Server"))
}

// TestAltSvcAdvertisedOverTCP 守住 Alt-Svc 里的端口与真实监听端口一致：写错端口时
// 客户端会把 h3 请求发到没人监听的端口，且握手失败前不会有任何报错。
func TestAltSvcAdvertisedOverTCP(t *testing.T) {
	_, port := startH3TestServer(t)

	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // 测试专用的自签名证书
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}

	resp := getWithRetry(t, client, fmt.Sprintf("https://127.0.0.1:%d/", port))
	defer resp.Body.Close() //nolint:errcheck

	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "Caddy", resp.Header.Get("Server"))
	require.Contains(t, resp.Header.Get("Alt-Svc"), fmt.Sprintf(`h3=":%d"`, port))
}

// TestProbeEndpointServedOverH3 守住 h3 侧也能提供 /v3/probe：客户端 h3 升级探针走同一
// 端点测 TTFB/goodput，若 h3 只接了代理端点而漏了 probe，机会型/修复型升级都会失效。
// 请求形态必须与 failover.probeTransport 一致（POST + 打开的流式 body）。
func TestProbeEndpointServedOverH3(t *testing.T) {
	_, port := startH3TestServer(t)
	masterKey, err := crypto.DeriveMasterKey("test-password")
	require.NoError(t, err)
	token, err := crypto.ProbeToken(masterKey)
	require.NoError(t, err)

	tr := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // 测试专用的自签名证书
	t.Cleanup(func() { _ = tr.Close() })
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	url := fmt.Sprintf("https://127.0.0.1:%d%s", port, config.EndpointProbe)

	// 与 failover 的质量探针同形：POST /v3/probe，请求体是保持打开的流（不写任何字节），
	// 服务端不读请求体就应答；客户端必须能在不关闭请求体的情况下收到响应并读完载荷。
	var (
		resp  *http.Response
		bodyR *io.PipeReader
		bodyW *io.PipeWriter
	)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		pr, pw := io.Pipe()
		req, err := http.NewRequest(http.MethodPost, url, pr)
		if !assert.NoError(c, err, "build h3 probe request") {
			_ = pr.Close()
			_ = pw.Close()
			return
		}
		req.Header.Set("x-es", token)
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Cache-Control", "no-store")
		r, err := client.Do(req)
		if err != nil {
			_ = pr.Close()
			_ = pw.Close()
			assert.NoError(c, err, "h3 probe request")
			return
		}
		resp, bodyR, bodyW = r, pr, pw
	}, 10*time.Second, 50*time.Millisecond)
	require.NotNil(t, resp, "h3 probe request returned no response")
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = bodyW.Close()
	_ = bodyR.Close()
	require.NoError(t, readErr)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "application/octet-stream", resp.Header.Get("Content-Type"))
	require.Len(t, body, config.ProbePayloadSize)
}

// TestH3ServerConfigUsesCaddyDefaults 守住 initH3 真的把对齐 Caddy 的 QUIC/HTTP3 参数接到库上：
// 只改配置常量而漏接字段时，线上的传输参数与 SETTINGS 仍是库默认，配置测试看不出来。
func TestH3ServerConfigUsesCaddyDefaults(t *testing.T) {
	srv, _ := startH3TestServer(t)
	srv.mu.Lock()
	h3srv := srv.http3Server
	srv.mu.Unlock()
	require.NotNil(t, h3srv)
	require.Equal(t, 16<<10, h3srv.MaxHeaderBytes)
	require.NotNil(t, h3srv.QUICConfig)
	quicCfg := h3srv.QUICConfig
	require.Equal(t, 30*time.Second, quicCfg.MaxIdleTimeout)
	require.EqualValues(t, 512<<10, quicCfg.InitialStreamReceiveWindow)
	require.EqualValues(t, 768<<10, quicCfg.InitialConnectionReceiveWindow)
	require.EqualValues(t, 32<<20, quicCfg.MaxConnectionReceiveWindow)
	require.EqualValues(t, 512, quicCfg.MaxIncomingStreams)
	require.EqualValues(t, 100, quicCfg.MaxIncomingUniStreams)
	require.EqualValues(t, 1200, quicCfg.InitialPacketSize)
}

// startH3TestServer 起一个 h3 与 TCP 共端口的 Server。Start 阻塞在 ServeTLS，因此放后台
// 运行；h3Conn 由 Start 在锁下发布，看到它非空才说明 UDP 已经绑定。
func startH3TestServer(t *testing.T) (*Server, int) {
	t.Helper()
	port, hold := reserveDualPort(t)
	certPath, keyPath := writeSelfSignedCert(t)
	srv, err := New(&serverconfig.FileConfig{
		Timeout: 5,
		Server: serverconfig.ServerConfig{
			Bind:     "127.0.0.1",
			Port:     port,
			Password: "test-password",
			CertPath: certPath,
			KeyPath:  keyPath,
		},
	})
	require.NoError(t, err)

	// 预留保持到 Start 前一行：提前放会让并行跑的其他包抢走同一号端口。
	hold.release()
	startTestServer(t, srv)

	require.Eventually(t, func() bool {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		return srv.h3Conn != nil
	}, 5*time.Second, 10*time.Millisecond, "h3 UDP listener was never published")

	srv.mu.Lock()
	udpAddr := srv.h3Conn.LocalAddr()
	srv.mu.Unlock()
	require.Equal(t, port, udpAddr.(*net.UDPAddr).Port, "h3 must share the TCP port")
	return srv, port
}

func startTestServer(t *testing.T, srv *Server) {
	t.Helper()
	startDone := make(chan error, 1)
	go func() { startDone <- srv.Start() }()
	t.Cleanup(func() {
		require.NoError(t, srv.Shutdown(context.Background()))
		select {
		case err := <-startDone:
			require.ErrorIs(t, err, http.ErrServerClosed)
		case <-time.After(10 * time.Second):
			assert.Fail(t, "Start did not return after Shutdown")
		}
	})
}

// TestH3ExplicitlyDisabled 守住显式退出路径：false 不绑 UDP，也不挂 Alt-Svc。
func TestH3ExplicitlyDisabled(t *testing.T) {
	port, hold := reserveDualPort(t)
	certPath, keyPath := writeSelfSignedCert(t)
	disabled := false
	srv, err := New(&serverconfig.FileConfig{
		Timeout: 5,
		Server: serverconfig.ServerConfig{
			Bind:     "127.0.0.1",
			Port:     port,
			Password: "test-password",
			CertPath: certPath,
			KeyPath:  keyPath,
		},
		Transport: serverconfig.TransportConfig{H3Enabled: &disabled},
	})
	require.NoError(t, err)
	hold.release()
	startTestServer(t, srv)

	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // 测试专用的自签名证书
	t.Cleanup(tr.CloseIdleConnections)
	resp := getWithRetry(t, &http.Client{Transport: tr, Timeout: 10 * time.Second}, fmt.Sprintf("https://127.0.0.1:%d/", port))
	defer resp.Body.Close() //nolint:errcheck
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "Caddy", resp.Header.Get("Server"))
	require.Empty(t, resp.Header.Get("Alt-Svc"))

	srv.mu.Lock()
	h3Conn, http3Server := srv.h3Conn, srv.http3Server
	srv.mu.Unlock()
	require.Nil(t, h3Conn)
	require.Nil(t, http3Server)

	pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
	require.NoError(t, err, "explicit false must not bind UDP")
	require.NoError(t, pc.Close())
}

// TestH3BindFailureDegradesByDefault 守住默认开启的降级路径：UDP 443 被占用时 TCP 仍能服务，
// 且不会对外宣告一个不可达的 Alt-Svc。
func TestH3BindFailureDegradesByDefault(t *testing.T) {
	port, hold := reserveDualPort(t)
	certPath, keyPath := writeSelfSignedCert(t)
	srv, err := New(&serverconfig.FileConfig{
		Timeout: 5,
		Server: serverconfig.ServerConfig{
			Bind:     "127.0.0.1",
			Port:     port,
			Password: "test-password",
			CertPath: certPath,
			KeyPath:  keyPath,
		},
	})
	require.NoError(t, err)

	// 只释放 TCP、继续占住 UDP，制造同端口 UDP 绑定失败而 TCP 可用的场景。
	require.NotNil(t, hold.tcp)
	_ = hold.tcp.Close()
	hold.tcp = nil
	startTestServer(t, srv)

	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // 测试专用的自签名证书
	t.Cleanup(tr.CloseIdleConnections)
	resp := getWithRetry(t, &http.Client{Transport: tr, Timeout: 10 * time.Second}, fmt.Sprintf("https://127.0.0.1:%d/", port))
	defer resp.Body.Close() //nolint:errcheck
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "Caddy", resp.Header.Get("Server"))
	require.Empty(t, resp.Header.Get("Alt-Svc"))

	srv.mu.Lock()
	h3Conn, http3Server := srv.h3Conn, srv.http3Server
	srv.mu.Unlock()
	require.Nil(t, h3Conn)
	require.Nil(t, http3Server)
}

// TestH3ExplicitEnableFailsOnBindError 守住显式 true 的快速失败：不能静默降级。
func TestH3ExplicitEnableFailsOnBindError(t *testing.T) {
	port, hold := reserveDualPort(t)
	certPath, keyPath := writeSelfSignedCert(t)
	enabled := true
	srv, err := New(&serverconfig.FileConfig{
		Timeout: 5,
		Server: serverconfig.ServerConfig{
			Bind:     "127.0.0.1",
			Port:     port,
			Password: "test-password",
			CertPath: certPath,
			KeyPath:  keyPath,
		},
		Transport: serverconfig.TransportConfig{H3Enabled: &enabled},
	})
	require.NoError(t, err)
	require.NotNil(t, hold.tcp)
	_ = hold.tcp.Close()
	hold.tcp = nil

	startDone := make(chan error, 1)
	go func() { startDone <- srv.Start() }()
	select {
	case err := <-startDone:
		require.ErrorContains(t, err, "listen udp")
	case <-time.After(5 * time.Second):
		_ = srv.Shutdown(context.Background())
		require.FailNow(t, "Start did not fail on the occupied UDP port")
	}
}

// 用例端口窗口刻意落在各平台动态端口段（Linux 32768+、macOS/Windows 49152+）之下：
// 交给内核挑号会落进 Hyper-V/WinNAT 的预留段，UDP 侧直接报 bind 拒绝访问。
// 不得与 integration 的 server 窗口（32000-32699）重叠：go test ./... 下两包并行。
const (
	h3TestPortBase  = 31000
	h3TestPortSpan  = 1000
	kernelPortTries = 5
)

// dualPortHold 以保持监听的方式占住 TCP 与 UDP 两侧，直到 Server 即将绑定。
type dualPortHold struct {
	tcp net.Listener
	udp net.PacketConn
}

// release 幂等：正常路径在派发 Start 前同步调用，用例中途失败时由 Cleanup 兜底。
func (h *dualPortHold) release() {
	if h.udp != nil {
		_ = h.udp.Close()
		h.udp = nil
	}
	if h.tcp != nil {
		_ = h.tcp.Close()
		h.tcp = nil
	}
}

// reserveDualPort 找一个 TCP 与 UDP 都能绑的端口：配置里只有一个 port 字段，
// 两个监听面必须同号；窗口整段被系统预留段盖住时回落到内核挑号。
func reserveDualPort(t *testing.T) (int, *dualPortHold) {
	t.Helper()

	port, hold, lastErr := scanWindowDualPort()
	if lastErr == nil {
		t.Cleanup(hold.release)
		return port, hold
	}
	for range kernelPortTries {
		port, hold, err := kernelDualPort()
		if err != nil {
			lastErr = err
			continue
		}
		t.Cleanup(hold.release)
		return port, hold
	}
	require.FailNow(t, fmt.Sprintf("no loopback port free on both tcp and udp in [%d, %d) nor from the kernel, last error: %v%s",
		h3TestPortBase, h3TestPortBase+h3TestPortSpan, lastErr, excludedPortRanges()))
	return 0, nil
}

// scanWindowDualPort 从随机起点扫一遍窗口。
func scanWindowDualPort() (int, *dualPortHold, error) {
	start := h3TestPortBase + rand.IntN(h3TestPortSpan)
	var lastErr error
	for i := range h3TestPortSpan {
		port := h3TestPortBase + (start-h3TestPortBase+i)%h3TestPortSpan
		hold, err := bindDualPort(port)
		if err != nil {
			lastErr = err
			continue
		}
		return port, hold, nil
	}
	return 0, nil, lastErr
}

// kernelDualPort 让内核挑一次号，并在同一次监听里补上 UDP 侧：端口全程不脱手，
// 免得 Close 与重绑之间被抢，或被内核把同一个号再发一次。
func kernelDualPort() (int, *dualPortHold, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		_ = ln.Close()
		return 0, nil, err
	}
	return port, &dualPortHold{tcp: ln, udp: pc}, nil
}

// excludedPortRanges 在 Windows 上附带系统预留段，让下次失败自解释；其他平台返回空串。
func excludedPortRanges() string {
	if runtime.GOOS != "windows" {
		return ""
	}
	var parts []string
	for _, proto := range []string{"udp", "tcp"} {
		out, err := exec.Command("netsh", "interface", "ipv4", "show", "excludedportrange", "protocol="+proto).CombinedOutput()
		if err != nil {
			continue
		}
		parts = append(parts, fmt.Sprintf("\n\nnetsh excludedportrange protocol=%s:\n%s", proto, out))
	}
	return strings.Join(parts, "")
}

// bindDualPort 任一侧不可用时返回错误且不留下已占用的 socket，由调用方换下一个候选。
func bindDualPort(port int) (*dualPortHold, error) {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	return &dualPortHold{tcp: ln, udp: pc}, nil
}

// getWithRetry 容忍启动窗口：Start 在后台线程里发布监听面，首次请求可能落在发布之前。
func getWithRetry(t *testing.T, client *http.Client, url string) *http.Response {
	t.Helper()
	var resp *http.Response
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		r, err := client.Get(url)
		if !assert.NoError(c, err, "GET %s", url) {
			return
		}
		resp = r
	}, 10*time.Second, 50*time.Millisecond)
	require.NotNil(t, resp, "GET %s returned no response", url)
	return resp
}
