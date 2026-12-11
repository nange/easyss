package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/apernet/quic-go/http3"
	serverconfig "github.com/nange/easyss/v3/server/config"
	"github.com/stretchr/testify/require"
)

// TestH3ServesFallbackPage 守住 h3 侧真的接了同一个 mux：只起 UDP 监听而没挂 handler 时，
// 同一个用例会以 404 或超时失败。
func TestH3ServesFallbackPage(t *testing.T) {
	_, port := startH3TestServer(t)

	tr := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // 测试专用的自签名证书
	t.Cleanup(func() { _ = tr.Close() })
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}

	resp := getWithRetry(t, client, fmt.Sprintf("https://127.0.0.1:%d/some-unknown-path", port))
	defer resp.Body.Close() //nolint:errcheck

	// 不带 Accept: text/html 的请求走"随机 URL 回首页"路径，正是伪装页想对外表现的样子。
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Contains(t, resp.Header.Get("Content-Type"), "text/html")
}

// TestAltSvcAdvertisedOverTCP 守住 Alt-Svc 里的端口与真实监听端口一致：写错端口时
// 客户端会把 h3 请求发到没人监听的端口，且握手失败前不会有任何报错。
func TestAltSvcAdvertisedOverTCP(t *testing.T) {
	_, port := startH3TestServer(t)

	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // 测试专用的自签名证书
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}

	resp := getWithRetry(t, client, fmt.Sprintf("https://127.0.0.1:%d/any-path", port))
	defer resp.Body.Close() //nolint:errcheck

	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Contains(t, resp.Header.Get("Alt-Svc"), fmt.Sprintf(`h3=":%d"`, port))
}

// startH3TestServer 起一个 h3 与 TCP 共端口的 Server。Start 阻塞在 ServeTLS，因此放后台
// 运行；h3Conn 由 Start 在锁下发布，看到它非空才说明 UDP 已经绑定。
func startH3TestServer(t *testing.T) (*Server, int) {
	t.Helper()
	port := freeDualPort(t)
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
		Transport: serverconfig.TransportConfig{H3Enabled: true},
	})
	require.NoError(t, err)

	startDone := make(chan error, 1)
	go func() { startDone <- srv.Start() }()
	t.Cleanup(func() {
		require.NoError(t, srv.Shutdown(context.Background()))
		select {
		case err := <-startDone:
			require.ErrorIs(t, err, http.ErrServerClosed)
		case <-time.After(10 * time.Second):
			t.Error("Start did not return after Shutdown")
		}
	})

	deadline := time.Now().Add(5 * time.Second)
	for {
		srv.mu.Lock()
		bound := srv.h3Conn != nil
		srv.mu.Unlock()
		if bound {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("h3 UDP listener was never published")
		}
		time.Sleep(10 * time.Millisecond)
	}

	srv.mu.Lock()
	udpAddr := srv.h3Conn.LocalAddr()
	srv.mu.Unlock()
	require.Equal(t, port, udpAddr.(*net.UDPAddr).Port, "h3 must share the TCP port")
	return srv, port
}

// freeDualPort 找一个 TCP 与 UDP 都能绑的端口：配置里只有一个 port 字段，
// 两个监听面必须同号。
func freeDualPort(t *testing.T) int {
	t.Helper()
	for range 20 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			continue
		}
		port := ln.Addr().(*net.TCPAddr).Port
		pc, udpErr := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
		_ = ln.Close()
		if udpErr != nil {
			continue
		}
		_ = pc.Close()
		return port
	}
	t.Fatal("no port is free for both tcp and udp")
	return 0
}

// getWithRetry 容忍启动窗口：Start 在后台线程里发布监听面，首次请求可能落在发布之前。
func getWithRetry(t *testing.T, client *http.Client, url string) *http.Response {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := client.Get(url)
		if err == nil {
			return resp
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET %s: %v", url, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
