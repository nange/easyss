package proxy

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tcpPair 建立一对全新的本地 TCP 连接（客户端侧 + 被接受的服务器侧）并返回两端。
func tcpPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "listen")
	defer ln.Close() //nolint:errcheck

	accepted := make(chan net.Conn, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		accepted <- c
	}()

	client, err = net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err, "dial")
	t.Cleanup(func() { client.Close() }) //nolint:errcheck

	select {
	case server = <-accepted:
	case <-time.After(2 * time.Second):
		client.Close() //nolint:errcheck
		require.Fail(t, "accept timed out")
	}
	t.Cleanup(func() { server.Close() }) //nolint:errcheck
	return client, server
}

// connClosed 报告连接是否已关闭：对已关闭的 TCP 连接执行读操作会返回错误
// （半关闭的 FIN/EOF 之后也是如此，这也证明不再有数据流动）。
func connClosed(t *testing.T, conn net.Conn) bool {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 1)
	_, err := conn.Read(buf)
	return err != nil
}

// TestRelayTCPIdleTimeoutClosesBoth 验证 relayTCP 遵守其 idle 超时参数：一对静默的
// 连接必须在给定的 idle 时间后被拆除（两端连接均关闭），这样拷贝协程才不会永远挂起。
func TestRelayTCPIdleTimeoutClosesBoth(t *testing.T) {
	client, server := tcpPair(t)

	const idle = 100 * time.Millisecond
	start := time.Now()
	relayTCP(client, server, idle)
	{
		elapsed := time.Since(start)
		require.GreaterOrEqual(t, elapsed, idle, "relay returned after %v, want >= %v idle", elapsed, idle)
	}
	{
		elapsed := time.Since(start)
		require.LessOrEqual(t, elapsed, 5*time.Second, "relay took %v, want ~%v", elapsed, idle)
	}
	assert.True(t, connClosed(t, client), "client connection still open after idle timeout")
	assert.True(t, connClosed(t, server), "server connection still open after idle timeout")
}

// TestRelayTCPHalfCloseAndCompletion 用两对真实 TCP 连接验证直连中继的半关闭：
// 一段的 FIN 经 CloseWrite 传到另一端时反向仍可传输，两个方向都完成后中继才返回。
func TestRelayTCPHalfCloseAndCompletion(t *testing.T) {
	app, proxyC := tcpPair(t)     // 本地应用 <-> 代理
	proxyRC, remote := tcpPair(t) // 代理 <-> 远端服务器

	done := make(chan struct{})
	go func() {
		relayTCP(proxyRC, proxyC, time.Minute) // 与 TCPHandle 相同的参数方向
		close(done)
	}()

	// 应用发送其负载并半关闭写侧：中继必须把 FIN 转发给远端（CloseWrite），
	// 同时保持"远端 -> 应用"方向存活。
	{
		_, err := app.Write([]byte("hello"))
		require.NoError(t, err, "app write")
	}
	{
		err := app.(*net.TCPConn).CloseWrite()
		require.NoError(t, err, "app CloseWrite")
	}

	buf := make([]byte, 5)
	{
		_, err := io.ReadFull(remote, buf)
		require.NoError(t, err, "remote read payload")
	}
	require.Equal(t, "hello", string(buf), "remote got %q, want %q", buf, "hello")
	// 应用的 FIN 必须已到达远端：下一次读取应为 EOF。
	{
		_, err := remote.Read(buf)
		require.ErrorIs(t, err, io.EOF, "remote read after app FIN = %v, want io.EOF", err)
	}

	// 远端应答并半关闭；中继必须把负载和 FIN 送回应用。
	{
		_, err := remote.Write([]byte("world"))
		require.NoError(t, err, "remote write")
	}
	{
		err := remote.(*net.TCPConn).CloseWrite()
		require.NoError(t, err, "remote CloseWrite")
	}
	{
		_, err := io.ReadFull(app, buf)
		require.NoError(t, err, "app read payload")
	}
	require.Equal(t, "world", string(buf), "app got %q, want %q", buf, "world")
	// 远端的 FIN 必须已到达应用。
	{
		_, err := app.Read(buf)
		require.ErrorIs(t, err, io.EOF, "app read after remote FIN = %v, want io.EOF", err)
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		require.Fail(t, "relay did not return after both directions completed")
	}
	// 中继已关闭代理侧的两个 socket；应用/远端两端在上面看到了各自的 FIN，
	// 现在也已完全关闭。
	assert.True(t, connClosed(t, app), "app connection still open after relay completed")
	assert.True(t, connClosed(t, remote), "remote connection still open after relay completed")
}
