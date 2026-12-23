package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/nange/easyss/v3/client/router"
	"github.com/nange/easyss/v3/config"
	"github.com/stretchr/testify/require"
)

// 直连拨号失败时必须在隧道建立前回一个 502：只关闭 hijack 到的连接会让客户端看到空应答。
func TestConnectDirectDialFailureRepliesBadGateway(t *testing.T) {
	rt, err := router.New(router.Config{})
	require.NoError(t, err, "router.New")
	rt.AddDirectDomain("direct.test")

	s, err := NewHTTPProxyServer(HTTPProxyOptions{
		ListenAddr: "127.0.0.1:0",
		SocksAddr:  "127.0.0.1:1",
		Router:     rt,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("dial failed")
		},
		Timeouts: config.Timeouts{},
	})
	require.NoError(t, err, "NewHTTPProxyServer")

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err, "listen")
	go func() { _ = s.Serve(ln) }()
	t.Cleanup(func() { _ = s.Close() })

	conn, err := net.Dial("tcp4", ln.Addr().String())
	require.NoError(t, err, "dial proxy")
	t.Cleanup(func() { _ = conn.Close() })
	{
		err := conn.SetDeadline(time.Now().Add(5 * time.Second))
		require.NoError(t, err, "set deadline")
	}

	{
		_, err := fmt.Fprintf(conn, "CONNECT direct.test:443 HTTP/1.1\r\nHost: direct.test:443\r\n\r\n")
		require.NoError(t, err, "write CONNECT")
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err, "read CONNECT response")
	defer resp.Body.Close() //nolint:errcheck
	require.Equal(t, http.StatusBadGateway, resp.StatusCode, "CONNECT status = %d, want %d", resp.StatusCode, http.StatusBadGateway)
}
