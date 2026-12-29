package server

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func TestCaddyServerHeader(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	rec := httptest.NewRecorder()
	caddyServerHeaderHandler{next: next}.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	assert.Equal(t, "Caddy", rec.Header().Get("Server"))

	override := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "upstream")
		w.WriteHeader(http.StatusOK)
	})
	rec = httptest.NewRecorder()
	caddyServerHeaderHandler{next: override}.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	assert.Equal(t, "upstream", rec.Header().Get("Server"), "handlers may override the server-level value")
}

func TestCaddyServerHeaderOverTLS(t *testing.T) {
	_, port := startH3TestServer(t)

	for _, tt := range []struct {
		name     string
		protocol func(*http.Protocols)
		path     string
		want     int
	}{
		{"h1 page", func(p *http.Protocols) { p.SetHTTP1(true) }, "/about", http.StatusOK},
		{"h1 missing", func(p *http.Protocols) { p.SetHTTP1(true) }, "/missing", http.StatusNotFound},
		{"h2 page", func(p *http.Protocols) { p.SetHTTP2(true) }, "/about", http.StatusOK},
		{"h2 missing", func(p *http.Protocols) { p.SetHTTP2(true) }, "/missing", http.StatusNotFound},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // 测试专用自签名证书
			tr.Protocols = &http.Protocols{}
			tt.protocol(tr.Protocols)
			t.Cleanup(tr.CloseIdleConnections)

			resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get(
				fmt.Sprintf("https://127.0.0.1:%d%s", port, tt.path))
			require.NoError(t, err)
			defer resp.Body.Close() //nolint:errcheck
			require.Equal(t, tt.want, resp.StatusCode)
			assert.Equal(t, "Caddy", resp.Header.Get("Server"))
		})
	}
}

func TestHTTP1HeaderLimitMatchesCaddy(t *testing.T) {
	_, port := startH3TestServer(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	tests := []struct {
		name   string
		padLen int
		want   int
	}{
		{"below limit", config.ServerMaxHeaderBytes - 1024, http.StatusOK},
		{"above Go's limit and old 32KiB limit", config.ServerMaxHeaderBytes + 8<<10, http.StatusRequestHeaderFieldsTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
				InsecureSkipVerify: true, //nolint:gosec // 测试专用自签名证书
				NextProtos:         []string{"http/1.1"},
			})
			require.NoError(t, err)
			defer conn.Close() //nolint:errcheck
			require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))

			_, err = fmt.Fprintf(conn, "GET /about HTTP/1.1\r\nHost: %s\r\nX-Pad: %s\r\nConnection: close\r\n\r\n",
				addr, strings.Repeat("a", tt.padLen))
			require.NoError(t, err)

			resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
			require.NoError(t, err)
			defer resp.Body.Close() //nolint:errcheck
			require.Equal(t, tt.want, resp.StatusCode)
		})
	}
}

func TestHTTP2HeaderLimitMatchesCaddy(t *testing.T) {
	_, port := startH3TestServer(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	t.Run("settings", func(t *testing.T) {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 测试专用自签名证书
			NextProtos:         []string{"h2"},
		})
		require.NoError(t, err)
		defer conn.Close() //nolint:errcheck
		require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))

		fr := http2.NewFramer(conn, conn)
		_, err = conn.Write([]byte(http2.ClientPreface))
		require.NoError(t, err)
		require.NoError(t, fr.WriteSettings())

		var got uint32
		for range 4 {
			frame, err := fr.ReadFrame()
			require.NoError(t, err)
			settings, ok := frame.(*http2.SettingsFrame)
			if !ok || settings.IsAck() {
				continue
			}
			require.NoError(t, settings.ForeachSetting(func(s http2.Setting) error {
				if s.ID == http2.SettingMaxHeaderListSize {
					got = s.Val
				}
				return nil
			}))
			break
		}
		// Go 的 H2 上限在 MaxHeaderBytes 上为每对头字段预留 32B 开销，默认按 10 对计。
		assert.EqualValues(t, config.ServerMaxHeaderBytes+10*32, got, "SETTINGS_MAX_HEADER_LIST_SIZE")
	})

	for _, tt := range []struct {
		name   string
		padLen int
		want   int
	}{
		{"below limit", 8 << 10, http.StatusOK},
		{"above limit and old 32KiB limit", config.ServerMaxHeaderBytes + 8<<10, http.StatusRequestHeaderFieldsTooLarge},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := rawH2Status(t, addr, tt.padLen)
			assert.Equal(t, fmt.Sprint(tt.want), got)
		})
	}
}

// rawH2Status 直接编码 HEADERS 帧，绕过客户端对服务端 advertised limit 的预检查，
// 让超限请求真正到达服务端并观察 Go 返回的 431。
func rawH2Status(t *testing.T, addr string, padLen int) string {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // 测试专用自签名证书
		NextProtos:         []string{"h2"},
	})
	require.NoError(t, err)
	defer conn.Close() //nolint:errcheck
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))

	fr := http2.NewFramer(conn, conn)
	_, err = conn.Write([]byte(http2.ClientPreface))
	require.NoError(t, err)
	require.NoError(t, fr.WriteSettings())

	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	fields := []hpack.HeaderField{
		{Name: ":method", Value: http.MethodGet},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: addr},
		{Name: ":path", Value: "/about"},
	}
	// 单个字符串不能超过 HPACK 的最大字符串长度，否则 Go 会按压缩错误关闭连接；
	// 用多个合法字段把整张头表推过上限，才能观察 431。
	for i := range 4 {
		fields = append(fields, hpack.HeaderField{Name: fmt.Sprintf("x-pad-%d", i), Value: strings.Repeat("a", padLen/4)})
	}
	for _, hf := range fields {
		require.NoError(t, enc.WriteField(hf))
	}
	require.NoError(t, fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      1,
		BlockFragment: block.Bytes(),
		EndHeaders:    true,
		EndStream:     true,
	}))

	dec := hpack.NewDecoder(4096, nil)
	for range 32 {
		frame, err := fr.ReadFrame()
		require.NoError(t, err)
		hf, ok := frame.(*http2.HeadersFrame)
		if !ok || hf.StreamID != 1 {
			continue
		}
		headerBlock := append([]byte(nil), hf.HeaderBlockFragment()...)
		ended := hf.HeadersEnded()
		for !ended {
			frame, err := fr.ReadFrame()
			require.NoError(t, err)
			cont, ok := frame.(*http2.ContinuationFrame)
			require.True(t, ok, "expected CONTINUATION frame")
			headerBlock = append(headerBlock, cont.HeaderBlockFragment()...)
			ended = cont.HeadersEnded()
		}
		fields, err := dec.DecodeFull(headerBlock)
		require.NoError(t, err)
		for _, field := range fields {
			if field.Name == ":status" {
				return field.Value
			}
		}
		t.Fatal("response HEADERS has no :status")
	}
	t.Fatal("no response HEADERS received")
	return ""
}
