package http3

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	qhttp3 "github.com/apernet/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "easyss-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestOpenAndRoundTrip 跑通整条 h3 链路：QUIC 握手、请求头、双向流、响应体。
func TestOpenAndRoundTrip(t *testing.T) {
	cert := selfSignedCert(t)
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	srv := &qhttp3.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != config.EndpointTCP {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			buf := make([]byte, 4)
			if _, err := io.ReadFull(r.Body, buf); err != nil {
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("pong"))
		}),
		TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}},
		QUICConfig: &quic.Config{},
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	port := ln.LocalAddr().(*net.UDPAddr).Port
	tr, err := New(Config{
		ServerURL: fmt.Sprintf("https://127.0.0.1:%d", port),
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 测试服务器自签证书
			NextProtos:         []string{"h3"},
		},
		Timeouts: config.Timeouts{Base: 3 * time.Second},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
		HighPriority: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = stream.Close() })

	{
		_, err := stream.Write([]byte("ping"))
		require.NoError(t, err, "write")
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	{
		err := stream.AwaitResponse(waitCtx)
		require.NoError(t, err, "await response")
	}
	body, err := io.ReadAll(stream)
	require.NoError(t, err, "read")
	require.Equal(t, "pong", string(body), "body = %q, want pong", body)
	// h3 冷启动只建一条连接：第二条只在拥挤或轮换时生长，槽位不分 priority/bulk。
	{
		got := tr.Stats().Conns
		assert.Equal(t, 1, got, "conns = %d, want 1 (h3 cold start dials a single connection)", got)
	}
	{
		got := tr.Stats().Conns
		assert.LessOrEqual(t, got, 2, "conns = %d, want at most 2", got)
	}
}

// TestClientQUICConfigWiresReceiveWindowCeilings 钉住"常量真的接进了 quic.Config"：只断言
// 常量值挡不住"改了常量但适配器忘了接线"。
func TestClientQUICConfigWiresReceiveWindowCeilings(t *testing.T) {
	f := &factory{
		cfg:      Config{ServerURL: "https://127.0.0.1:443", TLSConfig: &tls.Config{InsecureSkipVerify: true}},
		timeouts: config.NewTimeouts(5 * time.Second),
	}
	pool := f.NewPool()
	{
		got := pool.tr.QUICConfig.MaxStreamReceiveWindow
		assert.EqualValues(t, config.HTTP3ClientMaxStreamRecvWindow, got, "MaxStreamReceiveWindow = %d, want %d", got, config.HTTP3ClientMaxStreamRecvWindow)
	}
	{
		got := pool.tr.QUICConfig.MaxConnectionReceiveWindow
		assert.EqualValues(t, config.HTTP3ClientMaxConnRecvWindow, got, "MaxConnectionReceiveWindow = %d, want %d", got, config.HTTP3ClientMaxConnRecvWindow)
	}
}

// TestUnreachableServerFailsFast 固定"UDP 不通时能在握手超时内失败"：auto 的救援判定
// 完全依赖这一点，超时太长会让每个请求都白等。
func TestUnreachableServerFailsFast(t *testing.T) {
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	port := ln.LocalAddr().(*net.UDPAddr).Port
	_ = ln.Close() // 端口关掉：ICMP 不可达或静默丢弃

	tr, err := New(Config{
		ServerURL: fmt.Sprintf("https://127.0.0.1:%d", port),
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 测试
			NextProtos:         []string{"h3"},
		},
		Timeouts: config.Timeouts{Base: 2 * time.Second},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	start := time.Now()
	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
		HighPriority: true,
	})
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err = stream.AwaitResponse(ctx)
		cancel()
		_ = stream.Close()
	}
	require.Error(t, err, "expected an error when the server does not answer QUIC")
	{
		elapsed := time.Since(start)
		require.LessOrEqual(t, elapsed, config.HTTP3HandshakeTimeoutMax+3*time.Second, "failure took %v, want within the handshake timeout", elapsed)
	}
}

// TestClientInitialUsesChromeConnectionIDs 从真实拨号路径抓取首个 QUIC Initial，避免只测
// 配置常量却漏掉 Transport 构造处。Chrome 的 Initial 使用 8 字节 DCID、空 SCID。
func TestClientInitialUsesChromeConnectionIDs(t *testing.T) {
	cert := selfSignedCert(t)
	serverConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	serverAddr := serverConn.LocalAddr().(*net.UDPAddr)
	srv := &qhttp3.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != config.EndpointTCP {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			buf := make([]byte, 4)
			if _, err := io.ReadFull(r.Body, buf); err != nil {
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("pong"))
		}),
		TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}},
		QUICConfig: &quic.Config{},
	}
	go func() { _ = srv.Serve(serverConn) }()
	t.Cleanup(func() { _ = srv.Close() })

	// 透明 UDP 转发器：记录客户端发出的第一个数据报，再原样转发到测试服务端。
	proxyClient, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	proxyServer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = proxyClient.Close()
		_ = proxyServer.Close()
	})

	firstInitial := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 64<<10)
		var clientAddr *net.UDPAddr
		for {
			n, addr, err := proxyClient.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if clientAddr == nil {
				clientAddr = addr
				select {
				case firstInitial <- append([]byte(nil), buf[:n]...):
				default:
				}
				go func() {
					reply := make([]byte, 64<<10)
					for {
						n, err := proxyServer.Read(reply)
						if err != nil {
							return
						}
						if _, err := proxyClient.WriteToUDP(reply[:n], clientAddr); err != nil {
							return
						}
					}
				}()
			}
			if _, err := proxyServer.WriteToUDP(buf[:n], serverAddr); err != nil {
				return
			}
		}
	}()

	proxyPort := proxyClient.LocalAddr().(*net.UDPAddr).Port
	tr, err := New(Config{
		ServerURL: fmt.Sprintf("https://127.0.0.1:%d", proxyPort),
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 测试服务器自签证书
			NextProtos:         []string{"h3"},
		},
		Timeouts: config.Timeouts{Base: 3 * time.Second},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
		HighPriority: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = stream.Close() })
	_, err = stream.Write([]byte("ping"))
	require.NoError(t, err, "write")
	waitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, stream.AwaitResponse(waitCtx), "await response")

	var packet []byte
	select {
	case packet = <-firstInitial:
	case <-waitCtx.Done():
		require.FailNow(t, "timed out waiting for the client Initial")
	}
	require.GreaterOrEqual(t, len(packet), 7, "Initial packet too short")
	require.Equal(t, byte(0x80), packet[0]&0x80, "first packet must be a QUIC long header")
	require.Equal(t, byte(0), (packet[0]>>4)&0x3, "first packet must be an Initial")
	dcidLen := int(packet[5])
	require.Equal(t, 8, dcidLen, "Initial DCID length")
	require.Less(t, 6+dcidLen, len(packet), "Initial packet missing SCID length")
	scidLen := int(packet[6+dcidLen])
	require.Zero(t, scidLen, "Initial SCID length must match Chrome's empty source connection ID")
}
