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

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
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
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestOpenAndRoundTrip 跑通整条 h3 链路：QUIC 握手、请求头、双向流、响应体。
func TestOpenAndRoundTrip(t *testing.T) {
	cert := selfSignedCert(t)
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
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
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
		HighPriority: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stream.Close() })

	if _, err := stream.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	awaiter, ok := stream.(transport.ResponseAwaiter)
	if !ok {
		t.Fatal("h3 stream must implement transport.ResponseAwaiter")
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := awaiter.AwaitResponse(waitCtx); err != nil {
		t.Fatalf("await response: %v", err)
	}
	body, err := io.ReadAll(stream)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(body) != "pong" {
		t.Fatalf("body = %q, want pong", body)
	}
	// h3 冷启动只建一条连接：第二条只在拥挤或轮换时生长，槽位不分 priority/bulk。
	if got := tr.Stats().Conns; got != 1 {
		t.Errorf("conns = %d, want 1 (h3 cold start dials a single connection)", got)
	}
	if got := tr.Stats().Conns; got > 2 {
		t.Errorf("conns = %d, want at most 2", got)
	}
}

// TestClientQUICConfigWiresReceiveWindowCeilings 钉住"常量真的接进了 quic.Config"：只断言
// 常量值挡不住"改了常量但适配器忘了接线"。
func TestClientQUICConfigWiresReceiveWindowCeilings(t *testing.T) {
	f := &factory{
		cfg:      Config{ServerURL: "https://127.0.0.1:443", TLSConfig: &tls.Config{InsecureSkipVerify: true}},
		timeouts: config.NewTimeouts(5 * time.Second),
	}
	pool, ok := f.NewPool(nil).(*quicPool)
	if !ok {
		t.Fatal("factory did not return an h3 pool")
	}
	if got := pool.tr.QUICConfig.MaxStreamReceiveWindow; got != config.HTTP3ClientMaxStreamRecvWindow {
		t.Errorf("MaxStreamReceiveWindow = %d, want %d", got, config.HTTP3ClientMaxStreamRecvWindow)
	}
	if got := pool.tr.QUICConfig.MaxConnectionReceiveWindow; got != config.HTTP3ClientMaxConnRecvWindow {
		t.Errorf("MaxConnectionReceiveWindow = %d, want %d", got, config.HTTP3ClientMaxConnRecvWindow)
	}
}

// TestUnreachableServerFailsFast 固定"UDP 不通时能在握手超时内失败"：auto 的救援判定
// 完全依赖这一点，超时太长会让每个请求都白等。
func TestUnreachableServerFailsFast(t *testing.T) {
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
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
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	start := time.Now()
	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
		HighPriority: true,
	})
	if err == nil {
		awaiter := stream.(transport.ResponseAwaiter)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err = awaiter.AwaitResponse(ctx)
		cancel()
		_ = stream.Close()
	}
	if err == nil {
		t.Fatal("expected an error when the server does not answer QUIC")
	}
	if elapsed := time.Since(start); elapsed > config.HTTP3HandshakeTimeoutMax+3*time.Second {
		t.Fatalf("failure took %v, want within the handshake timeout", elapsed)
	}
}
