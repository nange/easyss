package http2

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/require"
	xhttp2 "golang.org/x/net/http2"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

func selfSignedForTest(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	return cert
}

// 服务端不响应健康检查 PING 时，h2 会先唤醒在飞流、后关闭底层连接。调用方看到流
// 错误后立刻 Close，也不能抹掉随后由连接所有者确认的故障。
func TestHTTP2LostPingReportedAfterStreamClose(t *testing.T) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{selfSignedForTest(t)},
		NextProtos:   []string{"h2"},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		if err := c.(*tls.Conn).Handshake(); err != nil {
			return
		}
		_, _ = io.ReadFull(c, make([]byte, 24))
		fr := xhttp2.NewFramer(c, c)
		_ = fr.WriteSettings()
		for {
			if _, err := fr.ReadFrame(); err != nil {
				return
			}
			// Deliberately ignore PING frames: the client's health check must time out.
		}
	}()

	tr, err := New(Config{
		ServerURL: "https://" + ln.Addr().String(),
		TLSConfig: &utls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 测试服务器自签证书
			NextProtos:         config.NextProtos,
		},
		Timeouts: config.Timeouts{Base: 300 * time.Millisecond},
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
	failures := stream.(transport.ConnectionFailureSource).ConnectionFailure()
	_, err = stream.Write([]byte("boot"))
	require.NoError(t, err)

	readErr := make(chan error, 1)
	go func() {
		_, err := stream.Read(make([]byte, 1))
		readErr <- err
	}()
	select {
	case err := <-readErr:
		require.Error(t, err, "the in-flight stream must be woken by the lost-ping close")
	case <-time.After(5 * time.Second):
		require.FailNow(t, "lost ping did not wake the in-flight stream")
	}
	require.NoError(t, stream.Close(), "caller closes immediately after the stream error")

	select {
	case cause, ok := <-failures:
		require.True(t, ok, "lost ping closed the failure source without evidence")
		require.True(t, transport.IsConnectionFailure(cause), "cause = %v, want connection failure", cause)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "lost ping did not produce connection failure evidence")
	}
}
