package http2

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

// blockedH2Server 让每个请求在读完 4 字节后停住，确保连接仍被 net/http 视为有在飞流。
type blockedH2Server struct {
	srv         *httptest.Server
	entered     chan struct{}
	release     chan struct{}
	releaseOnce sync.Once
	newConns    atomic.Int32
	closedConns atomic.Int32
}

func newBlockedH2Server(t *testing.T) *blockedH2Server {
	t.Helper()
	f := &blockedH2Server{
		entered: make(chan struct{}, 8),
		release: make(chan struct{}),
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r.Body, buf); err != nil {
			return
		}
		f.entered <- struct{}{}
		<-f.release
	}))
	srv.EnableHTTP2 = true
	srv.Config.Protocols = &http.Protocols{}
	srv.Config.Protocols.SetHTTP2(true)
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			f.newConns.Add(1)
		case http.StateClosed:
			f.closedConns.Add(1)
		}
	}
	srv.StartTLS()
	f.srv = srv
	t.Cleanup(func() {
		f.unblock()
		srv.Close()
	})
	return f
}

func (f *blockedH2Server) unblock() {
	f.releaseOnce.Do(func() { close(f.release) })
}

func (f *blockedH2Server) waitEntered(t *testing.T) {
	t.Helper()
	select {
	case <-f.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("server handler never received the bootstrap bytes")
	}
}

func (f *blockedH2Server) waitClosed(t *testing.T, want int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if got := f.closedConns.Load(); got >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("server closed connections = %d, want at least %d (new=%d)",
				f.closedConns.Load(), want, f.newConns.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func newBlockedH2Transport(t *testing.T, serverURL string) transport.Transport {
	t.Helper()
	tr, err := New(Config{
		ServerURL:    serverURL,
		MaxSlotCount: 1,
		TLSConfig: &utls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 测试自签证书
			NextProtos:         config.NextProtos,
		},
		// 保持默认级别的大空闲超时：旧连接必须在 Close 时被回收，不能靠 IdleConnTimeout 掩盖。
		Timeouts: config.Timeouts{Base: 30 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

func openBlockedH2Stream(t *testing.T, tr transport.Transport, f *blockedH2Server) transport.Stream {
	t.Helper()
	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
		HighPriority: true,
		Target:       "example.com:443",
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := stream.Write([]byte("abcd")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	f.waitEntered(t)
	return stream
}

// 软退役只换代不打断在飞流；最后一个流结束后，即使 net/http 尚未执行 forgetStreamID，
// 旧池也必须直接关闭登记过的连接，不能等 IdleConnTimeout。
func TestRetiredH2ConnectionClosesAfterLastStream(t *testing.T) {
	f := newBlockedH2Server(t)
	tr := newBlockedH2Transport(t, f.srv.URL)
	stream := openBlockedH2Stream(t, tr, f)

	if !stream.RetireConn() {
		t.Fatal("RetireConn returned false")
	}
	if got := f.closedConns.Load(); got != 0 {
		t.Fatalf("old connection closed %d times while its stream was still active, want 0", got)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("close old stream: %v", err)
	}
	f.waitClosed(t, 1)
	if got := f.newConns.Load(); got != 1 {
		t.Fatalf("server saw %d connections, want only the retired one", got)
	}

	// 再开一条新流并让它在 Transport.Close 时保持活跃，验证旧代与当前代都没有残留。
	second := openBlockedH2Stream(t, tr, f)
	if err := tr.Close(); err != nil {
		t.Fatalf("Transport.Close: %v", err)
	}
	_ = second.Close()
	f.waitClosed(t, 2)
}

// Transport.Close 不能只关空闲连接：当前代仍有在飞流时，底层连接也必须立即关闭，
// 否则客户端取消后 net/http 还要等异步清理，连接会跨过 Transport.Close 残留。
func TestTransportCloseClosesActiveH2Connection(t *testing.T) {
	f := newBlockedH2Server(t)
	tr := newBlockedH2Transport(t, f.srv.URL)
	stream := openBlockedH2Stream(t, tr, f)

	if err := tr.Close(); err != nil {
		t.Fatalf("Transport.Close: %v", err)
	}
	_ = stream.Close()
	f.waitClosed(t, 1)
	if got := f.newConns.Load(); got != 1 {
		t.Fatalf("server saw %d connections, want 1", got)
	}
}
