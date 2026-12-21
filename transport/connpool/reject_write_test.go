package connpool

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

// blockingRejectPool 在测试放开之前不读请求体，因此代理层的首写会阻塞在管道上；
// 随后返回非 200，复刻"服务端快速拒绝"的真实时序。
type blockingRejectPool struct {
	release chan struct{}
}

func (p *blockingRejectPool) RoundTrip(req *http.Request) (*http.Response, error) {
	<-p.release
	return &http.Response{
		StatusCode: http.StatusTooManyRequests,
		Status:     "429 Too Many Requests",
		Header:     http.Header{},
		Body:       http.NoBody,
		Request:    req,
	}, nil
}
func (p *blockingRejectPool) CloseIdleConnections()      {}
func (p *blockingRejectPool) RetireNewDials()            {}
func (p *blockingRejectPool) Close() error               { return nil }
func (p *blockingRejectPool) ConnAlive() bool            { return true }
func (p *blockingRejectPool) SameGenerationRedial() bool { return false }

type blockingRejectFactory struct{ pool Pool }

func (f blockingRejectFactory) NewPool(Gen) Pool { return f.pool }

// 写方被我们自己的 CloseWithError 唤醒时，错误里必须带着拒绝原因：io.Pipe 只会给写方
// ErrClosedPipe（只有读方带错误关闭时才回传那个错误），拒绝原因只能靠结果先落定才能读到。
func TestWriteAfterRejectionCarriesTheReason(t *testing.T) {
	pool := &blockingRejectPool{release: make(chan struct{})}
	tr, err := NewH2(H2Config{
		Factory:         blockingRejectFactory{pool: pool},
		ServerURL:       "https://example.com",
		MaxSlotCount:    1,
		StreamThreshold: 1,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	stream, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP, Salt: "salt"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer stream.Close() //nolint:errcheck

	writeErr := make(chan error, 1)
	go func() {
		_, err := stream.Write(make([]byte, 64))
		writeErr <- err
	}()

	// 等写方阻塞在管道上，再让 RoundTrip 返回非 200。
	time.Sleep(20 * time.Millisecond)
	close(pool.release)

	select {
	case err := <-writeErr:
		if err == nil {
			t.Fatal("expected a write error after the server rejected the stream")
		}
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("write error = %v, want it to keep wrapping io.ErrClosedPipe", err)
		}
		if !transport.IsHandshakeRejected(err) {
			t.Fatalf("write error = %v, want the rejection reason", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the blocked write was never released")
	}
}

// h2 传输层在非 2xx 响应到达时会自己关闭请求体（net/http 的 http2 读循环），被唤醒的写方
// 拿到的同样是裸 ErrClosedPipe，而且此时结果还没落定。用真实 h2 传输覆盖这条释放路径：
// 没有"等结果落定"这一步，写方会把服务端拒绝当成连接故障。
func TestH2AbortDuringBlockedWriteCarriesTheReason(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 不读请求体：客户端的大块写会停在流控上，直到 429 到达触发 abort。
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	srv.EnableHTTP2 = true
	srv.Config.Protocols = &http.Protocols{}
	srv.Config.Protocols.SetHTTP2(true)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	tr, err := newH2(Config{
		ServerURL: srv.URL,
		Factory:   realFactory{tlsCfg: &tls.Config{InsecureSkipVerify: true}},
		Timeouts:  config.Timeouts{Base: time.Second},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
		HighPriority: true,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer stream.Close() //nolint:errcheck

	// 远大于 h2 初始流控窗口：写一定阻塞，429 到达时写方还在管道上。
	if _, err := stream.Write(make([]byte, 8<<20)); err == nil {
		t.Fatal("expected a write error after the server rejected the stream")
	} else if !transport.IsHandshakeRejected(err) {
		t.Fatalf("write error = %v, want the rejection reason", err)
	}
}
