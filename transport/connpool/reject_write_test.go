package connpool

import (
	"context"
	"errors"
	"io"
	"net/http"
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
func (p *blockingRejectPool) CloseIdleConnections() {}
func (p *blockingRejectPool) Close() error          { return nil }
func (p *blockingRejectPool) ConnAlive() bool       { return true }

type blockingRejectFactory struct{ pool Pool }

func (f blockingRejectFactory) NewPool(Gen) Pool { return f.pool }

// 写方被服务端的拒绝唤醒时，错误里必须带着拒绝原因：io.Pipe 只会给写方 ErrClosedPipe
// （只有读方带错误关闭时才回传那个错误），拒绝原因只能靠结果先落定才能读到。读不到就会
// 退回裸 ErrClosedPipe，被 failover 判成连接死亡。
func TestWriteAfterRejectionCarriesTheReason(t *testing.T) {
	pool := &blockingRejectPool{release: make(chan struct{})}
	tr, err := New(Config{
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
