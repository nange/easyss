package http2

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/connpool"
)

// TCP 已建连但对端不返回 ServerHello 时，拨号预算必须继续约束 TLS 握手；
// net/http 传给自定义 DialTLSContext 的拨号 ctx 从请求 ctx 脱离且没有 deadline。
func TestDialBudgetCoversTLSHandshake(t *testing.T) {
	client, server := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, server) }() // 吃掉 ClientHello，但不回 ServerHello
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	timeouts := config.Timeouts{Base: 3 * time.Second, Dial: 20 * time.Millisecond}.Normalize()
	tr := buildTransport(nil, &utls.Config{
		InsecureSkipVerify: true, //nolint:gosec // 测试自签证书
		NextProtos:         config.NextProtos,
	}, timeouts, func(context.Context, string, string) (net.Conn, error) {
		return client, nil
	})

	done := make(chan error, 1)
	go func() {
		_, err := tr.DialTLSContext(context.Background(), "tcp", "example.com:443")
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, transport.ErrInternalDialTimeout) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("handshake budget error = %v, want internal timeout + DeadlineExceeded", err)
		}
	case <-time.After(time.Second):
		_ = server.Close()
		err := <-done
		t.Fatalf("silent TLS handshake exceeded its 20ms dial budget without returning: %v", err)
	}
}

// 内部拨号预算先到期时，即使调用方 ctx 在拨号错误返回前也取消了，来源标记仍必须保留。
func TestInternalDialTimeoutSourceSurvivesCallerCancelBeforeReturn(t *testing.T) {
	timeouts := config.Timeouts{Base: 3 * time.Second, Dial: 20 * time.Millisecond}.Normalize()
	callerCtx, cancelCaller := context.WithCancel(context.Background())
	defer cancelCaller()
	dialExpired := make(chan struct{})
	returnDialError := make(chan struct{})

	tr := buildTransport(nil, &utls.Config{InsecureSkipVerify: true}, timeouts,
		func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			close(dialExpired)
			<-returnDialError
			return nil, errors.New("simulated blackhole dial")
		})
	errc := make(chan error, 1)
	go func() {
		_, err := tr.DialTLSContext(callerCtx, "tcp", "example.com:443")
		errc <- err
	}()

	select {
	case <-dialExpired:
	case <-time.After(time.Second):
		t.Fatal("internal dial budget did not expire")
	}
	// 内部预算已经到期，调用方在包装错误返回前才取消：来源判定必须仍是内部超时。
	cancelCaller()
	close(returnDialError)
	err := <-errc
	if !errors.Is(err, transport.ErrInternalDialTimeout) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("dial error = %v, want ErrInternalDialTimeout + DeadlineExceeded", err)
	}
}

type retiredTestGen struct{ registered atomic.Int32 }

func (g *retiredTestGen) RegisterConn(c io.Closer) *connpool.Conn {
	g.registered.Add(1)
	return connpool.NewConn(c)
}
func (g *retiredTestGen) Retire(*connpool.Conn) {}
func (g *retiredTestGen) Pool() connpool.Pool   { return nil }

// 旧池退役后必须拒绝新的 RoundTrip 与已经排队的拨号，不能继续把新连接登记到旧代。
func TestRetiredHTTP2PoolRejectsNewRoundTripsAndDials(t *testing.T) {
	gate := &dialGate{}
	gen := &retiredTestGen{}
	var dialCalls atomic.Int32
	tr := buildTransportWithGate(gen, gate, &utls.Config{
		InsecureSkipVerify: true, //nolint:gosec // 测试自签证书
		NextProtos:         config.NextProtos,
	}, config.Timeouts{Base: time.Second}.Normalize(), func(context.Context, string, string) (net.Conn, error) {
		dialCalls.Add(1)
		return nil, errors.New("must not dial a retired pool")
	})
	pool := &netHTTPPool{t: tr, gate: gate}
	pool.RetireNewDials()

	req := httptest.NewRequest(http.MethodPost, "https://example.com/v3/tcp", nil)
	if _, err := pool.RoundTrip(req); !errors.Is(err, transport.ErrConnRetired) || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("RoundTrip after retire = %v, want ErrConnRetired + net.ErrClosed", err)
	}
	if _, err := tr.DialTLSContext(context.Background(), "tcp", "example.com:443"); !errors.Is(err, transport.ErrConnRetired) {
		t.Fatalf("late dial after retire = %v, want ErrConnRetired", err)
	}
	if _, ok := gate.registerIfActive(gen, nil); ok {
		t.Fatal("retired gate accepted a final handshake registration")
	}
	if got := dialCalls.Load(); got != 0 {
		t.Fatalf("dial calls = %d, want 0", got)
	}
	if got := gen.registered.Load(); got != 0 {
		t.Fatalf("registered late connections = %d, want 0", got)
	}
}

func TestH2SameGenerationRedialIsAnomalous(t *testing.T) {
	if (&netHTTPPool{}).SameGenerationRedial() {
		t.Fatal("h2 same-generation second connection must stay an anomalous metric")
	}
}
