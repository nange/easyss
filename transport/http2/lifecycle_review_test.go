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
	"github.com/stretchr/testify/require"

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
		require.ErrorIs(t, err, transport.ErrInternalDialTimeout, "handshake budget error = %v, want internal timeout + DeadlineExceeded", err)
		require.ErrorIs(t, err, context.DeadlineExceeded, "handshake budget error = %v, want internal timeout + DeadlineExceeded", err)
	case <-time.After(time.Second):
		_ = server.Close()
		err := <-done
		require.FailNowf(t, "silent TLS handshake exceeded its 20ms dial budget without returning", "%v", err)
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
		require.FailNow(t, "internal dial budget did not expire")
	}
	// 内部预算已经到期，调用方在包装错误返回前才取消：来源判定必须仍是内部超时。
	cancelCaller()
	close(returnDialError)
	err := <-errc
	require.ErrorIs(t, err, transport.ErrInternalDialTimeout, "dial error = %v, want ErrInternalDialTimeout + DeadlineExceeded", err)
	require.ErrorIs(t, err, context.DeadlineExceeded, "dial error = %v, want ErrInternalDialTimeout + DeadlineExceeded", err)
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
	// 引擎靠 ErrPoolRetired 识别"入口即被退役代拒绝、请求体未读"，据此改投新一代重试；
	// 它不是连接判死（ErrConnRetired），不会让 failover 把 h2 判死。
	{
		_, err := pool.RoundTrip(req)
		require.ErrorIs(t, err, transport.ErrPoolRetired, "RoundTrip after retire = %v, want ErrPoolRetired + net.ErrClosed without ErrConnRetired", err)
		require.ErrorIs(t, err, net.ErrClosed, "RoundTrip after retire = %v, want ErrPoolRetired + net.ErrClosed without ErrConnRetired", err)
		require.NotErrorIs(t, err, transport.ErrConnRetired, "RoundTrip after retire = %v, want ErrPoolRetired + net.ErrClosed without ErrConnRetired", err)
	}
	// 拨号阶段被拒时 net/http 已可能关闭请求体：标记为 ErrDialRetired（换新流重试、非路径
	// 故障），既不是可复用原请求重试的 ErrPoolRetired，也不是连接判死的 ErrConnRetired。
	{
		_, err := tr.DialTLSContext(context.Background(), "tcp", "example.com:443")
		require.ErrorIs(t, err, transport.ErrDialRetired, "late dial after retire = %v, want ErrDialRetired + net.ErrClosed only", err)
		require.ErrorIs(t, err, net.ErrClosed, "late dial after retire = %v, want ErrDialRetired + net.ErrClosed only", err)
		require.NotErrorIs(t, err, transport.ErrPoolRetired, "late dial after retire = %v, want ErrDialRetired + net.ErrClosed only", err)
		require.NotErrorIs(t, err, transport.ErrConnRetired, "late dial after retire = %v, want ErrDialRetired + net.ErrClosed only", err)
	}
	{
		_, ok := gate.registerIfActive(gen, nil)
		require.False(t, ok, "retired gate accepted a final handshake registration")
	}
	{
		got := dialCalls.Load()
		require.EqualValues(t, 0, got, "dial calls = %d, want 0", got)
	}
	{
		got := gen.registered.Load()
		require.EqualValues(t, 0, got, "registered late connections = %d, want 0", got)
	}
}

func TestH2SameGenerationRedialIsAnomalous(t *testing.T) {
	require.False(t, (&netHTTPPool{}).SameGenerationRedial(), "h2 same-generation second connection must stay an anomalous metric")
}

// 拨号阶段 gate 退役：net/http 在 getConn 失败后会先关闭请求体再返回错误。该错误必须只
// 标记 ErrDialRetired（换新流重试、非路径故障），不能是可复用原请求重试的 ErrPoolRetired，
// 否则引擎会拿已被关闭的 io.PipeReader 重试并再次失败。
func TestDialPhaseRetirementReturnsErrDialRetiredAndClosesBody(t *testing.T) {
	srv, _ := newH2TestServer(t)
	gate := &dialGate{}
	gen := &retiredTestGen{}
	dialStarted := make(chan struct{})
	dialRelease := make(chan struct{})
	tr := buildTransportWithGate(gen, gate, &utls.Config{
		InsecureSkipVerify: true, //nolint:gosec // 测试自签证书
		NextProtos:         config.NextProtos,
	}, config.Timeouts{Base: time.Second}.Normalize(), func(ctx context.Context, network, addr string) (net.Conn, error) {
		close(dialStarted)
		<-dialRelease
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	})
	pool := &netHTTPPool{t: tr, gate: gate}

	pr, pw := io.Pipe()
	writeErr := make(chan error, 1)
	go func() {
		_, err := pw.Write([]byte("bootstrap"))
		writeErr <- err
	}()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/v3/tcp", pr)
	require.NoError(t, err)
	rtErr := make(chan error, 1)
	go func() {
		_, err := pool.RoundTrip(req)
		rtErr <- err
	}()
	select {
	case <-dialStarted:
	case <-time.After(3 * time.Second):
		require.FailNow(t, "dial did not start")
	}
	// 入口检查已通过，随后 gate 在拨号途中退役。
	pool.RetireNewDials()
	close(dialRelease)
	err = <-rtErr
	require.Error(t, err, "RoundTrip succeeded on a retired gate")
	require.ErrorIs(t, err, transport.ErrDialRetired, "RoundTrip error = %v, want ErrDialRetired + net.ErrClosed", err)
	require.ErrorIs(t, err, net.ErrClosed, "RoundTrip error = %v, want ErrDialRetired + net.ErrClosed", err)
	require.NotErrorIs(t, err, transport.ErrPoolRetired, "dial-phase rejection must not be entry-retryable or connection death: %v", err)
	require.NotErrorIs(t, err, transport.ErrConnRetired, "dial-phase rejection must not be entry-retryable or connection death: %v", err)
	// net/http 已关闭请求体：原 io.PipeReader 不能重放。
	{
		werr := <-writeErr
		require.ErrorIs(t, werr, io.ErrClosedPipe, "pipe write after dial failure = %v, want io.ErrClosedPipe", werr)
	}
}
