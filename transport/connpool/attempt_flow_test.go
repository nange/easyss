package connpool

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

type flowRetryConn struct {
	net.Conn
}

// flowRetryPool 模拟一次 RoundTrip 内从 tok1 重试到 tok2，并在第一次 GotConn 后关闭
// 请求体，迫使调用方 Write 经 awaitRoundTripErr 的真实超时路径进入等待态。
type flowRetryPool struct {
	tok1  *Conn
	tok2  *Conn
	conn1 net.Conn
	conn2 net.Conn

	firstBound  chan struct{}
	allowSecond chan struct{}
	secondBound chan struct{}
	allowReturn chan struct{}
	returned    chan struct{}

	secondOnce sync.Once
	returnOnce sync.Once
}

func (p *flowRetryPool) RoundTrip(req *http.Request) (*http.Response, error) {
	defer close(p.returned)
	trace := httptrace.ContextClientTrace(req.Context())
	if trace == nil || trace.GotConn == nil {
		return nil, errors.New("flowRetryPool: request has no GotConn trace")
	}
	trace.GotConn(httptrace.GotConnInfo{Conn: p.conn1})
	_ = req.Body.Close()
	close(p.firstBound)
	<-p.allowSecond
	trace.GotConn(httptrace.GotConnInfo{Conn: p.conn2})
	close(p.secondBound)
	<-p.allowReturn
	return nil, errors.New("flowRetryPool: injected retry failure")
}

func (p *flowRetryPool) releaseSecond() {
	p.secondOnce.Do(func() { close(p.allowSecond) })
}

func (p *flowRetryPool) releaseReturn() {
	p.returnOnce.Do(func() { close(p.allowReturn) })
}

func (p *flowRetryPool) releaseAll() {
	p.releaseSecond()
	p.releaseReturn()
}

func (*flowRetryPool) RetireNewDials()            {}
func (*flowRetryPool) SameGenerationRedial() bool { return false }
func (*flowRetryPool) CloseIdleConnections()      {}
func (*flowRetryPool) Close() error               { return nil }
func (*flowRetryPool) ConnAlive() bool            { return false }

func (p *flowRetryPool) ResolveConn(c net.Conn) *Conn {
	switch c {
	case p.conn1:
		return p.tok1
	case p.conn2:
		return p.tok2
	default:
		return nil
	}
}

type flowRetryFactory struct {
	pool *flowRetryPool
}

func (f flowRetryFactory) NewPool(Gen) Pool { return f.pool }

func awaitFlowValue[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(3 * time.Second):
		var zero T
		require.FailNowf(t, "timed out waiting for "+what, "received %#v", zero)
		return zero
	}
}

// 必须经过 Write 的真实等待入口，才能复现旧实现在 tok1 正常结束时误关故障通道的顺序；
// 仅 GotConn(tok1)→Finish→GotConn(tok2) 在修复前也会通过。
func TestOpenWriteRetryFailureSurvivesNormalTokenFinish(t *testing.T) {
	t.Parallel()
	pool := &flowRetryPool{
		tok1:        NewConn(nil),
		tok2:        NewConn(nil),
		conn1:       &flowRetryConn{},
		conn2:       &flowRetryConn{},
		firstBound:  make(chan struct{}),
		allowSecond: make(chan struct{}),
		secondBound: make(chan struct{}),
		allowReturn: make(chan struct{}),
		returned:    make(chan struct{}),
	}
	defer pool.releaseAll()

	trAny, err := newH2(Config{
		ServerURL: "https://example.com",
		Factory:   flowRetryFactory{pool: pool},
		Timeouts:  config.Timeouts{Base: time.Second}.Normalize(),
	})
	require.NoError(t, err)
	tr := trAny.(*poolTransport)
	t.Cleanup(func() {
		pool.releaseAll()
		_ = tr.Close()
	})

	attempt, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0c2FsdA",
		HighPriority: true,
	})
	require.NoError(t, err)
	stream := attempt.(*poolStream)
	t.Cleanup(func() { _ = stream.Close() })

	failures := make(chan error, 1)
	stream.OnConnectionFailure(func(err error) {
		select {
		case failures <- err:
		default:
		}
	})
	writeDone := make(chan error, 1)
	go func() {
		_, err := stream.Write([]byte("payload"))
		writeDone <- err
	}()

	awaitFlowValue(t, pool.firstBound, "first GotConn and request body close")
	writeErr := awaitFlowValue(t, writeDone, "Write after the settle timeout")
	require.ErrorIs(t, writeErr, io.ErrClosedPipe)
	require.False(t, transport.IsConnectionFailure(writeErr))
	snap := stream.snapshot()
	require.Equal(t, verdictPending, snap.verdict)
	require.True(t, snap.awaitingOwner, "Write must enter the owner-verdict wait before tok1 finishes")
	require.True(t, snap.attemptInFlight)
	require.True(t, snap.hasWatch)

	pool.tok1.Finish()
	snap = stream.snapshot()
	require.Equal(t, verdictPending, snap.verdict, "tok1 normal finish must not end the in-flight attempt")
	require.False(t, snap.hasWatch)
	require.False(t, failureWatchDone(stream), "the shared failure source must stay open")
	select {
	case cause := <-failures:
		require.FailNowf(t, "normal token finish notified a failure", "cause = %v", cause)
	default:
	}

	pool.releaseSecond()
	awaitFlowValue(t, pool.secondBound, "replacement GotConn")
	snap = stream.snapshot()
	require.Equal(t, verdictPending, snap.verdict)
	require.True(t, snap.attemptInFlight)
	require.True(t, snap.hasWatch)

	pool.tok2.ReportFailure(errors.New("replacement connection lost"))
	cause := awaitFlowValue(t, failures, "replacement token failure")
	require.True(t, transport.IsConnectionFailure(cause), "cause = %T %v, want connection failure", cause, cause)

	pool.releaseReturn()
	awaitFlowValue(t, pool.returned, "RoundTrip return")
	awaitFlowValue(t, stream.respReady, "RoundTrip result delivery")
	snap = stream.snapshot()
	require.Equal(t, verdictFailed, snap.verdict)
	require.False(t, snap.attemptInFlight)
	require.NoError(t, stream.Close())
}
