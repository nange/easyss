package http2

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/transport/internal/lifecycle"
)

type readStartedConn struct {
	net.Conn
	started chan struct{}
	once    sync.Once
}

func (c *readStartedConn) Read(p []byte) (int, error) {
	c.once.Do(func() { close(c.started) })
	return c.Conn.Read(p)
}

func TestTrackedConnForceCloseInterruptsIOAndIsInconclusive(t *testing.T) {
	h, tok := newHealthForTest()
	openStreamForTest(h, 1)

	client, server := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	started := make(chan struct{})
	c := &trackedConn{Conn: &readStartedConn{Conn: client, started: started}, health: h}

	readDone := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 1))
		readDone <- err
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "trackedConn.Read did not enter underlying read")
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- c.forceClose() }()

	select {
	case err := <-readDone:
		require.Error(t, err, "force close must wake the blocked read")
	case <-time.After(2 * time.Second):
		require.FailNow(t, "force close did not interrupt in-flight read")
	}
	select {
	case err := <-closeDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		require.FailNow(t, "force close did not finish after draining read")
	}

	require.NoError(t, tok.Failure(), "force close with pending evidence is Inconclusive, not Fault")
	require.True(t, tok.Ended(), "Inconclusive close still finishes connection subscriptions")
	h.mu.Lock()
	verdict := h.conn.Verdict()
	h.mu.Unlock()
	require.Equal(t, lifecycle.VerdictInconclusive, verdict)

	_, err := c.Read(make([]byte, 1))
	require.ErrorIs(t, err, net.ErrClosed, "new I/O must be rejected after close starts")
}

func TestTrackedConnExternalCloseFaultsAfterDrainingInflightRead(t *testing.T) {
	h, tok := newHealthForTest()
	openStreamForTest(h, 1)

	client, server := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	started := make(chan struct{})
	c := &trackedConn{Conn: &readStartedConn{Conn: client, started: started}, health: h}

	readDone := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 1))
		readDone <- err
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "trackedConn.Read did not enter underlying read")
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- c.Close() }()

	select {
	case err := <-readDone:
		require.Error(t, err)
	case <-time.After(2 * time.Second):
		require.FailNow(t, "external close did not interrupt in-flight read")
	}
	select {
	case err := <-closeDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		require.FailNow(t, "external close did not finish after draining read")
	}

	require.Error(t, tok.Failure(), "unexpected close while active evidence exists must be Fault")
	require.ErrorContains(t, tok.Failure(), "active streams")
}

// delayedErrorConn 忽略 deadline，直到放行才返回真实 I/O 错误。
type delayedErrorConn struct {
	net.Conn
	readStarted  chan struct{}
	deadlineSet  chan struct{}
	release      chan struct{}
	readOnce     sync.Once
	deadlineOnce sync.Once
}

func (c *delayedErrorConn) Read([]byte) (int, error) {
	c.readOnce.Do(func() { close(c.readStarted) })
	<-c.release
	return 0, io.ErrUnexpectedEOF
}

func (c *delayedErrorConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *delayedErrorConn) Close() error                { return nil }
func (c *delayedErrorConn) LocalAddr() net.Addr         { return nil }
func (c *delayedErrorConn) RemoteAddr() net.Addr        { return nil }

func (c *delayedErrorConn) SetDeadline(time.Time) error {
	c.deadlineOnce.Do(func() { close(c.deadlineSet) })
	return nil
}

func (c *delayedErrorConn) SetReadDeadline(time.Time) error  { return nil }
func (c *delayedErrorConn) SetWriteDeadline(time.Time) error { return nil }

func TestTrackedConnCloseWaitsForInflightRealErrorBeforeVerdict(t *testing.T) {
	h, tok := newHealthForTest()
	openStreamForTest(h, 1)

	conn := &delayedErrorConn{
		readStarted: make(chan struct{}),
		deadlineSet: make(chan struct{}),
		release:     make(chan struct{}),
	}
	c := &trackedConn{Conn: conn, health: h}

	readDone := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 1))
		readDone <- err
	}()
	select {
	case <-conn.readStarted:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "trackedConn.Read did not enter underlying read")
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- c.Close() }()
	select {
	case <-conn.deadlineSet:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "close did not wait behind in-flight read")
	}
	close(conn.release)

	select {
	case err := <-readDone:
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	case <-time.After(2 * time.Second):
		require.FailNow(t, "in-flight read did not return")
	}
	select {
	case err := <-closeDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		require.FailNow(t, "close did not finish after read returned")
	}

	require.Error(t, tok.Failure(), "a real in-flight error must survive local close interruption")
	require.Contains(t, tok.Failure().Error(), "active streams")
}

// blockingWriteConn 在放行后才把完整负载交给观察器，且不响应 deadline。
type blockingWriteConn struct {
	net.Conn
	writeStarted chan struct{}
	deadlineSet  chan struct{}
	release      chan struct{}
	writeOnce    sync.Once
	deadlineOnce sync.Once
}

func (c *blockingWriteConn) Write(p []byte) (int, error) {
	c.writeOnce.Do(func() { close(c.writeStarted) })
	<-c.release
	return len(p), nil
}

func (c *blockingWriteConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *blockingWriteConn) Close() error             { return nil }
func (c *blockingWriteConn) LocalAddr() net.Addr      { return nil }
func (c *blockingWriteConn) RemoteAddr() net.Addr     { return nil }

func (c *blockingWriteConn) SetDeadline(time.Time) error {
	c.deadlineOnce.Do(func() { close(c.deadlineSet) })
	return nil
}

func (c *blockingWriteConn) SetReadDeadline(time.Time) error  { return nil }
func (c *blockingWriteConn) SetWriteDeadline(time.Time) error { return nil }

func TestTrackedConnForceCloseDrainsInflightWriteBeforeSealingEvidence(t *testing.T) {
	h, tok := newHealthForTest()
	conn := &blockingWriteConn{
		writeStarted: make(chan struct{}),
		deadlineSet:  make(chan struct{}),
		release:      make(chan struct{}),
	}
	c := &trackedConn{Conn: conn, health: h}
	payload := append(append([]byte(nil), testH2Preface...),
		makeFrame(h2FrameHeaders, 0, 1, nil)...)

	writeDone := make(chan error, 1)
	go func() {
		_, err := c.Write(payload)
		writeDone <- err
	}()
	select {
	case <-conn.writeStarted:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "trackedConn.Write did not enter underlying write")
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- c.forceClose() }()
	select {
	case <-conn.deadlineSet:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "force close did not signal in-flight write")
	}
	close(conn.release)

	select {
	case err := <-writeDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		require.FailNow(t, "in-flight write did not finish")
	}
	select {
	case err := <-closeDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		require.FailNow(t, "force close did not finish after write")
	}

	// 写完成时 Close 还在等待 drain，健康状态必须仍是 Open；否则 FEED 观察会被拒绝。
	h.mu.Lock()
	verdict := h.conn.Verdict()
	pending := h.conn.PendingEvidence()
	h.mu.Unlock()
	require.Equal(t, lifecycle.VerdictInconclusive, verdict)
	require.Equal(t, 1, pending)
	require.NoError(t, tok.Failure())
}
