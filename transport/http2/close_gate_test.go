package http2

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/transport/connpool"
)

type gateTestAddr string

func (a gateTestAddr) Network() string { return "test" }
func (a gateTestAddr) String() string  { return string(a) }

// gateScriptedConn 让测试精确控制底层 Read/Write/Close 的返回与阻塞，不依赖真实 socket。
type gateScriptedConn struct {
	readFn     func([]byte) (int, error)
	writeFn    func([]byte) (int, error)
	closeFn    func() error
	deadlineFn func(time.Time) error
	closes     atomic.Int32
	reads      atomic.Int32
	writes     atomic.Int32
}

func (c *gateScriptedConn) Read(p []byte) (int, error) {
	c.reads.Add(1)
	if c.readFn != nil {
		return c.readFn(p)
	}
	return 0, io.EOF
}

func (c *gateScriptedConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	if c.writeFn != nil {
		return c.writeFn(p)
	}
	return len(p), nil
}

func (c *gateScriptedConn) Close() error {
	c.closes.Add(1)
	if c.closeFn != nil {
		return c.closeFn()
	}
	return nil
}

func (c *gateScriptedConn) SetDeadline(t time.Time) error {
	if c.deadlineFn != nil {
		return c.deadlineFn(t)
	}
	return nil
}

func (c *gateScriptedConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *gateScriptedConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }
func (c *gateScriptedConn) LocalAddr() net.Addr                { return gateTestAddr("local") }
func (c *gateScriptedConn) RemoteAddr() net.Addr               { return gateTestAddr("remote") }

// gateBlockingConn 的阻塞读写只有在截止时间被设到当前/过去时才返回 deadline 错误，
// 以此模拟 Close 的可靠中断；未来或清除截止时间不影响阻塞。
type gateBlockingConn struct {
	entered  chan struct{}
	deadline chan struct{}
	once     sync.Once
	closes   atomic.Int32
	reads    atomic.Int32
	writes   atomic.Int32
}

func newGateBlockingConn() *gateBlockingConn {
	return &gateBlockingConn{entered: make(chan struct{}), deadline: make(chan struct{})}
}

func (c *gateBlockingConn) block() {
	c.once.Do(func() { close(c.entered) })
	<-c.deadline
}

func (c *gateBlockingConn) Read([]byte) (int, error) {
	c.reads.Add(1)
	c.block()
	return 0, os.ErrDeadlineExceeded
}

func (c *gateBlockingConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	c.block()
	return 0, os.ErrDeadlineExceeded
}

func (c *gateBlockingConn) Close() error {
	c.closes.Add(1)
	return nil
}

func (c *gateBlockingConn) SetDeadline(t time.Time) error {
	if !t.IsZero() && !t.After(time.Now()) {
		select {
		case <-c.deadline:
		default:
			close(c.deadline)
		}
	}
	return nil
}

func (c *gateBlockingConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *gateBlockingConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }
func (c *gateBlockingConn) LocalAddr() net.Addr                { return gateTestAddr("local") }
func (c *gateBlockingConn) RemoteAddr() net.Addr               { return gateTestAddr("remote") }

// gateCloseBlockingConn 把底层 Close 卡在通道上，用于验证并发 Close 等待与关闭期间新 I/O。
type gateCloseBlockingConn struct {
	entered  chan struct{}
	release  chan struct{}
	enterOne sync.Once
	closes   atomic.Int32
	reads    atomic.Int32
	writes   atomic.Int32
	err      error
}

func newGateCloseBlockingConn() *gateCloseBlockingConn {
	return &gateCloseBlockingConn{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		err:     errors.New("gate close result"),
	}
}

func (c *gateCloseBlockingConn) Close() error {
	c.closes.Add(1)
	c.enterOne.Do(func() { close(c.entered) })
	<-c.release
	return c.err
}

func (c *gateCloseBlockingConn) Read([]byte) (int, error) {
	c.reads.Add(1)
	return 0, os.ErrClosed
}

func (c *gateCloseBlockingConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	return 0, os.ErrClosed
}

func (c *gateCloseBlockingConn) SetDeadline(time.Time) error      { return nil }
func (c *gateCloseBlockingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *gateCloseBlockingConn) SetWriteDeadline(time.Time) error { return nil }
func (c *gateCloseBlockingConn) LocalAddr() net.Addr              { return gateTestAddr("local") }
func (c *gateCloseBlockingConn) RemoteAddr() net.Addr             { return gateTestAddr("remote") }

// newGateTestTracked 按生产顺序构造 trackedConn、令牌和健康器：令牌 closer 是完整构造的
// trackedConn，健康器也已能引用同一令牌。
func newGateTestTracked(conn net.Conn) (*trackedConn, *connpool.Conn) {
	tc := &trackedConn{Conn: conn}
	tok := connpool.NewConnOwned(tc)
	tc.tok = tok
	tc.health = newH2ConnHealth(tok)
	return tc, tok
}

func recvErr(t *testing.T, ch <-chan error, what string) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(2 * time.Second):
		require.FailNow(t, what)
		return nil
	}
}

// 底层已返回完整的 END_STREAM 字节但健康器尚未观察时，Close 必须等字节扫描完成，
// 由扫描结果把流排除出证据后再作正常裁决，不能被先到的关闭吞掉。
func TestTrackedConnCloseWaitsForPendingEndStreamBytes(t *testing.T) {
	t.Parallel()
	returned := make(chan struct{}, 1)
	deadlineSet := make(chan struct{}, 1)
	conn := &gateScriptedConn{
		readFn: func(p []byte) (int, error) {
			frame := makeFrame(h2FrameHeaders, h2FlagEndStream, 1, nil)
			n := copy(p, frame)
			returned <- struct{}{}
			return n, nil
		},
		deadlineFn: func(time.Time) error {
			select {
			case deadlineSet <- struct{}{}:
			default:
			}
			return nil
		},
	}
	tc, tok := newGateTestTracked(conn)
	openStreamForTest(tc.health, 1)
	require.Equal(t, 1, activeEvidenceForTest(tc.health))

	tc.health.mu.Lock()
	readErr := make(chan error, 1)
	go func() {
		_, err := tc.Read(make([]byte, 64))
		readErr <- err
	}()
	<-returned

	closeDone := make(chan error, 1)
	go func() { closeDone <- tc.Close() }()
	select {
	case <-deadlineSet:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "Close did not interrupt the in-flight read")
	}
	// Close 已发出中断并在等待扫描，健康器锁仍被测试持有；早退说明关闭没等观察。
	select {
	case err := <-closeDone:
		require.FailNowf(t, "Close returned before pending bytes were observed", "err = %v", err)
	default:
	}
	tc.health.mu.Unlock()

	require.NoError(t, recvErr(t, readErr, "read did not return"))
	require.NoError(t, recvErr(t, closeDone, "Close did not finish after bytes were observed"))
	require.NoError(t, tok.Failure(), "END_STREAM bytes returned before Close must end the stream normally")
	require.True(t, tok.Ended())
	require.EqualValues(t, 1, conn.closes.Load(), "underlying Close calls")
}

// 底层已返回真实错误而尚未观察时，Close 也必须等待错误归因并保留故障结论，
// 不能被随后形成的关闭终态 Finish 成正常结束。
func TestTrackedConnCloseKeepsAlreadyReturnedError(t *testing.T) {
	t.Parallel()
	returned := make(chan struct{}, 1)
	deadlineSet := make(chan struct{}, 1)
	conn := &gateScriptedConn{
		readFn: func([]byte) (int, error) {
			returned <- struct{}{}
			return 0, io.ErrUnexpectedEOF
		},
		deadlineFn: func(time.Time) error {
			select {
			case deadlineSet <- struct{}{}:
			default:
			}
			return nil
		},
	}
	tc, tok := newGateTestTracked(conn)
	openStreamForTest(tc.health, 1)
	ended := make(chan error, 1)
	tok.OnEnded(func(cause error) {
		select {
		case ended <- cause:
		default:
		}
	})

	tc.health.mu.Lock()
	readErr := make(chan error, 1)
	go func() {
		_, err := tc.Read(make([]byte, 64))
		readErr <- err
	}()
	<-returned

	closeDone := make(chan error, 1)
	go func() { closeDone <- tc.Close() }()
	select {
	case <-deadlineSet:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "Close did not interrupt the in-flight read")
	}
	select {
	case err := <-closeDone:
		require.FailNowf(t, "Close returned before the real error was observed", "err = %v", err)
	default:
	}
	tc.health.mu.Unlock()

	require.ErrorIs(t, recvErr(t, readErr, "read did not return"), io.ErrUnexpectedEOF)
	require.NoError(t, recvErr(t, closeDone, "Close did not finish after error classification"))
	require.ErrorContains(t, tok.Failure(), "active streams", "real error with active evidence must stay a failure")
	require.True(t, tok.Ended())
	require.Error(t, <-ended, "failure verdict must be delivered")
	require.EqualValues(t, 1, conn.closes.Load(), "underlying Close calls")
}

// Close 先到并打断阻塞读时，唤醒读得到的 deadline 错误只是本地打断，不能单独成为故障证据。
func TestTrackedConnCloseInducedDeadlineIsNotFailure(t *testing.T) {
	t.Parallel()
	conn := newGateBlockingConn()
	tc, tok := newGateTestTracked(conn)
	openStreamForTest(tc.health, 1)
	tc.health.observeRead(makeFrame(h2FrameHeaders, h2FlagEndStream, 1, nil))
	require.Zero(t, activeEvidenceForTest(tc.health))

	readErr := make(chan error, 1)
	go func() {
		_, err := tc.Read(make([]byte, 1))
		readErr <- err
	}()
	select {
	case <-conn.entered:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "read never blocked in the underlying connection")
	}
	closeDone := make(chan error, 1)
	go func() { closeDone <- tc.Close() }()
	require.NoError(t, recvErr(t, closeDone, "Close did not unblock and finish"))
	err := recvErr(t, readErr, "blocked read did not return after Close")
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, tok.Failure(), "close-induced deadline must not be recorded as connection failure")
	require.True(t, tok.Ended())
	require.EqualValues(t, 1, conn.closes.Load(), "underlying Close calls")
}

// Close 必须打断阻塞 Read 与阻塞 Write，等阻塞调用返回后再关闭底层，不能超时或提前返回。
func TestTrackedConnCloseUnblocksReadAndWriteAndWaits(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		io   func(*trackedConn) (int, error)
	}{
		{name: "read", io: func(tc *trackedConn) (int, error) { return tc.Read(make([]byte, 1)) }},
		{name: "write", io: func(tc *trackedConn) (int, error) { return tc.Write([]byte("payload")) }},
	}
	for _, tcCase := range cases {
		t.Run(tcCase.name, func(t *testing.T) {
			t.Parallel()
			conn := newGateBlockingConn()
			tc, tok := newGateTestTracked(conn)
			ioErr := make(chan error, 1)
			go func() {
				_, err := tcCase.io(tc)
				ioErr <- err
			}()
			select {
			case <-conn.entered:
			case <-time.After(2 * time.Second):
				require.FailNow(t, "I/O never blocked in the underlying connection")
			}

			closeDone := make(chan error, 1)
			go func() { closeDone <- tc.Close() }()
			require.NoError(t, recvErr(t, closeDone, "Close did not unblock and finish"))
			require.ErrorIs(t, recvErr(t, ioErr, "blocked I/O did not return after Close"), os.ErrDeadlineExceeded)
			require.True(t, tok.Ended())
			require.NoError(t, tok.Failure())
			require.EqualValues(t, 1, conn.closes.Load(), "underlying Close calls")
		})
	}
}

// 写循环会在 deadline 错误后重设未来截止时间并重试同一帧；Close 后的重试必须在闸门处
// 直接被拒绝，不能再次进入底层把这笔关闭拖到写字节超时。
func TestTrackedConnCloseRejectsWriteDeadlineResetRetry(t *testing.T) {
	t.Parallel()
	conn := newGateBlockingConn()
	tc, tok := newGateTestTracked(conn)
	frame := makeFrame(h2FrameHeaders, 0, 1, nil)
	firstErr := make(chan error, 1)
	retry := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		_ = conn.SetWriteDeadline(time.Now().Add(time.Hour))
		_, err := tc.Write(frame)
		firstErr <- err
		<-retry
		_ = conn.SetWriteDeadline(time.Now().Add(time.Hour))
		_, err = tc.Write(frame)
		result <- err
	}()
	select {
	case <-conn.entered:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "write never blocked in the underlying connection")
	}
	closeDone := make(chan error, 1)
	go func() { closeDone <- tc.Close() }()
	require.ErrorIs(t, recvErr(t, firstErr, "first write did not return after Close interrupt"), os.ErrDeadlineExceeded)
	require.NoError(t, recvErr(t, closeDone, "Close did not finish while write loop retried"))
	close(retry)
	require.ErrorIs(t, recvErr(t, result, "write loop did not stop after Close"), net.ErrClosed)
	require.EqualValues(t, 1, conn.writes.Load(), "close must reject retries before the underlying Write")
	require.True(t, tok.Ended())
}

// 并发与重复 Close（含 tok.Close）都必须等待同一次关闭完成并返回同一结果，底层只关一次。
func TestTrackedConnConcurrentCloseWaitsAndReturnsSameResult(t *testing.T) {
	t.Parallel()
	conn := newGateCloseBlockingConn()
	tc, tok := newGateTestTracked(conn)
	first := make(chan error, 1)
	go func() { first <- tc.Close() }()
	select {
	case <-conn.entered:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "underlying Close never started")
	}

	const callers = 6
	results := make(chan error, 2*callers)
	for range callers {
		go func() { results <- tc.Close() }()
		go func() { results <- tok.Close() }()
	}
	select {
	case err := <-results:
		require.FailNowf(t, "concurrent Close returned before the underlying close completed", "err = %v", err)
	default:
	}
	select {
	case err := <-first:
		require.FailNowf(t, "first Close returned before the underlying close completed", "err = %v", err)
	default:
	}
	close(conn.release)

	require.ErrorIs(t, recvErr(t, first, "first Close did not return"), conn.err)
	for range 2 * callers {
		require.ErrorIs(t, recvErr(t, results, "concurrent Close did not return"), conn.err)
	}
	require.EqualValues(t, 1, conn.closes.Load(), "underlying Close calls across concurrent/repeated Close")
	require.True(t, tok.Ended())
	require.NoError(t, tok.Failure())
}

// 关闭意图建立后、底层 Close 尚未返回期间，新 Read/Write 必须被闸门拒绝，不能进入底层
// 也不能产生第二条终态。
func TestTrackedConnNewIODuringCloseIsRejectedWithoutSecondVerdict(t *testing.T) {
	t.Parallel()
	conn := newGateCloseBlockingConn()
	tc, tok := newGateTestTracked(conn)
	closeDone := make(chan error, 1)
	go func() { closeDone <- tc.Close() }()
	select {
	case <-conn.entered:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "underlying Close never started")
	}

	require.ErrorIs(t, func() error { _, err := tc.Read(make([]byte, 1)); return err }(), net.ErrClosed)
	require.ErrorIs(t, func() error { _, err := tc.Write([]byte("x")); return err }(), net.ErrClosed)
	require.Zero(t, conn.reads.Load(), "new read must not reach the underlying connection")
	require.Zero(t, conn.writes.Load(), "new write must not reach the underlying connection")
	require.NoError(t, tok.Failure(), "terminal state must stay the closure's normal verdict")
	require.True(t, tok.Ended())

	close(conn.release)
	require.ErrorIs(t, recvErr(t, closeDone, "Close did not finish"), conn.err)
	require.NoError(t, tok.Failure())
	require.EqualValues(t, 1, conn.closes.Load(), "underlying Close calls")
}

// 连接关闭触发的终态通知里同步 Close 同一连接不能自等待；底层只关一次并返回同一结果。
func TestTrackedConnCallbackCloseDoesNotDeadlock(t *testing.T) {
	t.Parallel()
	conn := &gateScriptedConn{}
	tc, tok := newGateTestTracked(conn)
	openStreamForTest(tc.health, 1) // 关闭时的未完成流证据使终态是故障，从而触发通知
	callback := make(chan error, 1)
	tok.OnEnded(func(error) {
		callback <- tc.Close()
	})
	closeDone := make(chan error, 1)
	go func() { closeDone <- tc.Close() }()

	require.NoError(t, recvErr(t, closeDone, "Close deadlocked with its own observer callback"))
	require.NoError(t, recvErr(t, callback, "Close called from the terminal callback deadlocked"))
	require.Error(t, tok.Failure(), "active evidence at Close must still be a failure")
	require.EqualValues(t, 1, conn.closes.Load(), "underlying Close calls")
}

// 非关闭路径的读错误同步通知流观察者；回调里 Close 同一连接也不能死锁，并且故障结论在
// 读错误返回之前已经可见。
func TestTrackedConnReadErrorCallbackCloseDoesNotDeadlock(t *testing.T) {
	t.Parallel()
	conn := &gateScriptedConn{
		readFn: func([]byte) (int, error) { return 0, io.ErrUnexpectedEOF },
	}
	tc, tok := newGateTestTracked(conn)
	openStreamForTest(tc.health, 1)
	callback := make(chan error, 1)
	tok.OnEnded(func(error) {
		callback <- tc.Close()
	})
	readErr := make(chan error, 1)
	go func() {
		_, err := tc.Read(make([]byte, 1))
		readErr <- err
	}()
	require.ErrorIs(t, recvErr(t, readErr, "read error path deadlocked"), io.ErrUnexpectedEOF)
	require.NoError(t, recvErr(t, callback, "Close from the read-error callback deadlocked"))
	require.Error(t, tok.Failure())
	require.True(t, tok.Ended())
	require.EqualValues(t, 1, conn.closes.Load(), "underlying Close calls")
}

// 一条连接上的未决证据只推迟该连接的空闲关闭；同一 gate 内另一条连接的真实读错误仍要
// 立即形成故障并通知，不能被前者的等待状态掩盖。
func TestPendingEvidenceDoesNotHideAnotherTokenFailure(t *testing.T) {
	t.Parallel()
	gate := &dialGate{}
	conn1 := &gateScriptedConn{}
	tc1, tok1 := newGateTestTracked(conn1)
	tc1.gate = gate
	conn2 := &gateScriptedConn{
		readFn: func([]byte) (int, error) { return 0, io.ErrUnexpectedEOF },
	}
	tc2, tok2 := newGateTestTracked(conn2)
	tc2.gate = gate
	gate.conns = map[*trackedConn]struct{}{tc1: {}, tc2: {}}
	openStreamForTest(tc1.health, 1)
	openStreamForTest(tc2.health, 1)
	require.False(t, gate.idleCloseAllowed(), "both tokens carry pending evidence")

	failures := make(chan error, 1)
	tok2.OnEnded(func(cause error) {
		select {
		case failures <- cause:
		default:
		}
	})
	readErr := make(chan error, 1)
	go func() {
		_, err := tc2.Read(make([]byte, 1))
		readErr <- err
	}()
	require.ErrorIs(t, recvErr(t, readErr, "second token read did not return"), io.ErrUnexpectedEOF)
	require.ErrorContains(t, tok2.Failure(), "active streams", "second token real read error must be a failure")
	require.True(t, tok2.Ended())
	select {
	case cause := <-failures:
		require.Error(t, cause, "second token failure must notify its observer")
	default:
		require.FailNow(t, "second token failure notification was not delivered")
	}
	require.NoError(t, tok1.Failure(), "other token's pending evidence must not become a failure")
	require.False(t, tok1.Ended())
	require.Equal(t, 1, activeEvidenceForTest(tc1.health))
	require.False(t, gate.idleCloseAllowed(), "first token's pending evidence must still defer idle close")

	tc1.health.observeRead(makeFrame(h2FrameHeaders, h2FlagEndStream, 1, nil))
	require.Zero(t, activeEvidenceForTest(tc1.health))
	require.True(t, gate.idleCloseAllowed(), "idle close resumes once no connection carries unresolved evidence")
}

// 已写出但不完整的出站 HEADERS 半帧期间要推迟普通空闲关闭；帧写完整或被明确排除后
// 恢复，避免中途关闭把半帧当成连接故障。仅登记尚未写出字节的 reservation 不在线上。
func TestIdleCloseDeferredForUnfinishedOutboundHeaders(t *testing.T) {
	t.Parallel()
	h, _ := newHealthForTest()
	tc := &trackedConn{health: h}
	gate := &dialGate{conns: map[*trackedConn]struct{}{tc: {}}}
	binding := newH2StreamBinding(&testStreamEvidence{})
	h.reserveStreamEvidence(binding)
	require.True(t, gate.idleCloseAllowed(), "a reservation without bytes on the wire must not defer idle close")
	h.finishHeaderBinding(binding)
	require.True(t, gate.idleCloseAllowed(), "unwritten reservation cleared must release idle close")

	h.observeWrite(testH2Preface)
	frame := makeFrame(h2FrameHeaders, 0, 1, []byte("headers"))
	h.observeWrite(frame[:h2FrameHeaderSize-1])
	require.True(t, h.out.partialHeaders())
	require.False(t, gate.idleCloseAllowed(), "partially written outbound HEADERS must defer idle close")
	// 入站已先行结束的流不会成为活跃证据；补完整帧头后出站半帧状态解除。
	h.observeRead(makeFrame(h2FrameHeaders, h2FlagEndStream, 1, nil))
	require.True(t, h.out.partialHeaders())
	h.observeWrite(frame[h2FrameHeaderSize-1:])
	require.False(t, h.out.partialHeaders())
	require.Zero(t, activeEvidenceForTest(h))
	require.True(t, gate.idleCloseAllowed(), "completed outbound HEADERS must release idle close")
}
