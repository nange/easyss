package http2

import (
	"runtime"
	"sync"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/transport/connpool"
)

// ownershipTestGen 复刻槽位代际的身份 CAS：只有仍是当前身份的令牌才会换代。
type ownershipTestGen struct {
	mu         sync.Mutex
	current    *connpool.Conn
	registered []*connpool.Conn
	retired    []*connpool.Conn
	advances   int
}

func (g *ownershipTestGen) RegisterConn(tok *connpool.Conn) *connpool.Conn {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.registered = append(g.registered, tok)
	g.current = tok
	return tok
}

func (g *ownershipTestGen) Retire(expect *connpool.Conn) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.retired = append(g.retired, expect)
	if g.current == expect {
		g.current = nil
		g.advances++
	}
}

func (g *ownershipTestGen) stats() (current *connpool.Conn, registered, retired int, advances int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.current, len(g.registered), len(g.retired), g.advances
}

// registerIfActive 必须在发布前构造好 trackedConn、令牌和健康器，令牌 closer 必须是
// trackedConn 而不是裸 uTLS 连接：tok.Close 要触发健康裁决、换代与 gate 移除。
func TestRegisterIfActivePublishesCompleteTrackedToken(t *testing.T) {
	t.Parallel()
	conn := &gateScriptedConn{}
	uconn := utls.UClient(conn, &utls.Config{ServerName: "example.com"}, utls.HelloChrome_Auto)
	gate := &dialGate{}
	gen := &ownershipTestGen{}
	tc, ok := gate.registerIfActive(gen, uconn)
	require.True(t, ok, "active gate rejected a fresh dial")
	require.NotNil(t, tc)
	require.NotNil(t, tc.tok, "trackedConn must be constructed with its token")
	require.NotNil(t, tc.health, "trackedConn must be constructed with its health observer")
	require.Same(t, tc.tok, tc.health.tok, "health and trackedConn must use the same token")
	current, registered, _, _ := gen.stats()
	require.Equal(t, 1, registered)
	require.Same(t, tc.tok, current, "the token must already be complete when published to the generation")
	gate.mu.Lock()
	_, tracked := gate.conns[tc]
	gate.mu.Unlock()
	require.True(t, tracked, "the trackedConn must be registered in the dial gate")

	failures := make(chan error, 1)
	tc.tok.OnEnded(func(cause error) {
		select {
		case failures <- cause:
		default:
		}
	})
	require.NoError(t, tc.tok.Close(), "tok.Close")
	require.EqualValues(t, 1, conn.closes.Load(), "underlying Close calls through tok.Close")
	require.True(t, tc.tok.Ended(), "tok.Close must form the connection terminal")
	require.NoError(t, tc.tok.Failure())
	current, _, retired, advances := gen.stats()
	require.Nil(t, current, "tok.Close must retire the current generation identity")
	require.Equal(t, 1, retired)
	require.Equal(t, 1, advances)
	gate.mu.Lock()
	_, tracked = gate.conns[tc]
	gate.mu.Unlock()
	require.False(t, tracked, "tok.Close must remove the connection from the dial gate")
	select {
	case cause := <-failures:
		require.NoError(t, cause, "idle complete connection must end normally")
	default:
		require.FailNow(t, "normal terminal was not delivered")
	}

	require.NoError(t, tc.tok.Close(), "repeated tok.Close")
	require.EqualValues(t, 1, conn.closes.Load(), "repeated Close must not close the underlying conn again")
	_, _, _, advances = gen.stats()
	require.Equal(t, 1, advances, "repeated Close must not retire the generation again")
}

// tok.Close 在仍有流证据时由健康器判故障并通知；非当前身份只关闭自己、不换代、
// 不动同代替代连接；gate 移除且底层恰好关一次。
func TestTokCloseUsesHealthVerdictAndKeepsReplacement(t *testing.T) {
	t.Parallel()
	gate := &dialGate{}
	gen := &ownershipTestGen{}

	conn1 := &gateScriptedConn{}
	tc1 := &trackedConn{Conn: conn1, g: gen, gate: gate}
	tok1 := connpool.NewConnOwned(tc1)
	tc1.tok = tok1
	tc1.health = newH2ConnHealth(tok1)

	conn2 := &gateScriptedConn{}
	tc2 := &trackedConn{Conn: conn2, g: gen, gate: gate}
	tok2 := connpool.NewConnOwned(tc2)
	tc2.tok = tok2
	tc2.health = newH2ConnHealth(tok2)

	gen.mu.Lock()
	gen.current = tok2
	gen.registered = append(gen.registered, tok1, tok2)
	gen.mu.Unlock()
	gate.conns = map[*trackedConn]struct{}{tc1: {}, tc2: {}}
	openStreamForTest(tc1.health, 1)
	require.Equal(t, 1, activeEvidenceForTest(tc1.health))

	failures := make(chan error, 1)
	tok1.OnEnded(func(cause error) {
		select {
		case failures <- cause:
		default:
		}
	})
	require.NoError(t, tok1.Close(), "tok1.Close")
	require.ErrorContains(t, tok1.Failure(), "active streams", "tok.Close must run the health verdict")
	require.True(t, tok1.Ended())
	select {
	case cause := <-failures:
		require.Error(t, cause, "failure terminal must be delivered")
	default:
		require.FailNow(t, "failure terminal was not delivered")
	}
	require.EqualValues(t, 1, conn1.closes.Load(), "underlying Close calls for old conn")
	require.Zero(t, conn2.closes.Load(), "replacement connection must stay open")
	current, _, retired, advances := gen.stats()
	require.Same(t, tok2, current, "stale identity close must not clear the replacement")
	require.Equal(t, 1, retired, "stale identity close must retry only the stale token")
	gen.mu.Lock()
	require.Same(t, tok1, gen.retired[0], "Retire must receive the closed token")
	gen.mu.Unlock()
	require.Zero(t, advances, "stale identity close must not advance the generation")
	require.False(t, tok2.Ended(), "replacement token must stay active")
	gate.mu.Lock()
	_, tracked1 := gate.conns[tc1]
	_, tracked2 := gate.conns[tc2]
	gate.mu.Unlock()
	require.False(t, tracked1, "closed old conn must be removed from the gate")
	require.True(t, tracked2, "replacement conn must stay registered in the gate")

	require.NoError(t, tok1.Close(), "repeated stale tok.Close")
	require.EqualValues(t, 1, conn1.closes.Load(), "repeated Close must not close the underlying conn again")

	require.NoError(t, tok2.Close(), "tok2.Close")
	require.NoError(t, tok2.Failure(), "tok2 has no pending evidence")
	require.True(t, tok2.Ended())
	require.EqualValues(t, 1, conn2.closes.Load(), "underlying Close calls for replacement conn")
	current, _, _, advances = gen.stats()
	require.Nil(t, current)
	require.Equal(t, 1, advances, "tok2.Close is the current identity and must advance exactly once")
	gate.mu.Lock()
	_, tracked2 = gate.conns[tc2]
	gate.mu.Unlock()
	require.False(t, tracked2, "tok2.Close must remove the conn from the gate")
}

// 槽位关闭/退役后 RegisterConn 拒绝发布迟到的令牌；未发布令牌不得进入 gate。
func TestRegisterIfActiveRejectedGenerationDoesNotPublish(t *testing.T) {
	t.Parallel()
	conn := &gateScriptedConn{}
	uconn := utls.UClient(conn, &utls.Config{ServerName: "example.com"}, utls.HelloChrome_Auto)
	gate := &dialGate{retired: true}
	gen := &ownershipTestGen{}
	_, ok := gate.registerIfActive(gen, uconn)
	require.False(t, ok)
	current, registered, retired, advances := gen.stats()
	require.Nil(t, current)
	require.Zero(t, registered)
	require.Zero(t, retired)
	require.Zero(t, advances)
	// gate 未接管未发布的连接，由拨号方关闭裸 uTLS 连接，底层恰好关一次。
	require.NoError(t, uconn.Close())
	require.EqualValues(t, 1, conn.closes.Load())
}

// 关闭过程中的同步通知里重入 tok.Close 也必须返回同一个已发布结果，不能等待自身。
func TestTokCloseFromTerminalCallbackReturnsPublishedResult(t *testing.T) {
	t.Parallel()
	conn := newGateCloseBlockingConn()
	_, tok := newGateTestTracked(conn)
	callback := make(chan error, 1)
	tok.OnEnded(func(error) {
		callback <- tok.Close()
	})
	closeDone := make(chan error, 1)
	go func() { closeDone <- tok.Close() }()
	select {
	case <-conn.entered:
		close(conn.release)
	case <-time.After(2 * time.Second):
		require.FailNow(t, "underlying Close never started")
	}
	require.ErrorIs(t, recvErr(t, closeDone, "tok.Close deadlocked"), conn.err)
	require.ErrorIs(t, recvErr(t, callback, "tok.Close from the terminal callback deadlocked"), conn.err)
	require.EqualValues(t, 1, conn.closes.Load(), "underlying Close calls")
}

func newHookGate() (*dialGate, chan struct{}, func()) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once, releaseOnce sync.Once
	return &dialGate{beforeClose: func() {
			once.Do(func() { close(entered) })
			<-release
		}},
		entered,
		func() { releaseOnce.Do(func() { close(release) }) }
}

// 普通 Close 先成为首个关闭者并卡在 closeHook 时，并发 forceClose 只能等待同一结果，
// 不能事后把 localClose 置真；释放后带活跃证据的普通关闭仍必须是故障终态。
func TestOrdinaryCloseWinsOverConcurrentForceClose(t *testing.T) {
	t.Parallel()
	gate, entered, release := newHookGate()
	t.Cleanup(release)
	conn := &gateScriptedConn{}
	tc, tok := newGateTestTracked(conn)
	tc.gate = gate
	gate.conns = map[*trackedConn]struct{}{tc: {}}
	openStreamForTest(tc.health, 1)

	ordinary := make(chan error, 1)
	go func() { ordinary <- tc.Close() }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "ordinary Close never entered closeHook")
	}
	force := make(chan error, 1)
	go func() { force <- tc.forceClose() }()
	// 给并发 forceClose 足够调度机会到达失败的等待路径；旧实现会在此窗口内置真
	// health.localClose，新实现只等待首个关闭者的结果。这里不是慢 peer 的固定延迟。
	deadline := time.Now().Add(50 * time.Millisecond)
	for time.Now().Before(deadline) {
		tc.health.mu.Lock()
		localClosed := tc.health.localClose
		tc.health.mu.Unlock()
		if localClosed {
			break
		}
		runtime.Gosched()
	}
	release()

	require.NoError(t, recvErr(t, ordinary, "ordinary Close did not return"))
	require.NoError(t, recvErr(t, force, "concurrent forceClose did not return"))
	require.ErrorContains(t, tok.Failure(), "active streams",
		"forceClose losing the close race must not turn an already-started ordinary failure verdict local")
	require.True(t, tok.Ended())
	require.EqualValues(t, 1, conn.closes.Load(), "underlying Close calls")
}

// forceClose 先赢得首个关闭者时，其本地强制原因生效：并发普通 Close 只等待同一结果，
// 终态为本地正常结束而不是故障。
func TestForceCloseWinsOverConcurrentOrdinaryClose(t *testing.T) {
	t.Parallel()
	gate, entered, release := newHookGate()
	t.Cleanup(release)
	conn := &gateScriptedConn{}
	tc, tok := newGateTestTracked(conn)
	tc.gate = gate
	gate.conns = map[*trackedConn]struct{}{tc: {}}
	openStreamForTest(tc.health, 1)

	force := make(chan error, 1)
	go func() { force <- tc.forceClose() }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "forceClose winner never entered closeHook")
	}
	ordinary := make(chan error, 1)
	go func() { ordinary <- tc.Close() }()
	release()

	require.NoError(t, recvErr(t, force, "forceClose winner did not return"))
	require.NoError(t, recvErr(t, ordinary, "concurrent ordinary Close did not return"))
	require.NoError(t, tok.Failure(), "forceClose winning the close race must keep its explicit local verdict")
	require.True(t, tok.Ended())
	require.EqualValues(t, 1, conn.closes.Load(), "underlying Close calls")
}
