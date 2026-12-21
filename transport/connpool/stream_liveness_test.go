package connpool

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func newLivenessTestStream(gen *slotTransport, conn *Conn, liveness func(context.Context, *slotTransport) (bool, bool)) *poolStream {
	s := &poolStream{slot: gen.slot, liveness: liveness}
	s.gen.Store(gen)
	if conn != nil {
		s.conn.Store(conn)
	}
	return s
}

// HEAD 走的是池的当前连接；只有本流绑定的身份仍是这一个且探测期间未变，才可采信结果。
func TestPoolStreamConnAliveRequiresStreamConnectionIdentity(t *testing.T) {
	slot := &transportSlot{}
	gen := &slotTransport{slot: slot}
	slot.gen.Store(gen)
	cur := NewConn(&countingConn{})
	old := NewConn(&countingConn{})
	gen.conn.Store(cur)

	calls := 0
	liveness := func(context.Context, *slotTransport) (bool, bool) {
		calls++
		return true, true
	}

	oldStream := newLivenessTestStream(gen, old, liveness)
	alive, ok := oldStream.ConnAlive(context.Background())
	require.False(t, alive)
	require.False(t, ok, "HEAD on the replacement connection must not describe the old stream's connection")
	require.Zero(t, calls, "must not probe another connection for a stream whose identity is not current")

	unbound := newLivenessTestStream(gen, nil, liveness)
	alive, ok = unbound.ConnAlive(context.Background())
	require.False(t, alive)
	require.False(t, ok)
	require.Zero(t, calls)

	current := newLivenessTestStream(gen, cur, liveness)
	alive, ok = current.ConnAlive(context.Background())
	require.True(t, alive)
	require.True(t, ok)
	require.Equal(t, 1, calls)
}

func TestPoolStreamConnAliveDropsResultWhenIdentityChangesDuringProbe(t *testing.T) {
	slot := &transportSlot{}
	gen := &slotTransport{slot: slot}
	slot.gen.Store(gen)
	cur := NewConn(&countingConn{})
	replacement := NewConn(&countingConn{})
	gen.conn.Store(cur)

	liveness := func(context.Context, *slotTransport) (bool, bool) {
		// 模拟同代重拨：HEAD 返回前，这一代的当前身份已被替代连接顶替。
		gen.conn.Store(replacement)
		return true, true
	}
	stream := newLivenessTestStream(gen, cur, liveness)
	alive, ok := stream.ConnAlive(context.Background())
	require.False(t, alive)
	require.False(t, ok, "a probe racing a redial must be reported as unknown, not attributed to either connection")
}

func TestPoolStreamConnAliveKeepsKnownFailureOnSameConnection(t *testing.T) {
	slot := &transportSlot{}
	gen := &slotTransport{slot: slot}
	slot.gen.Store(gen)
	cur := NewConn(&countingConn{})
	gen.conn.Store(cur)

	stream := newLivenessTestStream(gen, cur, func(context.Context, *slotTransport) (bool, bool) {
		return false, true
	})
	alive, ok := stream.ConnAlive(context.Background())
	require.False(t, alive)
	require.True(t, ok, "a failed HEAD on the stream's unchanged current connection stays a known failure")
}
