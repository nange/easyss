package connpool

import (
	"context"
	"testing"

	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newLivenessRetireSlot(t *testing.T) (*transportSlot, *countingConn, *ownerPool) {
	t.Helper()
	slot := &transportSlot{}
	first := &ownerPool{}
	first.alive.Store(true)
	second := &ownerPool{}
	second.alive.Store(true)
	next := 0
	slot.newGen = func() *slotTransport {
		p := first
		if next > 0 {
			p = second
		}
		next++
		return &slotTransport{slot: slot, pool: p}
	}
	slot.gen.Store(slot.newGen())
	conn := &countingConn{}
	attachConn(slot, conn)
	return slot, conn, first
}

// 挂起复核返回死亡结论前，另一条流已经把这一代软退役。旧代仍在租约保护下，
// 复核只能丢弃结论，不能按连接身份硬关它。
func TestReverifySlotDiscardsVerdictAfterSoftRetire(t *testing.T) {
	slot, conn, oldPool := newLivenessRetireSlot(t)
	oldGen := slot.generation()
	lease := slot.acquireGeneration()
	require.Same(t, oldGen, lease, "acquired generation = %p, want %p", lease, oldGen)
	slot.reverify.Store(true)

	tr := &poolTransport{liveness: func(_ context.Context, gen *slotTransport) (bool, bool) {
		assert.Same(t, oldGen, gen, "liveness generation = %p, want %p", gen, oldGen)
		assert.True(t, slot.retireConnForRetry(oldGen), "soft retire of the current generation failed")
		return false, true
	}}
	tr.reverifySlot(context.Background(), slot)

	{
		got := conn.closes.Load()
		require.Zero(t, got, "retired connection closed %d times, want 0 while its lease is active", got)
	}
	{
		got := oldPool.closes.Load()
		require.Zero(t, got, "retired pool closed %d times, want 0 while its lease is active", got)
	}
	require.False(t, slot.reverify.Load(), "the suspicion must be cleared after the discarded verdict")

	slot.releaseLease(oldGen)
	waitFor(t, "soft-retired pool closed after its last lease", func() bool { return oldPool.closes.Load() == 1 })
	{
		got := conn.closes.Load()
		require.Zero(t, got, "retired connection closed %d times after the pool drained, want 0 hard closes", got)
	}
}

// 判活期间这一代被软退役：结果不能归因给旧连接，调用方必须按 unknown 处理。
func TestConnAliveDiscardsVerdictAfterSoftRetire(t *testing.T) {
	slot, conn, oldPool := newLivenessRetireSlot(t)
	oldGen := slot.generation()
	lease := slot.acquireGeneration()
	require.Same(t, oldGen, lease, "acquired generation = %p, want %p", lease, oldGen)
	defer slot.releaseLease(oldGen)

	stream := &poolStream{
		slot: slot,
		liveness: func(_ context.Context, gen *slotTransport) (bool, bool) {
			assert.Same(t, oldGen, gen, "liveness generation = %p, want %p", gen, oldGen)
			assert.True(t, slot.retireConnForRetry(oldGen), "soft retire of the current generation failed")
			return false, true
		},
	}
	stream.gen.Store(oldGen)
	stream.conn.Store(oldGen.conn.Load())

	alive, ok := stream.ConnAlive(context.Background())
	require.False(t, alive || ok, "ConnAlive = (%v, %v), want unknown after the generation was retired", alive, ok)
	{
		got := conn.closes.Load()
		require.Zero(t, got, "retired connection closed %d times, want 0", got)
	}
	{
		got := oldPool.closes.Load()
		require.Zero(t, got, "retired pool closed %d times before its lease ended, want 0", got)
	}
}

// ConnAlive 给出 known=false 后、调用 InvalidateConn 前另一条流软退役了这一代：
// 硬失效与换代必须在所有者的同一临界区里判断，不能误关仍受租约保护的旧连接；
// 但这一代已经由别人处理过，Abort 必须返回 handled=true，避免调用方再做全局回收。
func TestInvalidateConnAfterSoftRetireIsHandledWithoutClosing(t *testing.T) {
	slot, conn, oldPool := newLivenessRetireSlot(t)
	oldGen := slot.generation()
	token := oldGen.conn.Load()
	lease := slot.acquireGeneration()
	require.Same(t, oldGen, lease, "acquired generation = %p, want %p", lease, oldGen)
	defer slot.releaseLease(oldGen)

	stream := &poolStream{
		slot:     slot,
		liveness: func(context.Context, *slotTransport) (bool, bool) { return false, true },
	}
	stream.gen.Store(oldGen)
	stream.conn.Store(token)
	{
		alive, ok := stream.ConnAlive(context.Background())
		require.False(t, alive || !ok, "ConnAlive = (%v, %v), want known dead on the current generation", alive, ok)
	}

	require.True(t, slot.retireConnForRetry(oldGen), "soft retire of the current generation failed")
	require.True(t, stream.Abort(transport.AbortDead), "Abort = false for a soft-retired generation, want handled")
	require.False(t, slot.invalidateConnIf(oldGen, token, "race test"), "invalidateConnIf = true for a soft-retired generation")
	{
		got := conn.closes.Load()
		require.Zero(t, got, "retired connection closed %d times, want 0", got)
	}
	{
		got := oldPool.closes.Load()
		require.Zero(t, got, "retired pool closed %d times before its lease ended, want 0", got)
	}
}

// 同代多连接：A 失效当前连接并推进换代后，B 持有的同代旧连接再 Abort(AbortDead) 也必须
// 返回已处理（不重复硬关），且旧连接继续受租约保护，最后一个租约释放后由旧池统一关闭。
func TestInvalidateConnSameGenerationOldConnectionIsHandled(t *testing.T) {
	slot := &transportSlot{}
	first := &ownerPool{}
	first.alive.Store(true)
	second := &ownerPool{}
	second.alive.Store(true)
	next := 0
	slot.newGen = func() *slotTransport {
		p := first
		if next > 0 {
			p = second
		}
		next++
		return &slotTransport{slot: slot, pool: p}
	}
	slot.gen.Store(slot.newGen())
	gen := slot.generation()
	conn1 := &countingConn{}
	conn2 := &countingConn{}
	tok1 := gen.RegisterConn(NewConn(conn1))
	tok2 := gen.RegisterConn(NewConn(conn2))
	require.Same(t, gen, slot.generation())
	require.Same(t, gen, slot.acquireGeneration())

	streamA := &poolStream{slot: slot}
	streamA.gen.Store(gen)
	streamA.conn.Store(tok2)
	streamB := &poolStream{slot: slot}
	streamB.gen.Store(gen)
	streamB.conn.Store(tok1)

	require.True(t, streamA.Abort(transport.AbortDead), "first invalidation = false, want handled")
	require.NotSame(t, gen, slot.generation(), "invalidating the current connection must install a successor generation")
	require.Equal(t, int32(1), conn2.closes.Load(), "current connection closes")
	require.True(t, streamB.Abort(transport.AbortDead), "old-generation connection Abort = false, want handled")
	require.Zero(t, conn1.closes.Load(), "old-generation connection must not be hard-closed while its lease is active")
	require.Zero(t, first.closes.Load(), "old pool must stay open while its lease is active")

	slot.releaseLease(gen)
	waitFor(t, "old pool closed after its last lease", func() bool { return first.closes.Load() == 1 })
	require.Zero(t, conn1.closes.Load(), "old pool owns the remaining old connection and closes it on pool close")
}
