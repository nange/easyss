package connpool

import (
	"context"
	"testing"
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
	if lease != oldGen {
		t.Fatalf("acquired generation = %p, want %p", lease, oldGen)
	}
	slot.reverify.Store(true)

	tr := &poolTransport{liveness: func(_ context.Context, gen *slotTransport) (bool, bool) {
		if gen != oldGen {
			t.Errorf("liveness generation = %p, want %p", gen, oldGen)
		}
		if !slot.retireConnForRetry(oldGen) {
			t.Error("soft retire of the current generation failed")
		}
		return false, true
	}}
	tr.reverifySlot(context.Background(), slot)

	if got := conn.closes.Load(); got != 0 {
		t.Fatalf("retired connection closed %d times, want 0 while its lease is active", got)
	}
	if got := oldPool.closes.Load(); got != 0 {
		t.Fatalf("retired pool closed %d times, want 0 while its lease is active", got)
	}
	if slot.reverify.Load() {
		t.Fatal("the suspicion must be cleared after the discarded verdict")
	}

	slot.releaseLease(oldGen)
	waitFor(t, "soft-retired pool closed after its last lease", func() bool { return oldPool.closes.Load() == 1 })
	if got := conn.closes.Load(); got != 0 {
		t.Fatalf("retired connection closed %d times after the pool drained, want 0 hard closes", got)
	}
}

// 判活期间这一代被软退役：结果不能归因给旧连接，调用方必须按 unknown 处理。
func TestConnAliveDiscardsVerdictAfterSoftRetire(t *testing.T) {
	slot, conn, oldPool := newLivenessRetireSlot(t)
	oldGen := slot.generation()
	lease := slot.acquireGeneration()
	if lease != oldGen {
		t.Fatalf("acquired generation = %p, want %p", lease, oldGen)
	}
	defer slot.releaseLease(oldGen)

	stream := &poolStream{
		slot: slot,
		liveness: func(_ context.Context, gen *slotTransport) (bool, bool) {
			if gen != oldGen {
				t.Errorf("liveness generation = %p, want %p", gen, oldGen)
			}
			if !slot.retireConnForRetry(oldGen) {
				t.Error("soft retire of the current generation failed")
			}
			return false, true
		},
	}
	stream.gen.Store(oldGen)
	stream.conn.Store(oldGen.conn.Load())

	alive, ok := stream.ConnAlive(context.Background())
	if alive || ok {
		t.Fatalf("ConnAlive = (%v, %v), want unknown after the generation was retired", alive, ok)
	}
	if got := conn.closes.Load(); got != 0 {
		t.Fatalf("retired connection closed %d times, want 0", got)
	}
	if got := oldPool.closes.Load(); got != 0 {
		t.Fatalf("retired pool closed %d times before its lease ended, want 0", got)
	}
}

// ConnAlive 给出 known=false 后、调用 InvalidateConn 前另一条流软退役了这一代：
// 硬失效与换代必须在所有者的同一临界区里判断，不能误关仍受租约保护的旧连接。
func TestInvalidateConnAfterSoftRetireIsRejected(t *testing.T) {
	slot, conn, oldPool := newLivenessRetireSlot(t)
	oldGen := slot.generation()
	token := oldGen.conn.Load()
	lease := slot.acquireGeneration()
	if lease != oldGen {
		t.Fatalf("acquired generation = %p, want %p", lease, oldGen)
	}
	defer slot.releaseLease(oldGen)

	stream := &poolStream{
		slot:     slot,
		liveness: func(context.Context, *slotTransport) (bool, bool) { return false, true },
	}
	stream.gen.Store(oldGen)
	stream.conn.Store(token)
	if alive, ok := stream.ConnAlive(context.Background()); alive || !ok {
		t.Fatalf("ConnAlive = (%v, %v), want known dead on the current generation", alive, ok)
	}

	if !slot.retireConnForRetry(oldGen) {
		t.Fatal("soft retire of the current generation failed")
	}
	if stream.InvalidateConn() {
		t.Fatal("InvalidateConn = true for a soft-retired generation")
	}
	if slot.invalidateConnIf(oldGen, token, "race test") {
		t.Fatal("invalidateConnIf = true for a soft-retired generation")
	}
	if got := conn.closes.Load(); got != 0 {
		t.Fatalf("retired connection closed %d times, want 0", got)
	}
	if got := oldPool.closes.Load(); got != 0 {
		t.Fatalf("retired pool closed %d times before its lease ended, want 0", got)
	}
}
