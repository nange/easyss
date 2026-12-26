package connpool

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestH2CutoverSealsEveryGenerationWithoutDroppingLiveSlots(t *testing.T) {
	gate := newBlockingPoolGate()
	t.Cleanup(gate.releaseAll)
	sch, f := newBlockingH2Scheduler(gate, false, false, 2, 1, 1)
	if pool, live := sch.grow(true); pool != sch.priority || live != 1 {
		require.FailNowf(t, "unexpected initial grow", "grow(true) = %v, %d", pool, live)
	}
	slot := sch.priority.slots[0]
	oldGen := slot.generation()
	oldPool := f.pool(0)
	require.True(t, slot.acquireLeaseLockedForTest(oldGen))

	pt := &poolTransport{sched: sch}
	require.True(t, pt.Cutover(), "Cutover must isolate selectable generations")
	nextGen := slot.generation()
	require.NotSame(t, oldGen, nextGen, "Cutover must install a successor generation")
	require.Equal(t, int32(1), sch.priority.liveCount.Load(), "Cutover must not shrink live capacity")
	require.Zero(t, oldPool.closes.Load(), "old generation must stay open while its lease is held")

	acquired := slot.acquireGeneration()
	require.Same(t, nextGen, acquired, "new streams must acquire the successor generation")
	slot.releaseLease(acquired)
	slot.releaseLease(oldGen)
	waitFor(t, "retired pool closed after cutover lease release", func() bool { return oldPool.closes.Load() == 1 })
}

func TestH3CutoverSealsAllSlotsWithoutChangingLiveRange(t *testing.T) {
	sch, f := newH3Fixture(t, 8)
	first := sch.slots[0]
	second := sch.slots[1]
	oldFirst := first.generation()
	oldSecond := second.generation()
	require.True(t, first.acquireLeaseLockedForTest(oldFirst))
	secondPool := f.pool(1)

	pt := &poolTransport{sched: sch}
	require.True(t, pt.Cutover())
	require.Equal(t, 1, sch.live, "Cutover must not change live slots")
	require.NotSame(t, oldFirst, first.generation())
	require.NotSame(t, oldSecond, second.generation())
	require.Zero(t, f.pool(0).closes.Load(), "leased old h3 generation must remain open")
	waitFor(t, "unleased old h3 slot closed", func() bool { return secondPool.closes.Load() == 1 })

	newFirst := first.acquireGeneration()
	require.Same(t, first.generation(), newFirst)
	require.NotSame(t, oldFirst, newFirst)
	first.releaseLease(newFirst)
	first.releaseLease(oldFirst)
	waitFor(t, "leased old h3 generation closed after lease release", func() bool { return f.pool(0).closes.Load() == 1 })
}

func (s *transportSlot) acquireLeaseLockedForTest(gen *slotTransport) bool {
	s.genMu.Lock()
	defer s.genMu.Unlock()
	return s.acquireLeaseLocked(gen)
}
