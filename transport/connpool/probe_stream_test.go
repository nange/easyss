package connpool

import "testing"

// 探针流不进入槽位字节与 heavy 计数：它只走传输层测量路径，不污染槽位健康信号。
func TestProbeStreamSkipsSlotAccounting(t *testing.T) {
	slot := &transportSlot{}
	s := &poolStream{slot: slot, probe: true}

	s.trackRead(1000)
	s.trackWrite(500)

	if slot.bytesRecv.Load() != 0 || slot.connBytes.Load() != 0 || slot.heavy.Load() != 0 {
		t.Fatalf("probe stream polluted slot: recv=%d conn=%d heavy=%d",
			slot.bytesRecv.Load(), slot.connBytes.Load(), slot.heavy.Load())
	}
}

func TestRealStreamStillAccountsSlot(t *testing.T) {
	slot := &transportSlot{}
	s := &poolStream{slot: slot}

	s.trackRead(1000)
	s.trackWrite(500)

	if got := slot.bytesRecv.Load(); got != 1000 {
		t.Fatalf("slot bytesRecv = %d, want 1000", got)
	}
	if got := slot.connBytes.Load(); got != 1500 {
		t.Fatalf("slot connBytes = %d, want 1500", got)
	}
}
