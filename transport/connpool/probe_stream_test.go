package connpool

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// 探针流不进入槽位字节与 heavy 计数：它只走传输层测量路径，不污染槽位健康信号。
func TestProbeStreamSkipsSlotAccounting(t *testing.T) {
	slot := &transportSlot{}
	s := &poolStream{slot: slot, probe: true}

	s.trackRead(1000)
	s.trackWrite(500)

	require.False(t, slot.bytesRecv.Load() != 0 || slot.connBytes.Load() != 0 || slot.heavy.Load() != 0, "probe stream polluted slot: recv=%d conn=%d heavy=%d", slot.bytesRecv.Load(), slot.connBytes.Load(), slot.heavy.Load())
}

func TestRealStreamStillAccountsSlot(t *testing.T) {
	slot := &transportSlot{}
	s := &poolStream{slot: slot}

	s.trackRead(1000)
	s.trackWrite(500)

	{
		got := slot.bytesRecv.Load()
		require.Equal(t, int64(1000), got, "slot bytesRecv = %d, want 1000", got)
	}
	{
		got := slot.connBytes.Load()
		require.Equal(t, int64(1500), got, "slot connBytes = %d, want 1500", got)
	}
}
