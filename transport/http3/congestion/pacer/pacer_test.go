package pacer

import (
	"testing"
	"time"

	quiccongestion "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
	"github.com/stretchr/testify/require"
)

func TestPacerBudgetAndSend(t *testing.T) {
	t.Parallel()

	now := monotime.Now()
	p := New(func() quiccongestion.ByteCount { return 100_000 })
	initial := p.Budget(now)
	require.Positive(t, initial)

	p.SetMaxDatagramSize(1350)
	for range 12 {
		p.SentPacket(now, 1350)
	}
	require.Less(t, p.Budget(now), initial)
	require.Positive(t, p.TimeUntilSend())
	require.Greater(t, p.Budget(now.Add(2*time.Second)), p.Budget(now))
}

func TestPacerBudgetNeverNegative(t *testing.T) {
	t.Parallel()

	now := monotime.Now()
	p := New(func() quiccongestion.ByteCount { return 100_000 })
	p.lastSentTime = now
	p.budgetAtLastSent = -1
	require.Zero(t, p.Budget(now))
}

func TestPacerBudgetSaturatesAfterLongIdle(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		bw   quiccongestion.ByteCount
		idle time.Duration
	}{
		{"30mbps one hour", 3_750_000, time.Hour},
		{"10gbps ten seconds", 1_250_000_000, 10 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := monotime.Now()
			p := New(func() quiccongestion.ByteCount { return tc.bw })
			p.lastSentTime = now.Add(-tc.idle)
			require.Equal(t, p.maxBurstSize(), p.Budget(now))
		})
	}
}
