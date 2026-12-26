package http3

import (
	"testing"

	"github.com/nange/easyss/v3/transport/internal/lifecycle"
	"github.com/stretchr/testify/require"
)

func TestQuicCloseVerdictUsesInflightEvidence(t *testing.T) {
	t.Run("idle graceful close has no fault", func(t *testing.T) {
		p := &quicPool{}
		m := &managedQuicConn{pool: p}
		require.True(t, p.startCloseLocked(m, false))
		require.Equal(t, lifecycle.ConnClosing, m.lc.Phase())
		require.Zero(t, m.lc.PendingEvidence())
		require.True(t, p.markClosedLocked(m))
		require.Equal(t, lifecycle.VerdictNoFault, m.lc.Verdict())
	})

	t.Run("forced close with inflight requests is inconclusive", func(t *testing.T) {
		p := &quicPool{}
		m := &managedQuicConn{pool: p}
		m.inflight.Store(1)
		require.True(t, p.startCloseLocked(m, true))
		require.Equal(t, lifecycle.ConnClosing, m.lc.Phase())
		require.Equal(t, 1, m.lc.PendingEvidence())
		require.True(t, p.markClosedLocked(m))
		require.Equal(t, lifecycle.ConnClosed, m.lc.Phase())
		require.Equal(t, lifecycle.VerdictInconclusive, m.lc.Verdict())
	})

	t.Run("graceful close waits for inflight requests", func(t *testing.T) {
		p := &quicPool{}
		m := &managedQuicConn{pool: p}
		m.inflight.Store(1)
		require.False(t, p.startCloseLocked(m, false))
		require.Equal(t, lifecycle.ConnOpen, m.lc.Phase())
		require.Zero(t, m.lc.PendingEvidence())
	})
}
