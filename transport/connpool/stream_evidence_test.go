package connpool

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestProtocolBindingsAreScopedByTokenAndLocalVerdict(t *testing.T) {
	t.Parallel()
	ev := &streamEvidence{}
	tok1 := NewConn(nil)
	tok2 := NewConn(nil)
	b1, ended := ev.BindProtocol(tok1, nil)
	require.False(t, ended)
	b2, ended := ev.BindProtocol(tok2, nil)
	require.False(t, ended)
	require.True(t, ev.protocolActive(tok1))
	require.True(t, ev.protocolActive(tok2))
	require.False(t, ev.protocolActive(nil))

	b1.End()
	require.False(t, ev.protocolActive(tok1))
	require.True(t, ev.protocolActive(tok2), "ending an old retry binding must not clear the current token")

	ev.markLocalEnded()
	require.False(t, ev.protocolActive(tok2), "a local conclusion excludes every protocol binding")
	b2.End()
	require.False(t, ev.protocolActive(tok2))
}

func TestLocalEndNotificationRunsOutsideStreamLock(t *testing.T) {
	ev := &streamEvidence{}
	s := &poolStream{evidence: ev}
	notified := make(chan struct{})
	outsideLock := false
	binding, ended := ev.BindProtocol(NewConn(nil), func() {
		if s.stateMu.TryLock() {
			s.stateMu.Unlock()
			outsideLock = true
		}
		close(notified)
	})
	require.NotNil(t, binding)
	require.False(t, ended)

	s.endLocally()
	select {
	case <-notified:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "local-end notification did not run outside stream state lock")
	}
	require.True(t, outsideLock)

	late, ended := ev.BindProtocol(NewConn(nil), func() {
		require.Fail(t, "an already locally ended evidence must not register a future callback")
	})
	require.NotNil(t, late)
	require.True(t, ended)
	require.False(t, ev.protocolActive(NewConn(nil)))
}
