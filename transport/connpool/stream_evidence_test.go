package connpool

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProtocolBindingsAreScopedByTokenAndLocalVerdict(t *testing.T) {
	t.Parallel()
	ev := &streamEvidence{}
	tok1 := NewConn(nil)
	tok2 := NewConn(nil)
	b1 := ev.BindProtocol(tok1)
	b2 := ev.BindProtocol(tok2)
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
