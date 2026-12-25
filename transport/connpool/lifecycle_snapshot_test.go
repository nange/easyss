package connpool

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func streamLocalEnded(s *poolStream) bool {
	return s.snapshot().verdict == verdictLocalEnded
}

func streamAwaitingOwner(s *poolStream) bool {
	return s.snapshot().awaitingOwner
}

func bindProtocolForTest(t *testing.T, s *poolStream, tok *Conn) ProtocolBinding {
	t.Helper()
	if s.evidence == nil {
		s.evidence = &streamEvidence{}
	}
	binding := s.evidence.BindProtocol(tok)
	require.NotNil(t, binding)
	t.Cleanup(binding.End)
	return binding
}
