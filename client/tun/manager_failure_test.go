package tun

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestManagerReportsEngineFailureToRegisteredHandler(t *testing.T) {
	t.Parallel()

	m := newTestManager()
	got := make(chan error, 1)
	m.SetEngineFailureHandler(func(gotMgr *Manager, err error) {
		require.Same(t, m, gotMgr)
		got <- err
	})

	cause := errors.New("read: bad file descriptor")
	m.reportEngineFailure(cause)
	require.ErrorIs(t, <-got, cause)
}
