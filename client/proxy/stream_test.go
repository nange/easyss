package proxy

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNewStreamHandlerRejectsNilOpener(t *testing.T) {
	t.Parallel()

	h, err := NewStreamHandler(StreamHandlerConfig{})
	require.Error(t, err)
	require.Nil(t, h)
}
