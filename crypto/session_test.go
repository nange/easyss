package crypto

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/nange/easyss/v3/protocol"
	"github.com/stretchr/testify/require"
)

// silentReader 永不投递数据，用于模拟停滞的握手。
type silentReader struct{}

func (silentReader) Read([]byte) (int, error) { return 0, nil }

func TestReadFirstRecordWithTimeout_ReturnsErrHandshakeTimeout(t *testing.T) {
	masterKey, err := DeriveMasterKey("test-password")
	require.NoError(t, err)
	salt, err := GenerateSalt()
	require.NoError(t, err)

	sk, err := NewStreamKeys(masterKey, salt, "/v3/tcp")
	require.NoError(t, err)

	start := time.Now()
	_, err = sk.ReadFirstRecordWithTimeout(context.Background(), silentReader{}, 100*time.Millisecond)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrHandshakeTimeout,
		"expected error to wrap ErrHandshakeTimeout, got: %v", err)
	require.Less(t, time.Since(start), 2*time.Second, "handshake read should time out quickly")
}

func TestReadFirstRecordWithTimeout_ReturnsReaderError(t *testing.T) {
	masterKey, err := DeriveMasterKey("test-password")
	require.NoError(t, err)
	salt, err := GenerateSalt()
	require.NoError(t, err)

	sk, err := NewStreamKeys(masterKey, salt, "/v3/tcp")
	require.NoError(t, err)

	// 立即 EOF 属于读取失败，而非超时。
	_, err = sk.ReadFirstRecordWithTimeout(context.Background(), &eofReader{}, time.Second)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrHandshakeTimeout,
		"EOF should not be classified as a handshake timeout, got: %v", err)
}

type eofReader struct{}

func (eofReader) Read([]byte) (int, error) { return 0, io.EOF }

func TestStreamKeysRejectReuse(t *testing.T) {
	masterKey, err := DeriveMasterKey("test-password")
	require.NoError(t, err)
	salt, err := GenerateSalt()
	require.NoError(t, err)

	t.Run("bootstrap writer", func(t *testing.T) {
		sk, err := NewStreamKeys(masterKey, salt, "/v3/tcp")
		require.NoError(t, err)
		_, err = sk.BootstrapWriter(io.Discard)
		require.NoError(t, err)
		_, err = sk.BootstrapWriter(io.Discard)
		require.ErrorIs(t, err, ErrKeysConsumed)
	})

	t.Run("bootstrap reader", func(t *testing.T) {
		sk, err := NewStreamKeys(masterKey, salt, "/v3/tcp")
		require.NoError(t, err)
		_, err = sk.ReadFirstRecord(&eofReader{})
		require.Error(t, err)
		_, err = sk.ReadFirstRecord(&eofReader{})
		require.ErrorIs(t, err, ErrKeysConsumed)
	})

	t.Run("session direction", func(t *testing.T) {
		sk, err := NewStreamKeys(masterKey, salt, "/v3/tcp")
		require.NoError(t, err)
		_, err = sk.NewWriter(io.Discard, DirC2S, protocol.MethodAES256GCM)
		require.NoError(t, err)
		_, err = sk.NewWriter(io.Discard, DirC2S, protocol.MethodAES256GCM)
		require.ErrorIs(t, err, ErrKeysConsumed)
		_, err = sk.NewReader(&eofReader{}, DirC2S, protocol.MethodAES256GCM)
		require.NoError(t, err, "a reader and writer on the same direction do not share an encryption counter")
		_, err = sk.NewReader(&eofReader{}, DirC2S, protocol.MethodAES256GCM)
		require.ErrorIs(t, err, ErrKeysConsumed)

		_, err = sk.NewReader(&eofReader{}, DirS2C, protocol.MethodAES256GCM)
		require.NoError(t, err)
		_, err = sk.NewRecordReader(&eofReader{}, DirS2C, protocol.MethodAES256GCM)
		require.ErrorIs(t, err, ErrKeysConsumed)
	})
}

func TestStreamKeysInvalidMethodDoesNotConsumeRole(t *testing.T) {
	masterKey, err := DeriveMasterKey("test-password")
	require.NoError(t, err)
	salt, err := GenerateSalt()
	require.NoError(t, err)

	t.Run("writer", func(t *testing.T) {
		sk, err := NewStreamKeys(masterKey, salt, "/v3/tcp")
		require.NoError(t, err)
		_, err = sk.NewWriter(io.Discard, DirC2S, protocol.Method(0))
		require.Error(t, err)
		_, err = sk.NewWriter(io.Discard, DirC2S, protocol.MethodAES256GCM)
		require.NoError(t, err)
	})

	t.Run("reader", func(t *testing.T) {
		sk, err := NewStreamKeys(masterKey, salt, "/v3/tcp")
		require.NoError(t, err)
		_, err = sk.NewReader(&eofReader{}, DirC2S, protocol.Method(0))
		require.Error(t, err)
		_, err = sk.NewReader(&eofReader{}, DirC2S, protocol.MethodAES256GCM)
		require.NoError(t, err)
	})

	t.Run("record reader", func(t *testing.T) {
		sk, err := NewStreamKeys(masterKey, salt, "/v3/tcp")
		require.NoError(t, err)
		_, err = sk.NewRecordReader(&eofReader{}, DirS2C, protocol.Method(0))
		require.Error(t, err)
		_, err = sk.NewRecordReader(&eofReader{}, DirS2C, protocol.MethodAES256GCM)
		require.NoError(t, err)
	})
}
