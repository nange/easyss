package shaper

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"

	easycrypto "github.com/nange/easyss/v3/crypto"
	"github.com/stretchr/testify/require"
)

// TestBatchShaperWritesRecordsInFlushOrder 守住记录必须按 flush 换出顺序写出：并发 flush
// 可能后换出却先抢到 writeMu，不按序号排序时后一段 DATA 先落盘，字节流被静默重排。
func TestBatchShaperWritesRecordsInFlushOrder(t *testing.T) {
	masterKey, err := easycrypto.DeriveMasterKey("batch-flush-order")
	require.NoError(t, err)
	sk, err := easycrypto.NewStreamKeys(masterKey, []byte("1234567890123456"), "/v3/tcp")
	require.NoError(t, err)

	var out bytes.Buffer
	sh := New(newTestWriter(t, sk, &out), Config{BatchWindowMS: 1})
	bs, ok := sh.(*batchShaper)
	require.True(t, ok, "New returned %T, want *batchShaper", sh)
	defer bs.Close() //nolint:errcheck

	second := make(chan error, 1)
	started := make(chan struct{})
	go func() {
		close(started)
		second <- bs.writeRecordInOrder(1, []byte("second"), false)
	}()
	<-started

	// 序号 1 已经提交，但序号 0 还没写：它必须阻塞，而不能抢先落盘。
	select {
	case err := <-second:
		require.Failf(t, "sequence 1 was written before sequence 0", "write error: %v", err)
	case <-time.After(20 * time.Millisecond):
	}

	{
		err := bs.writeRecordInOrder(0, []byte("first"), false)
		require.NoError(t, err, "write sequence 0")
	}
	{
		err := <-second
		require.NoError(t, err, "write sequence 1")
	}

	rr := newTestReader(t, sk, bytes.NewReader(out.Bytes()))
	var got []string
	for {
		data, err := rr.ReadRecord()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err, "read record")
		got = append(got, string(data))
	}
	{
		want := []string{"first", "second"}
		require.Equal(t, want, got, "record order = %v, want %v", got, want)
	}
}
