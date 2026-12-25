package crypto

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/nange/easyss/v3/protocol"
	"github.com/nange/easyss/v3/stats"
	"github.com/stretchr/testify/require"
)

type writeResultWriter struct {
	full  bool
	n     int
	err   error
	calls int
	buf   []byte
}

func (w *writeResultWriter) Write(p []byte) (int, error) {
	w.calls++
	w.buf = append(w.buf, p...)
	if w.full {
		return len(p), nil
	}
	return w.n, w.err
}

var testRecordKey = bytes.Repeat([]byte{0x5a}, 32)

var testRecordNoncePrefix = [4]byte{0x42}

var testRecordAAD = []byte("record-write-progress")

func newAESTestRecordWriter(t *testing.T, w io.Writer) *RecordWriter {
	t.Helper()
	enc, err := NewAES256GCM(testRecordKey)
	require.NoError(t, err, "new AES-256-GCM encryptor")
	return NewRecordWriter(w, enc, NewCounterNonce(testRecordNoncePrefix), testRecordAAD)
}

func TestRecordWriterWriteProgressContract(t *testing.T) {
	plaintext := []byte("record write progress")
	total := protocol.MaxCipherLenSize + len(plaintext) + 16
	cause := errors.New("underlying write failed")

	for _, tc := range []struct {
		name        string
		result      writeResultWriter
		wantStatus  RecordWriteStatus
		wantWritten int // -1 表示应等于整条记录长度
		wantZero    bool
		wantIs      []error
		wantNotIs   []error
		wantSuccess bool
	}{
		{
			name:        "complete write succeeds",
			result:      writeResultWriter{full: true},
			wantSuccess: true,
		},
		{
			name:        "partial write with error",
			result:      writeResultWriter{n: 7, err: cause},
			wantStatus:  RecordWritePartial,
			wantWritten: 7,
			wantIs:      []error{cause},
			wantNotIs:   []error{io.ErrShortWrite, io.ErrClosedPipe},
		},
		{
			name:        "partial write with closed pipe sentinel",
			result:      writeResultWriter{n: 7, err: io.ErrClosedPipe},
			wantStatus:  RecordWritePartial,
			wantWritten: 7,
			wantIs:      []error{io.ErrClosedPipe},
			wantNotIs:   []error{io.ErrShortWrite},
		},
		{
			name:        "short write error with n>0 is untrusted",
			result:      writeResultWriter{n: 7, err: io.ErrShortWrite},
			wantStatus:  RecordWriteInvalid,
			wantWritten: 7,
			wantIs:      []error{io.ErrShortWrite},
			wantNotIs:   []error{io.ErrClosedPipe},
		},
		{
			name:        "short write error with n==0 is not confirmed zero",
			result:      writeResultWriter{n: 0, err: io.ErrShortWrite},
			wantStatus:  RecordWriteInvalid,
			wantWritten: 0,
			wantIs:      []error{io.ErrShortWrite},
			wantNotIs:   []error{io.ErrClosedPipe},
		},
		{
			name:        "short write error with full count is untrusted",
			result:      writeResultWriter{n: total, err: io.ErrShortWrite},
			wantStatus:  RecordWriteInvalid,
			wantWritten: -1,
			wantIs:      []error{io.ErrShortWrite},
			wantNotIs:   []error{io.ErrClosedPipe},
		},
		{
			name:        "zero bytes with error",
			result:      writeResultWriter{n: 0, err: cause},
			wantStatus:  RecordWriteNone,
			wantWritten: 0,
			wantZero:    true,
			wantIs:      []error{cause},
			wantNotIs:   []error{io.ErrShortWrite},
		},
		{
			name:        "zero bytes with closed pipe",
			result:      writeResultWriter{n: 0, err: io.ErrClosedPipe},
			wantStatus:  RecordWriteNone,
			wantWritten: 0,
			wantZero:    true,
			wantIs:      []error{io.ErrClosedPipe},
			wantNotIs:   []error{io.ErrShortWrite},
		},
		{
			name:        "short write with nil error and n>0",
			result:      writeResultWriter{n: 7},
			wantStatus:  RecordWriteInvalid,
			wantWritten: 7,
			wantIs:      []error{io.ErrShortWrite},
			wantNotIs:   []error{io.ErrClosedPipe},
		},
		{
			name:        "short write with nil error and n==0",
			result:      writeResultWriter{n: 0},
			wantStatus:  RecordWriteInvalid,
			wantWritten: 0,
			wantIs:      []error{io.ErrShortWrite},
			wantNotIs:   []error{io.ErrClosedPipe},
		},
		{
			name:        "count above buffer with nil error",
			result:      writeResultWriter{n: total + 1},
			wantStatus:  RecordWriteInvalid,
			wantWritten: -1,
			wantIs:      []error{io.ErrShortWrite},
			wantNotIs:   []error{io.ErrClosedPipe},
		},
		{
			name:        "count above buffer with error",
			result:      writeResultWriter{n: total + 1, err: cause},
			wantStatus:  RecordWriteInvalid,
			wantWritten: -1,
			wantIs:      []error{io.ErrShortWrite, cause},
			wantNotIs:   []error{io.ErrClosedPipe},
		},
		{
			name:        "negative count with nil error",
			result:      writeResultWriter{n: -1},
			wantStatus:  RecordWriteInvalid,
			wantWritten: 0,
			wantIs:      []error{io.ErrShortWrite},
			wantNotIs:   []error{io.ErrClosedPipe},
		},
		{
			name:        "negative count with error",
			result:      writeResultWriter{n: -1, err: cause},
			wantStatus:  RecordWriteInvalid,
			wantWritten: 0,
			wantIs:      []error{io.ErrShortWrite, cause},
			wantNotIs:   []error{io.ErrClosedPipe},
		},
		{
			name:        "negative count with closed pipe",
			result:      writeResultWriter{n: -1, err: io.ErrClosedPipe},
			wantStatus:  RecordWriteInvalid,
			wantWritten: 0,
			wantIs:      []error{io.ErrShortWrite, io.ErrClosedPipe},
		},
		{
			name:        "full count with error",
			result:      writeResultWriter{n: total, err: cause},
			wantStatus:  RecordWriteFull,
			wantWritten: -1,
			wantIs:      []error{cause},
			wantNotIs:   []error{io.ErrShortWrite, io.ErrClosedPipe},
		},
		{
			name:        "full count with closed pipe sentinel",
			result:      writeResultWriter{n: total, err: io.ErrClosedPipe},
			wantStatus:  RecordWriteFull,
			wantWritten: -1,
			wantIs:      []error{io.ErrClosedPipe},
			wantNotIs:   []error{io.ErrShortWrite},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := tc.result
			rw := newAESTestRecordWriter(t, &w)
			before := stats.Collect()
			err := rw.WriteRecord(plaintext)
			after := stats.Collect()

			require.Equal(t, 1, w.calls, "underlying Write calls = %d, want 1", w.calls)
			if tc.wantSuccess {
				require.NoError(t, err, "complete write must return nil error")
				require.Len(t, w.buf, total, "written record bytes = %d, want %d", len(w.buf), total)
				require.Equal(t, before.BytesSent+int64(total), after.BytesSent, "BytesSent delta = %d, want %d", after.BytesSent-before.BytesSent, total)
				require.Equal(t, before.RecordsWritten+1, after.RecordsWritten, "RecordsWritten delta = %d, want 1", after.RecordsWritten-before.RecordsWritten)

				decEnc, decErr := NewAES256GCM(testRecordKey)
				require.NoError(t, decErr, "new AES-256-GCM decryptor")
				rr := NewRecordReader(bytes.NewReader(w.buf), decEnc, NewCounterNonce(testRecordNoncePrefix), testRecordAAD)
				decrypted, readErr := rr.ReadRecord()
				require.NoError(t, readErr, "record written under the new path must still decrypt")
				require.Equal(t, plaintext, decrypted, "decrypted plaintext mismatch")
				return
			}

			require.Error(t, err, "incomplete write must return a non-nil error")
			var recErr *RecordWriteError
			require.ErrorAs(t, err, &recErr, "error = %v, want *RecordWriteError", err)
			require.Equal(t, tc.wantStatus, recErr.Status, "record write status = %v, want %v", recErr.Status, tc.wantStatus)
			require.Equal(t, total, recErr.Total, "record write total = %d, want %d", recErr.Total, total)
			if tc.wantWritten < 0 {
				require.Equal(t, total, recErr.Written, "record bytes written = %d, want clamped total %d", recErr.Written, total)
			} else {
				require.Equal(t, tc.wantWritten, recErr.Written, "record bytes written = %d, want %d", recErr.Written, tc.wantWritten)
			}
			require.Equal(t, tc.wantZero, recErr.ConfirmedZero(), "ConfirmedZero() = %v, want %v", recErr.ConfirmedZero(), tc.wantZero)
			for _, target := range tc.wantIs {
				require.ErrorIs(t, err, target, "error = %v, want %v in chain", err, target)
			}
			for _, target := range tc.wantNotIs {
				require.NotErrorIs(t, err, target, "error = %v, must not match %v", err, target)
			}
			require.Equal(t, before.BytesSent, after.BytesSent, "failed write must not increase BytesSent (delta %d)", after.BytesSent-before.BytesSent)
			require.Equal(t, before.RecordsWritten, after.RecordsWritten, "failed write must not increase RecordsWritten (delta %d)", after.RecordsWritten-before.RecordsWritten)
		})
	}
}

type failingEncryptor struct {
	Encryptor
	err error
}

func (f failingEncryptor) EncryptInto(dst, plaintext, aad, nonce []byte) ([]byte, error) {
	return nil, f.err
}

// 写前校验/加密失败发生在调用底层 Write 之前：必须是 0 字节、非可重试的写前失败，
// 不能被误报为部分写出，也不能增加成功统计。
func TestRecordWriterWriteBeforeUnderlyingWriteIsNotPartial(t *testing.T) {
	plaintext := []byte("pre-write failure")

	t.Run("plaintext exceeds max", func(t *testing.T) {
		w := &writeResultWriter{full: true}
		rw := newAESTestRecordWriter(t, w)
		before := stats.Collect()
		err := rw.WriteRecord(make([]byte, protocol.MaxWriteRecordPlaintext+1))
		after := stats.Collect()

		require.Error(t, err, "oversized plaintext must be rejected")
		var recErr *RecordWriteError
		require.ErrorAs(t, err, &recErr, "error = %v, want *RecordWriteError", err)
		require.Equal(t, RecordWriteNotAttempted, recErr.Status, "record write status = %v, want not attempted", recErr.Status)
		require.Zero(t, recErr.Written, "written bytes = %d, want 0", recErr.Written)
		require.Zero(t, recErr.Total, "total bytes = %d, want 0", recErr.Total)
		require.False(t, recErr.ConfirmedZero(), "a pre-write failure must not be treated as a retryable zero-progress write")
		require.Zero(t, w.calls, "underlying Write calls = %d, want 0", w.calls)
		require.Equal(t, before.BytesSent, after.BytesSent, "rejected plaintext must not increase BytesSent")
		require.Equal(t, before.RecordsWritten, after.RecordsWritten, "rejected plaintext must not increase RecordsWritten")
	})

	t.Run("encryption fails before write", func(t *testing.T) {
		encErr := errors.New("encrypt failed")
		base, err := NewAES256GCM(testRecordKey)
		require.NoError(t, err, "new AES-256-GCM encryptor")
		w := &writeResultWriter{full: true}
		rw := NewRecordWriter(w, failingEncryptor{Encryptor: base, err: encErr}, NewCounterNonce(testRecordNoncePrefix), testRecordAAD)
		before := stats.Collect()
		err = rw.WriteRecord(plaintext)
		after := stats.Collect()

		require.Error(t, err, "encryption failure must be returned")
		require.ErrorIs(t, err, encErr, "error = %v, want encrypt cause preserved", err)
		var recErr *RecordWriteError
		require.ErrorAs(t, err, &recErr, "error = %v, want *RecordWriteError", err)
		require.Equal(t, RecordWriteNotAttempted, recErr.Status, "record write status = %v, want not attempted", recErr.Status)
		require.Zero(t, recErr.Written, "written bytes = %d, want 0", recErr.Written)
		require.Zero(t, recErr.Total, "total bytes = %d, want 0", recErr.Total)
		require.False(t, recErr.ConfirmedZero(), "an encryption failure must not be treated as a retryable zero-progress write")
		require.Zero(t, w.calls, "underlying Write calls = %d, want 0", w.calls)
		require.Equal(t, before.BytesSent, after.BytesSent, "failed encryption must not increase BytesSent")
		require.Equal(t, before.RecordsWritten, after.RecordsWritten, "failed encryption must not increase RecordsWritten")
	})
}

func TestWriteFullyReportsWrittenBytes(t *testing.T) {
	cause := errors.New("write interrupted")
	w := &writeResultWriter{n: 3, err: cause}
	recErr := writeFully(w, []byte("123456"))
	require.NotNil(t, recErr, "incomplete writeFully must return an error")
	require.Equal(t, 3, recErr.Written, "written bytes = %d, want 3", recErr.Written)
	require.Equal(t, 6, recErr.Total, "total bytes = %d, want 6", recErr.Total)
	require.Equal(t, RecordWritePartial, recErr.Status, "status = %v, want partial", recErr.Status)
	require.ErrorIs(t, recErr, cause, "error = %v, want cause preserved", recErr)
	require.False(t, recErr.ConfirmedZero(), "partial write must not be confirmed zero")

	short := &writeResultWriter{n: 4}
	shortErr := writeFully(short, []byte("123456"))
	require.NotNil(t, shortErr, "short write with nil error must fail")
	require.Equal(t, 4, shortErr.Written, "written bytes = %d, want 4", shortErr.Written)
	require.Equal(t, 6, shortErr.Total, "total bytes = %d, want 6", shortErr.Total)
	require.Equal(t, RecordWriteInvalid, shortErr.Status, "status = %v, want invalid", shortErr.Status)
	require.ErrorIs(t, shortErr, io.ErrShortWrite, "error = %v, want ErrShortWrite", shortErr)

	complete := &writeResultWriter{full: true}
	require.Nil(t, writeFully(complete, []byte("123456")), "complete writeFully must return nil error")
}
