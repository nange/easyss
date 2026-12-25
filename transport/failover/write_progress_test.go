package failover

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/require"
)

// watchAttempt.Write 必须把短写、越界计数与普通写错误分开处理：nil 错误的短写成为
// io.ErrShortWrite 一类失败；越界计数夹回 [0,len(p)] 并同样归为不可信进度；只有合法 n==0
// 且带非短写底层错误的非中性首写失败才合成 io.ErrClosedPipe 安全重试标记。
func TestWatchAttemptWriteProgressContract(t *testing.T) {
	const payload = "0123456789"
	cause := errors.New("write failed")
	cfEOF := func() error { return &transport.ConnectionFailureError{Cause: io.EOF} }

	for _, tc := range []struct {
		name         string
		bootstrapped bool
		writeN       int
		writeErr     error
		writeShort   bool
		wantErr      bool
		wantN        int
		wantErrIs    []error
		wantShort    bool
		wantClosed   bool
		wantCF       bool
		wantOnWrite  int
		wantOnDead   int
		wantRescue   []bool
	}{
		{
			name: "full write succeeds", writeN: 0,
			wantN: len(payload),
		},
		{
			name:   "zero bytes with closed pipe keeps retry marker",
			writeN: 0, writeErr: io.ErrClosedPipe,
			wantErr: true, wantN: 0, wantErrIs: []error{io.ErrClosedPipe},
			wantClosed: true, wantOnWrite: 1, wantRescue: []bool{false},
		},
		{
			name:   "partial bytes with closed pipe keeps original chain",
			writeN: 5, writeErr: io.ErrClosedPipe,
			wantErr: true, wantN: 5, wantErrIs: []error{io.ErrClosedPipe},
			wantClosed: true, wantOnWrite: 1, wantRescue: []bool{false},
		},
		{
			name:   "partial bytes with EOF",
			writeN: 5, writeErr: io.EOF,
			wantErr: true, wantN: 5, wantErrIs: []error{io.EOF},
			wantOnWrite: 1, wantRescue: []bool{false},
		},
		{
			name:   "full count with error is still failure",
			writeN: len(payload), writeErr: cause,
			wantErr: true, wantN: len(payload), wantErrIs: []error{cause},
			wantOnWrite: 1, wantRescue: []bool{false},
		},
		{
			name:       "short write with nil error and n>0",
			writeShort: true, writeN: 5,
			wantErr: true, wantN: 5, wantErrIs: []error{io.ErrShortWrite},
			wantShort: true, wantOnWrite: 1, wantRescue: []bool{false},
		},
		{
			name:       "short write with nil error and n==0",
			writeShort: true, writeN: 0,
			wantErr: true, wantN: 0, wantErrIs: []error{io.ErrShortWrite},
			wantShort: true, wantOnWrite: 1, wantRescue: []bool{false},
		},
		{
			name:       "count above buffer with nil error",
			writeShort: true, writeN: len(payload) + 1,
			wantErr: true, wantN: len(payload), wantErrIs: []error{io.ErrShortWrite},
			wantShort: true, wantOnWrite: 1, wantRescue: []bool{false},
		},
		{
			name:       "negative count with nil error",
			writeShort: true, writeN: -1,
			wantErr: true, wantN: 0, wantErrIs: []error{io.ErrShortWrite},
			wantShort: true, wantOnWrite: 1, wantRescue: []bool{false},
		},
		{
			name:   "zero bytes with short write error is not retryable",
			writeN: 0, writeErr: io.ErrShortWrite,
			wantErr: true, wantN: 0, wantErrIs: []error{io.ErrShortWrite},
			wantShort: true, wantOnWrite: 1, wantRescue: []bool{false},
		},
		{
			name:   "negative count with closed pipe preserves original sentinel",
			writeN: -1, writeErr: io.ErrClosedPipe,
			wantErr: true, wantN: 0, wantErrIs: []error{io.ErrClosedPipe, io.ErrShortWrite},
			wantShort:  true,
			wantClosed: true, wantOnWrite: 1, wantRescue: []bool{false},
		},
		{
			name:   "count above buffer with closed pipe",
			writeN: len(payload) + 1, writeErr: io.ErrClosedPipe,
			wantErr: true, wantN: len(payload), wantErrIs: []error{io.ErrClosedPipe, io.ErrShortWrite},
			wantShort:  true,
			wantClosed: true, wantOnWrite: 1, wantRescue: []bool{false},
		},
		{
			name:   "connection failure outranks invalid count",
			writeN: -1, writeErr: cfEOF(),
			wantErr: true, wantN: 0, wantErrIs: []error{io.EOF, io.ErrShortWrite},
			wantShort: true,
			wantCF:    true, wantOnWrite: 1, wantRescue: []bool{false},
		},
		{
			name: "post-bootstrap full write succeeds", bootstrapped: true,
			wantN: len(payload),
		},
		{
			name: "post-bootstrap short write with nil error and n>0", bootstrapped: true,
			writeShort: true, writeN: 5,
			wantErr: true, wantN: 5, wantErrIs: []error{io.ErrShortWrite},
			wantShort: true,
		},
		{
			name: "post-bootstrap short write with nil error and n==0", bootstrapped: true,
			writeShort: true, writeN: 0,
			wantErr: true, wantN: 0, wantErrIs: []error{io.ErrShortWrite},
			wantShort: true,
		},
		{
			name: "post-bootstrap count above buffer with nil error", bootstrapped: true,
			writeShort: true, writeN: len(payload) + 1,
			wantErr: true, wantN: len(payload), wantErrIs: []error{io.ErrShortWrite},
			wantShort: true,
		},
		{
			name: "post-bootstrap partial closed pipe is ordinary error", bootstrapped: true,
			writeN: 5, writeErr: io.ErrClosedPipe,
			wantErr: true, wantN: 5, wantErrIs: []error{io.ErrClosedPipe},
			wantClosed: true,
		},
		{
			name: "post-bootstrap CF with EOF still reports dead", bootstrapped: true,
			writeN: 5, writeErr: cfEOF(),
			wantErr: true, wantN: 5, wantErrIs: []error{io.EOF},
			wantCF: true, wantOnDead: 1, wantRescue: []bool{false},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inner := &fakeStream{writeErr: tc.writeErr, writeN: tc.writeN, writeShort: tc.writeShort}
			attempt, cb := newObservedAttempt(t, inner, context.Background())
			if tc.bootstrapped {
				attempt.bootstrapped.Store(true)
			}

			n, err := attempt.Write([]byte(payload))
			require.Equal(t, tc.wantN, n, "written bytes = %d, want %d", n, tc.wantN)
			if !tc.wantErr {
				require.NoError(t, err, "full write must return nil error")
				require.Empty(t, cb.writeErrs, "onWriteError calls = %v, want none", cb.writeErrs)
				require.Empty(t, cb.dead, "onDead calls = %v, want none", cb.dead)
				require.Empty(t, cb.rescue, "onRescue calls = %v, want none", cb.rescue)
				return
			}
			require.Error(t, err, "short or invalid write must not return nil error")
			for _, target := range tc.wantErrIs {
				require.ErrorIs(t, err, target, "write error = %v, want %v in chain", err, target)
			}
			require.Equal(t, tc.wantShort, errors.Is(err, io.ErrShortWrite),
				"errors.Is(err, ErrShortWrite) = %v, want %v (err=%v)", errors.Is(err, io.ErrShortWrite), tc.wantShort, err)
			require.Equal(t, tc.wantClosed, errors.Is(err, io.ErrClosedPipe),
				"errors.Is(err, ClosedPipe) = %v, want %v (err=%v)", errors.Is(err, io.ErrClosedPipe), tc.wantClosed, err)
			require.Equal(t, tc.wantCF, transport.IsConnectionFailure(err),
				"IsConnectionFailure(%v) = %v, want %v", err, transport.IsConnectionFailure(err), tc.wantCF)
			require.Len(t, cb.writeErrs, tc.wantOnWrite, "onWriteError calls = %v, want %d", cb.writeErrs, tc.wantOnWrite)
			require.Len(t, cb.dead, tc.wantOnDead, "onDead calls = %v, want %d", cb.dead, tc.wantOnDead)
			if tc.wantRescue == nil {
				require.Empty(t, cb.rescue, "onRescue calls = %v, want none", cb.rescue)
			} else {
				require.Equal(t, tc.wantRescue, cb.rescue, "onRescue calls = %v, want %v", cb.rescue, tc.wantRescue)
			}
		})
	}
}

func TestPrimaryFirstWriteShortWriteFailsAndMarksH2Down(t *testing.T) {
	for _, tc := range []struct {
		name       string
		writeN     int
		wantN      int
		writeShort bool
	}{
		{name: "short write n>0", writeN: 5, wantN: 5, writeShort: true},
		{name: "short write n==0", writeN: 0, wantN: 0, writeShort: true},
		{name: "negative count", writeN: -1, wantN: 0, writeShort: true},
		{name: "count above buffer", writeN: 1 << 20, wantN: len("bootstrap"), writeShort: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inner := &fakeStream{writeShort: tc.writeShort, writeN: tc.writeN}
			primary := &fakeTransport{stream: inner}
			secondary := &fakeTransport{}
			tr := newTestTransport(primary, secondary, nil)
			t.Cleanup(func() { _ = tr.Close() })

			stream, err := tr.Open(context.Background(), transport.OpenRequest{})
			require.NoError(t, err, "Open")
			n, writeErr := stream.Write([]byte("bootstrap"))
			require.Equal(t, tc.wantN, n, "written bytes = %d, want clamped report %d", n, tc.wantN)
			require.Error(t, writeErr, "a violated write result must not be reported as success")
			require.ErrorIs(t, writeErr, io.ErrShortWrite, "write error = %v, want ErrShortWrite", writeErr)
			require.NotErrorIs(t, writeErr, io.ErrClosedPipe, "a nil-error short write must not gain a retry marker")
			require.False(t, transport.IsConnectionFailure(writeErr), "short write must not be labelled a connection failure")
			require.True(t, tr.ctl.stateSnapshot().h2Down, "first-write short write must report path evidence")
			require.Zero(t, inner.retired.Load(), "failover must not govern the underlying attempt itself")
		})
	}
}

func TestPostBootstrapShortWriteReturnsErrorWithoutJudgingH2(t *testing.T) {
	for _, tc := range []struct {
		name   string
		writeN int
		wantN  int
	}{
		{name: "short write n>0", writeN: 5, wantN: 5},
		{name: "short write n==0", writeN: 0, wantN: 0},
		{name: "count above buffer", writeN: 1 << 20, wantN: len("late-payload")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inner := &fakeStream{writeShort: true, writeN: tc.writeN}
			primary := &fakeTransport{stream: inner}
			secondary := &fakeTransport{}
			tr := newTestTransport(primary, secondary, nil)
			t.Cleanup(func() { _ = tr.Close() })

			stream, err := tr.Open(context.Background(), transport.OpenRequest{})
			require.NoError(t, err, "Open")
			stream.MarkBootstrapSent()

			n, writeErr := stream.Write([]byte("late-payload"))
			require.Equal(t, tc.wantN, n, "written bytes = %d, want %d", n, tc.wantN)
			require.Error(t, writeErr, "post-bootstrap short write must return an error")
			require.ErrorIs(t, writeErr, io.ErrShortWrite, "write error = %v, want ErrShortWrite", writeErr)
			require.NotErrorIs(t, writeErr, io.ErrClosedPipe, "ordinary short write must not be marked retryable")
			require.False(t, transport.IsConnectionFailure(writeErr), "ordinary short write must not be a connection failure")
			require.False(t, tr.ctl.stateSnapshot().h2Down, "post-bootstrap ordinary short write must not mark h2 down")
		})
	}
}
