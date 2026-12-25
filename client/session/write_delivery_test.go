package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/nange/easyss/v3/crypto"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 真实 Opener + failover 接线：bootstrap 写出 n>0、契约违规的短写或非法计数时，记录层进度
// 与安全重试标记必须压过错误链里原有的 io.ErrClosedPipe：只尝试一次、不重放、仍软退役连接。
func TestOpen_NonZeroBootstrapWriteDoesNotReplay(t *testing.T) {
	const oversized = 1 << 20
	cause := errors.New("write reset")
	for _, tc := range []struct {
		name           string
		attempt        *mockAttempt
		wantErrIs      []error
		wantClosedPipe bool
		wantStatus     crypto.RecordWriteStatus
		wantWritten    int // -1 表示应等于整条记录长度
		wantZero       bool
	}{
		{
			name:           "partial write with closed pipe",
			attempt:        &mockAttempt{writeN: 5, writeErr: io.ErrClosedPipe},
			wantErrIs:      []error{io.ErrClosedPipe},
			wantClosedPipe: true,
			wantStatus:     crypto.RecordWritePartial,
			wantWritten:    5,
		},
		{
			name:           "partial write with EOF",
			attempt:        &mockAttempt{writeN: 5, writeErr: io.EOF},
			wantErrIs:      []error{io.EOF},
			wantClosedPipe: false,
			wantStatus:     crypto.RecordWritePartial,
			wantWritten:    5,
		},
		{
			name:           "partial write with ordinary error",
			attempt:        &mockAttempt{writeN: 5, writeErr: cause},
			wantErrIs:      []error{cause},
			wantClosedPipe: false,
			wantStatus:     crypto.RecordWritePartial,
			wantWritten:    5,
		},
		{
			name:           "short write with nil error and n>0",
			attempt:        &mockAttempt{writeShort: true, writeN: 5},
			wantErrIs:      []error{io.ErrShortWrite},
			wantClosedPipe: false,
			wantStatus:     crypto.RecordWriteInvalid,
			wantWritten:    5,
		},
		{
			name:           "short write with nil error and n==0",
			attempt:        &mockAttempt{writeShort: true, writeN: 0},
			wantErrIs:      []error{io.ErrShortWrite},
			wantClosedPipe: false,
			wantStatus:     crypto.RecordWriteInvalid,
			wantWritten:    0,
			wantZero:       false,
		},
		{
			name:           "negative count with closed pipe",
			attempt:        &mockAttempt{writeN: -1, writeErr: io.ErrClosedPipe},
			wantErrIs:      []error{io.ErrClosedPipe},
			wantClosedPipe: true,
			wantStatus:     crypto.RecordWriteInvalid,
			wantWritten:    0,
		},
		{
			name:           "count above buffer with closed pipe",
			attempt:        &mockAttempt{writeN: oversized, writeErr: io.ErrClosedPipe},
			wantErrIs:      []error{io.ErrClosedPipe},
			wantClosedPipe: true,
			wantStatus:     crypto.RecordWriteInvalid,
			wantWritten:    -1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primary := &mockTransport{attempts: []transport.Attempt{tc.attempt}}
			secondary := &mockTransport{attempts: []transport.Attempt{&mockAttempt{}}}
			tr := newFailoverForFirstWriteEOF(t, primary, secondary)
			o := newTestOpener(tr)

			sess, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
			require.Nil(t, sess, "Open must not return a session after a failed bootstrap write")
			require.Error(t, err, "Open must return the write failure")
			for _, target := range tc.wantErrIs {
				require.ErrorIs(t, err, target, "error = %v, want %v preserved", err, target)
			}
			require.Equal(t, tc.wantClosedPipe, errors.Is(err, io.ErrClosedPipe),
				"errors.Is(err, ClosedPipe) = %v, want %v (err=%v)", errors.Is(err, io.ErrClosedPipe), tc.wantClosedPipe, err)

			var recErr *crypto.RecordWriteError
			require.ErrorAs(t, err, &recErr, "error = %v, want *crypto.RecordWriteError in chain", err)
			require.Equal(t, tc.wantStatus, recErr.Status, "record write status = %v, want %v", recErr.Status, tc.wantStatus)
			require.Positive(t, recErr.Total, "record write total = %d, want > 0", recErr.Total)
			if tc.wantWritten < 0 {
				assert.Equal(t, recErr.Total, recErr.Written, "invalid count must be clamped to the record length")
			} else {
				assert.Equal(t, tc.wantWritten, recErr.Written, "record bytes written = %d, want %d", recErr.Written, tc.wantWritten)
			}
			require.Equal(t, tc.wantZero, recErr.ConfirmedZero(), "ConfirmedZero = %v, want %v", recErr.ConfirmedZero(), tc.wantZero)

			assert.Equal(t, 1, primary.openCalls(), "primary Open calls = %d, want 1 (partial/invalid write must not retry)", primary.openCalls())
			assert.Equal(t, 0, secondary.openCalls(), "secondary Open calls = %d, want 0 (no replay)", secondary.openCalls())
			assert.Equal(t, 1, tc.attempt.retireCount(), "primary retires = %d, want 1", tc.attempt.retireCount())
			assertAborts(t, tc.attempt, 1, 0)
			_, _, invalidates, closes := tc.attempt.counters()
			assert.False(t, invalidates != 0 || closes != 1, "invalidates=%d closes=%d, want 0/1", invalidates, closes)
			assert.Equal(t, 0, tc.attempt.markedCount(), "MarkBootstrapSent calls = %d, want 0", tc.attempt.markedCount())
			assert.Equal(t, 0, primary.closeIdleCalls(), "primary CloseIdle calls = %d, want 0 (soft retire handled the connection)", primary.closeIdleCalls())
			assert.Equal(t, 0, secondary.closeIdleCalls(), "secondary CloseIdle calls = %d, want 0", secondary.closeIdleCalls())
		})
	}
}

// 真实接线：记录未写出任何字节（n==0）且底层错误自带 ClosedPipe 时，仍按既有安全路径
// 软退役 h2 并在 h3 救援协议上成功。
func TestOpen_ZeroByteBootstrapClosedPipeRecoversOnRescueProtocol(t *testing.T) {
	primary := &mockTransport{attempts: []transport.Attempt{&mockAttempt{writeErr: io.ErrClosedPipe}}}
	secondary := &mockTransport{attempts: []transport.Attempt{&mockAttempt{}}}
	tr := newFailoverForFirstWriteEOF(t, primary, secondary)
	o := newTestOpener(tr)

	sess, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.NoError(t, err, "a confirmed zero-byte closed-pipe bootstrap write must retry on the rescue protocol")
	require.NotNil(t, sess, "expected an established session")
	defer sess.Stream.Close() //nolint:errcheck

	assert.Equal(t, 1, primary.openCalls(), "primary Open calls = %d, want 1", primary.openCalls())
	assert.Equal(t, 1, secondary.openCalls(), "secondary Open calls = %d, want 1", secondary.openCalls())
	primaryAttempt := primary.attempts[0].(*mockAttempt)
	assert.Equal(t, 1, primaryAttempt.retireCount(), "primary retires = %d, want 1", primaryAttempt.retireCount())
	assertAborts(t, primaryAttempt, 1, 0)
	secondaryAttempt := secondary.attempts[0].(*mockAttempt)
	assert.Equal(t, 1, secondaryAttempt.markedCount(), "MarkBootstrapSent calls on the rescue attempt = %d, want 1", secondaryAttempt.markedCount())
	assertAborts(t, secondaryAttempt, 0, 0)
}

// 真实接线：传输层证明未送达（池退役）但记录层无法证明 0 字节写出时，同样不得重放。
func TestOpen_DeliveryNotSentWithPartialProgressDoesNotReplay(t *testing.T) {
	retiredErr := fmt.Errorf("%w: %w", io.ErrClosedPipe, transport.ErrPoolRetired)
	first := &mockAttempt{writeN: 5, writeErr: retiredErr}
	primary := &mockTransport{attempts: []transport.Attempt{first}}
	secondary := &mockTransport{attempts: []transport.Attempt{&mockAttempt{}}}
	tr := newFailoverForFirstWriteEOF(t, primary, secondary)
	o := newTestOpener(tr)

	sess, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.Nil(t, sess, "Open must not return a session")
	require.ErrorIs(t, err, transport.ErrPoolRetired, "error = %v, want pool retirement preserved", err)
	require.ErrorIs(t, err, io.ErrClosedPipe, "error = %v, want original ClosedPipe preserved", err)

	var recErr *crypto.RecordWriteError
	require.ErrorAs(t, err, &recErr, "error = %v, want *crypto.RecordWriteError in chain", err)
	assert.Equal(t, crypto.RecordWritePartial, recErr.Status, "record write status = %v, want partial", recErr.Status)
	assert.Equal(t, 5, recErr.Written, "record bytes written = %d, want 5", recErr.Written)

	assert.Equal(t, 1, primary.openCalls(), "primary Open calls = %d, want 1 (no replay)", primary.openCalls())
	assert.Equal(t, 0, secondary.openCalls(), "secondary Open calls = %d, want 0", secondary.openCalls())
	assertAborts(t, first, 0, 0)
	assert.Equal(t, 0, primary.closeIdleCalls(), "primary CloseIdle calls = %d, want 0 for neutral pool retirement", primary.closeIdleCalls())
	assert.Equal(t, 0, secondary.closeIdleCalls(), "secondary CloseIdle calls = %d, want 0 for neutral pool retirement", secondary.closeIdleCalls())
}

// 本机发送资源失败也只在确认 0 字节写出时换连接重试；部分写出时仍退役本代并 arm 退避，
// 但直接返回错误，绝不重放已部分写出的 bootstrap 记录。
func TestOpen_PartialLocalSendFaultDoesNotReplay(t *testing.T) {
	first := &mockAttempt{writeErr: errLocalSendFault, writeN: 5}
	second := &mockAttempt{}
	tr := &mockTransport{attempts: []transport.Attempt{first, second}}
	o := newSendFaultTestOpener(tr, time.Millisecond)

	sess, err := o.Open(context.Background(), testTCPRequest("example.com:443"))
	require.Nil(t, sess, "Open must not return a session")
	require.ErrorIs(t, err, errLocalSendFault, "error = %v, want the local send failure preserved", err)

	var recErr *crypto.RecordWriteError
	require.ErrorAs(t, err, &recErr, "error = %v, want *crypto.RecordWriteError in chain", err)
	assert.Equal(t, crypto.RecordWritePartial, recErr.Status, "record write status = %v, want partial", recErr.Status)
	assert.Equal(t, 5, recErr.Written, "record bytes written = %d, want 5", recErr.Written)

	assert.Equal(t, 1, tr.openCalls(), "Open calls = %d, want 1 (partial local send error must not retry)", tr.openCalls())
	assertAborts(t, first, 1, 0)
	assert.Equal(t, 0, tr.closeIdleCalls(), "CloseIdle calls = %d, want 0 (soft retire handled the connection)", tr.closeIdleCalls())
	o.sendFault.mu.Lock()
	armed := !o.sendFault.until.IsZero() || o.sendFault.tier != 0 || o.sendFault.burst != 0
	o.sendFault.mu.Unlock()
	assert.True(t, armed, "local send fault breaker must still be armed after a partial local send failure")
}

// 缺少记录层进度证明的错误（例如第三方 WriteRecord 直接返回的错误）一律不得据此重试。
func TestZeroRecordProgressRequiresCryptoProgress(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil error", err: nil, want: false},
		{name: "plain closed pipe", err: io.ErrClosedPipe, want: false},
		{name: "wrapped closed pipe", err: fmt.Errorf("third party: %w", io.ErrClosedPipe), want: false},
		{name: "wrapped EOF", err: fmt.Errorf("third party: %w", io.EOF), want: false},
		{name: "not attempted", err: &crypto.RecordWriteError{Status: crypto.RecordWriteNotAttempted}, want: false},
		{name: "confirmed zero", err: &crypto.RecordWriteError{Status: crypto.RecordWriteNone}, want: true},
		{name: "wrapped confirmed zero", err: fmt.Errorf("write handshake: %w", &crypto.RecordWriteError{Status: crypto.RecordWriteNone}), want: true},
		{name: "partial", err: &crypto.RecordWriteError{Status: crypto.RecordWritePartial, Written: 1, Total: 2}, want: false},
		{name: "full with error", err: &crypto.RecordWriteError{Status: crypto.RecordWriteFull, Written: 2, Total: 2}, want: false},
		{name: "invalid", err: &crypto.RecordWriteError{Status: crypto.RecordWriteInvalid}, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, zeroRecordProgress(tc.err), "zeroRecordProgress(%v) = %v, want %v", tc.err, zeroRecordProgress(tc.err), tc.want)
		})
	}
}
