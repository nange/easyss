package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDeliveryOutcomeZeroValueIsSentUnknown(t *testing.T) {
	var zero DeliveryOutcome
	require.Equal(t, DeliverySentUnknown, zero, "zero DeliveryOutcome = %d, want DeliverySentUnknown (%d)", zero, DeliverySentUnknown)
}

func TestIsHandshakeTimeout(t *testing.T) {
	timeout := &HandshakeRejectedError{StatusCode: http.StatusRequestTimeout, Status: "408 Request Timeout"}
	notFound := &HandshakeRejectedError{StatusCode: http.StatusNotFound, Status: "404 Not Found"}
	require.True(t, IsHandshakeTimeout(timeout), "408 must be classified as a handshake timeout")
	require.True(t, IsHandshakeTimeout(fmt.Errorf("read first record: %w", timeout)), "wrapped 408 must be classified")
	require.False(t, IsHandshakeTimeout(notFound), "404 must not be classified as a handshake timeout")
	require.False(t, IsHandshakeTimeout(context.DeadlineExceeded), "unrelated errors must not be classified")
	require.False(t, IsHandshakeTimeout(nil), "nil must not be classified")
}

func TestClassifyDelivery(t *testing.T) {
	rejected := &HandshakeRejectedError{StatusCode: 403, Status: "403 Forbidden"}
	page := &ServerAnsweredWithPageError{ContentType: "text/html"}
	other := errors.New("connection reset by peer")

	tests := []struct {
		name          string
		err           error
		confirmedDead bool
		want          DeliveryOutcome
	}{
		{name: "nil defaults to sent unknown", err: nil, want: DeliverySentUnknown},
		{name: "unclassified error defaults to sent unknown", err: other, want: DeliverySentUnknown},
		{name: "timeout defaults to sent unknown", err: context.DeadlineExceeded, want: DeliverySentUnknown},
		{name: "closed pipe defaults to sent unknown", err: io.ErrClosedPipe, want: DeliverySentUnknown},
		{name: "confirmed dead upgrades unknown error", err: other, confirmedDead: true, want: DeliveryConfirmedDead},
		{name: "confirmed dead with deadline exceeded", err: fmt.Errorf("await: %w", context.DeadlineExceeded), confirmedDead: true, want: DeliveryConfirmedDead},
		{name: "pool retired", err: ErrPoolRetired, want: DeliveryNotSent},
		{name: "pool retired wins over confirmed dead", err: ErrPoolRetired, confirmedDead: true, want: DeliveryNotSent},
		{name: "dial retired", err: ErrDialRetired, want: DeliveryNotSent},
		{name: "dial retired wins over confirmed dead", err: ErrDialRetired, confirmedDead: true, want: DeliveryNotSent},
		{name: "wrapped not sent error", err: fmt.Errorf("write handshake: %w", fmt.Errorf("%w: %w", io.ErrClosedPipe, ErrPoolRetired)), confirmedDead: true, want: DeliveryNotSent},
		{name: "handshake rejected", err: rejected, want: DeliveryRejected},
		{name: "handshake rejected wins over confirmed dead", err: rejected, confirmedDead: true, want: DeliveryRejected},
		{name: "server answered with page", err: page, want: DeliveryRejected},
		{name: "server answered with page wins over confirmed dead", err: page, confirmedDead: true, want: DeliveryRejected},
		{name: "wrapped rejected with closed pipe", err: fmt.Errorf("%w: %w", io.ErrClosedPipe, rejected), confirmedDead: true, want: DeliveryRejected},
		{name: "rejected wins over not sent", err: errors.Join(ErrDialRetired, page), confirmedDead: true, want: DeliveryRejected},
		{name: "rejected wrapped with not sent sentinel", err: fmt.Errorf("%w: %w", ErrPoolRetired, rejected), confirmedDead: true, want: DeliveryRejected},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			{
				got := ClassifyDelivery(tt.err, tt.confirmedDead)
				require.Equal(t, tt.want, got, "ClassifyDelivery(%v, %v) = %d, want %d", tt.err, tt.confirmedDead, got, tt.want)
			}
		})
	}
}
