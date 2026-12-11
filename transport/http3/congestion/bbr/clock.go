// Ported from github.com/apernet/hysteria core/internal/congestion/bbr (MIT, Copyright 2023 Toby)
// See LICENSE in this directory for the full license text.

package bbr

import "github.com/apernet/quic-go/monotime"

// A Clock returns the current time
type Clock interface {
	Now() monotime.Time
}

// DefaultClock implements the Clock interface using the Go stdlib clock.
type DefaultClock struct{}

var _ Clock = DefaultClock{}

// Now gets the current time
func (DefaultClock) Now() monotime.Time {
	return monotime.Now()
}
