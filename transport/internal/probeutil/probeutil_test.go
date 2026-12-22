package probeutil

import (
	"math"
	"testing"
	"time"
)

func TestIsPayloadContentType(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{"application/octet-stream", true},
		{"application/octet-stream; charset=binary", true},
		{"text/html; charset=utf-8", false},
		{"text/plain; charset=utf-8", false},
		{"text/html", false},
		{"application/json", false},
		{"", false},
		{"not a media type", false},
	} {
		if got := IsPayloadContentType(tc.value); got != tc.want {
			t.Errorf("IsPayloadContentType(%q) = %v, want %v", tc.value, got, tc.want)
		}
	}
}

func TestGoodput(t *testing.T) {
	const kib = 1024
	tests := []struct {
		name    string
		total   int64
		first   int64
		elapsed time.Duration
		want    float64
	}{
		{"nothing delivered", 0, 0, time.Second, 0},
		{"zero elapsed is capped", 1000, 1000, 0, MaxGoodput},
		{"first chunk excluded", 128 * kib, 32 * kib, time.Second, 96 * kib},
		{"first chunk excluded with a slower window", 128 * kib, 32 * kib, 1200 * time.Millisecond, 80 * kib},
		{"first chunk excluded can cross the threshold", 128 * kib, 32 * kib, 2400 * time.Millisecond, 40 * kib},
		{"whole payload timed", 128 * kib, 0, 1600 * time.Millisecond, 80 * kib},
		{"no measurable window", 128 * kib, 128 * kib, 0, MaxGoodput},
		{"single read", 64 * kib, 64 * kib, time.Second, 64 * kib},
		{"tiny elapsed is capped", 128 * kib, 32 * kib, time.Nanosecond, MaxGoodput},
		{"microsecond elapsed is capped", 128 * kib, 32 * kib, time.Microsecond, MaxGoodput},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Goodput(tc.total, tc.first, tc.elapsed)
			if math.Abs(got-tc.want) > 1 {
				t.Fatalf("Goodput(%d, %d, %v) = %v, want %v",
					tc.total, tc.first, tc.elapsed, got, tc.want)
			}
		})
	}
}
