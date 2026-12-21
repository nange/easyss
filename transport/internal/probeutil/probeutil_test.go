package probeutil

import (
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
	if got := Goodput(0, 0, time.Second); got != 0 {
		t.Fatalf("Goodput(0) = %v, want 0", got)
	}
	if got := Goodput(1000, 1000, 0); got != MaxGoodput {
		t.Fatalf("zero elapsed = %v, want cap", got)
	}
	if got := Goodput(128<<10, 32<<10, time.Second); got != 96<<10 {
		t.Fatalf("Goodput excluding first chunk = %v, want %v", got, 96<<10)
	}
	if got := Goodput(128<<10, 32<<10, time.Nanosecond); got != MaxGoodput {
		t.Fatalf("tiny elapsed = %v, want cap", got)
	}
}
