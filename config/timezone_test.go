package config

import (
	"testing"
	"time"
)

func TestChinaLocation(t *testing.T) {
	utc := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	got := utc.In(ChinaLocation())
	if _, offset := got.Zone(); offset != 8*60*60 {
		t.Fatalf("offset = %d, want %d", offset, 8*60*60)
	}
	if want := "2026-07-01T08:00:00+08:00"; got.Format(time.RFC3339) != want {
		t.Fatalf("format = %q, want %q", got.Format(time.RFC3339), want)
	}
}
