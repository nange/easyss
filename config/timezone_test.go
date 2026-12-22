package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestChinaLocation(t *testing.T) {
	utc := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	got := utc.In(ChinaLocation())
	{
		_, offset := got.Zone()
		require.Equal(t, 8*60*60, offset, "offset = %d, want %d", offset, 8*60*60)
	}
	{
		want := "2026-07-01T08:00:00+08:00"
		require.Equal(t, want, got.Format(time.RFC3339), "format = %q, want %q", got.Format(time.RFC3339), want)
	}
}
