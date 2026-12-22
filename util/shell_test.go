package util

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestShellQuote(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"/home/nange/Easyss/easyss.log", "/home/nange/Easyss/easyss.log"},
		{"", "''"},
		{"/tmp/a b.log", "'/tmp/a b.log'"},
		{"/tmp/it's.log", `'/tmp/it'\''s.log'`},
		{"/tmp/$HOME.log", "'/tmp/$HOME.log'"},
		{"/tmp/back\\slash.log", "'/tmp/back\\slash.log'"},
	}

	for _, c := range cases {
		{
			got := shellQuote(c.in)
			require.Equal(t, c.want, got, "shellQuote(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestShellJoin(t *testing.T) {
	got := ShellJoin([]string{"tail", "-n", "50", "-f", "/tmp/a b.log"})
	{
		want := "tail -n 50 -f '/tmp/a b.log'"
		require.Equal(t, want, got, "ShellJoin = %q, want %q", got, want)
	}
}
