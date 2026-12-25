//go:build linux

package util

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeDNSCommand 记录所有 resolvectl 调用并按完整命令行返回预置结果，测试因此不触碰本机解析器。
type fakeDNSCommand struct {
	commands [][]string
	replies  map[string]string
	errs     map[string]error
}

func (f *fakeDNSCommand) run(name string, args ...string) (string, error) {
	cmd := append([]string{name}, args...)
	f.commands = append(f.commands, cmd)
	key := strings.Join(cmd, " ")
	if err, ok := f.errs[key]; ok {
		return "", err
	}
	return f.replies[key], nil
}

func fixedInterface(iface string) func() (string, error) {
	return func() (string, error) { return iface, nil }
}

func writeResolvConf(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "resolv.conf")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func newTestLinuxDNS(path string, rec *fakeDNSCommand) *linuxDNS {
	return &linuxDNS{
		resolvPath:   path,
		run:          rec.run,
		defaultIface: fixedInterface("eth0"),
	}
}

func TestReadOriginTrustedStates(t *testing.T) {
	t.Parallel()

	t.Run("resolvectl servers", func(t *testing.T) {
		t.Parallel()
		rec := &fakeDNSCommand{replies: map[string]string{
			"resolvectl dns eth0": "Link 2 (eth0): 223.5.5.5 2400:3200::1",
		}}
		d := newTestLinuxDNS(writeResolvConf(t, "nameserver 192.0.2.1\n"), rec)

		origin, err := d.readOrigin()
		require.NoError(t, err)
		require.True(t, origin.Trusted)
		assert.Equal(t, []string{"223.5.5.5", "2400:3200::1"}, origin.Servers)
	})

	t.Run("resolv.conf without nameservers is trusted empty", func(t *testing.T) {
		t.Parallel()
		rec := &fakeDNSCommand{errs: map[string]error{
			"resolvectl dns eth0": errors.New("resolvectl not found"),
		}}
		d := newTestLinuxDNS(writeResolvConf(t, "search example.com\noptions timeout:1\n"), rec)

		origin, err := d.readOrigin()
		require.NoError(t, err)
		require.True(t, origin.Trusted, "an existing resolv.conf without nameservers is a known-empty origin")
		assert.Empty(t, origin.Servers)
	})

	t.Run("polluted nameserver empty is untrusted", func(t *testing.T) {
		t.Parallel()
		rec := &fakeDNSCommand{errs: map[string]error{
			"resolvectl dns eth0": errors.New("resolvectl not found"),
		}}
		d := newTestLinuxDNS(writeResolvConf(t, "nameserver empty\nsearch example.com\n"), rec)

		origin, err := d.readOrigin()
		require.Error(t, err, "a literal empty nameserver must not become a trusted origin")
		assert.Contains(t, err.Error(), `"empty"`)
		assert.False(t, origin.Trusted)
		assert.Empty(t, origin.Servers)
	})

	t.Run("invalid resolvectl output is untrusted", func(t *testing.T) {
		t.Parallel()
		rec := &fakeDNSCommand{replies: map[string]string{
			"resolvectl dns eth0": "Link 2 (eth0): empty",
		}}
		d := newTestLinuxDNS(writeResolvConf(t, "nameserver 192.0.2.1\n"), rec)

		origin, err := d.readOrigin()
		require.Error(t, err)
		assert.Contains(t, err.Error(), `"empty"`)
		assert.False(t, origin.Trusted)
	})

	t.Run("mixed valid and invalid resolv.conf entries are untrusted", func(t *testing.T) {
		t.Parallel()
		rec := &fakeDNSCommand{errs: map[string]error{
			"resolvectl dns eth0": errors.New("resolvectl not found"),
		}}
		d := newTestLinuxDNS(writeResolvConf(t, "nameserver 223.5.5.5\nnameserver empty\n"), rec)

		origin, err := d.readOrigin()
		require.Error(t, err)
		assert.False(t, origin.Trusted)
		assert.Empty(t, origin.Servers)
	})
}

func TestSetSysDNSRejectsInvalidServersBeforeAnyWrite(t *testing.T) {
	t.Parallel()

	const original = "# keep\nsearch example.com\nnameserver 192.0.2.1\noptions timeout:1\n"
	invalid := []struct {
		name    string
		servers []string
	}{
		{"nil", nil},
		{"empty list", []string{}},
		{"empty string", []string{""}},
		{"whitespace", []string{" "}},
		{"sentinel", []string{"empty"}},
		{"non ip", []string{"dns.example.com"}},
		{"cidr suffix", []string{"223.5.5.5/24"}},
		{"leading whitespace", []string{" 223.5.5.5"}},
		{"valid then sentinel", []string{"223.5.5.5", "empty"}},
		{"valid then empty", []string{"223.5.5.5", ""}},
		{"valid then non ip", []string{"223.5.5.5", "not-an-ip"}},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			path := writeResolvConf(t, original)
			rec := &fakeDNSCommand{}
			ifaceCalls := 0
			d := &linuxDNS{
				resolvPath: path,
				run:        rec.run,
				defaultIface: func() (string, error) {
					ifaceCalls++
					return "eth0", nil
				},
			}

			require.Error(t, d.setSysDNS(tc.servers), "SetSysDNS(%q) must be rejected", tc.servers)
			require.Error(t, d.setSysDNSForTun("tun-easyss", tc.servers), "SetSysDNSForTun(%q) must be rejected", tc.servers)
			require.Error(t, d.ensureSysDNSForTun("tun-easyss", tc.servers), "EnsureSysDNSForTun(%q) must be rejected", tc.servers)
			require.Error(t, d.setTunLinkDNS("tun-easyss", tc.servers), "setTunLinkDNS(%q) must be rejected", tc.servers)

			assert.Zero(t, ifaceCalls, "validation must run before any interface lookup or write")
			assert.Empty(t, rec.commands, "no command may be issued for an invalid server list")
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, original, string(got), "resolv.conf must stay untouched")
		})
	}
}

func TestSetSysDNSWritesServersInOrderAndKeepsOtherDirectives(t *testing.T) {
	t.Parallel()

	path := writeResolvConf(t, "# keep this comment\nsearch example.com corp.example\nnameserver 192.0.2.1\noptions timeout:1 attempts:2\n")
	rec := &fakeDNSCommand{}
	d := newTestLinuxDNS(path, rec)

	require.NoError(t, d.setSysDNS([]string{"223.5.5.5", "2400:3200::1"}))

	assert.Equal(t, [][]string{{"resolvectl", "dns", "eth0", "223.5.5.5", "2400:3200::1"}}, rec.commands)
	servers, err := sysDNSServersFromResolvConf(path)
	require.NoError(t, err)
	assert.Equal(t, []string{"223.5.5.5", "2400:3200::1"}, servers)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(got), "# keep this comment")
	assert.Contains(t, string(got), "search example.com corp.example")
	assert.Contains(t, string(got), "options timeout:1 attempts:2")
	assert.NotContains(t, string(got), "192.0.2.1")
	assert.NotContains(t, string(got), "empty")
}

func TestSetSysDNSForTunRejectsInvalidDeviceBeforeAnyWrite(t *testing.T) {
	t.Parallel()

	const original = "search example.com\nnameserver 192.0.2.1\n"
	devices := []struct{ name, device string }{
		{"empty", ""},
		{"whitespace", "tun easyss"},
		{"newline", "tun-easyss\n"},
	}
	for _, tc := range devices {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			path := writeResolvConf(t, original)
			rec := &fakeDNSCommand{}
			ifaceCalls := 0
			d := &linuxDNS{
				resolvPath: path,
				run:        rec.run,
				defaultIface: func() (string, error) {
					ifaceCalls++
					return "eth0", nil
				},
			}

			require.Error(t, d.setSysDNSForTun(tc.device, []string{"198.18.0.2"}))
			require.Error(t, d.ensureSysDNSForTun(tc.device, []string{"198.18.0.2"}))
			require.Error(t, d.setTunLinkDNS(tc.device, []string{"198.18.0.2"}))
			assert.Zero(t, ifaceCalls)
			assert.Empty(t, rec.commands)
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, original, string(got))
		})
	}
}

func TestSetSysDNSForTunSetsLinkAndSystemDNS(t *testing.T) {
	t.Parallel()

	path := writeResolvConf(t, "search example.com\nnameserver 192.0.2.1\noptions timeout:1\n")
	rec := &fakeDNSCommand{}
	d := newTestLinuxDNS(path, rec)

	require.NoError(t, d.setSysDNSForTun("tun-easyss", []string{"198.18.0.2"}))

	want := [][]string{
		{"resolvectl", "dns", "tun-easyss", "198.18.0.2"},
		{"resolvectl", "domain", "tun-easyss", "~."},
		{"resolvectl", "default-route", "tun-easyss", "yes"},
		{"resolvectl", "default-route", "eth0", "no"},
		{"resolvectl", "dns", "eth0", "198.18.0.2"},
	}
	assert.Equal(t, want, rec.commands)
	servers, err := sysDNSServersFromResolvConf(path)
	require.NoError(t, err)
	assert.Equal(t, []string{"198.18.0.2"}, servers)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(got), "search example.com")
	assert.Contains(t, string(got), "options timeout:1")
	assert.NotContains(t, string(got), "192.0.2.1")
}

func TestSetSysDNSForTunPartialFailureAttemptsBothStores(t *testing.T) {
	t.Parallel()

	t.Run("link command failure still writes resolv.conf", func(t *testing.T) {
		t.Parallel()
		errBoom := errors.New("resolvectl: failed")
		path := writeResolvConf(t, "search example.com\nnameserver 192.0.2.1\n")
		rec := &fakeDNSCommand{errs: map[string]error{
			"resolvectl dns tun-easyss 198.18.0.2": errBoom,
		}}
		d := newTestLinuxDNS(path, rec)

		err := d.setSysDNSForTun("tun-easyss", []string{"198.18.0.2"})
		require.ErrorIs(t, err, errBoom)
		servers, rerr := sysDNSServersFromResolvConf(path)
		require.NoError(t, rerr)
		assert.Equal(t, []string{"198.18.0.2"}, servers,
			"the file store must still be written when the link store failed first")
		assert.Contains(t, rec.commands, []string{"resolvectl", "dns", "eth0", "198.18.0.2"})
	})

	t.Run("resolv.conf failure still updates the link store", func(t *testing.T) {
		t.Parallel()
		missing := filepath.Join(t.TempDir(), "missing", "resolv.conf")
		rec := &fakeDNSCommand{}
		d := newTestLinuxDNS(missing, rec)

		err := d.setSysDNSForTun("tun-easyss", []string{"198.18.0.2"})
		require.ErrorIs(t, err, fs.ErrNotExist)
		assert.Contains(t, rec.commands, []string{"resolvectl", "dns", "tun-easyss", "198.18.0.2"})
		assert.Contains(t, rec.commands, []string{"resolvectl", "dns", "eth0", "198.18.0.2"})
	})
}

func TestRestoreUntrustedOriginOnlyTouchesLinkLayer(t *testing.T) {
	t.Parallel()

	origins := map[string]DNSOrigin{
		"zero origin":        {},
		"with stale servers": {Servers: []string{"223.5.5.5"}, Trusted: false},
	}
	for name, origin := range origins {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := &fakeDNSCommand{}
			readCalls, setCalls, clearCalls := 0, 0, 0
			ops := linuxDNSOps{
				readOrigin: func() (DNSOrigin, error) {
					readCalls++
					return DNSOrigin{Servers: []string{"9.9.9.9"}, Trusted: true}, nil
				},
				setServers: func([]string) error { setCalls++; return nil },
				clearServers: func() error {
					clearCalls++
					return nil
				},
				run:          rec.run,
				defaultIface: fixedInterface("eth0"),
			}

			err := restoreSysDNSForTun("tun-easyss", origin, ops)
			require.ErrorIs(t, err, ErrDNSOriginUntrusted)
			assert.Zero(t, readCalls, "must not read system nameservers for an untrusted origin")
			assert.Zero(t, setCalls, "must not write any stale servers back")
			assert.Zero(t, clearCalls, "an untrusted origin is not a trusted empty origin")
			assert.Equal(t, [][]string{
				{"resolvectl", "revert", "tun-easyss"},
				{"resolvectl", "default-route", "eth0", "yes"},
			}, rec.commands)
		})
	}

	t.Run("interface lookup failure is reported alongside the untrusted origin", func(t *testing.T) {
		t.Parallel()
		rec := &fakeDNSCommand{}
		ops := linuxDNSOps{
			readOrigin:   func() (DNSOrigin, error) { t.Fatal("must not read nameservers"); return DNSOrigin{}, nil },
			setServers:   func([]string) error { t.Fatal("must not write nameservers"); return nil },
			clearServers: func() error { t.Fatal("must not clear nameservers"); return nil },
			run:          rec.run,
			defaultIface: func() (string, error) { return "", errors.New("no default route") },
		}

		err := restoreSysDNSForTun("tun-easyss", DNSOrigin{}, ops)
		require.ErrorIs(t, err, ErrDNSOriginUntrusted)
		assert.Contains(t, err.Error(), "no default route")
		assert.Equal(t, [][]string{{"resolvectl", "revert", "tun-easyss"}}, rec.commands,
			"revert must still be attempted when the physical interface cannot be found")
	})
}

func TestRestoreTrustedEmptyOriginClearsWithoutSentinel(t *testing.T) {
	t.Parallel()

	t.Run("calls the explicit clear operation instead of set", func(t *testing.T) {
		t.Parallel()
		rec := &fakeDNSCommand{}
		readCalls, setCalls, clearCalls := 0, 0, 0
		ops := linuxDNSOps{
			readOrigin: func() (DNSOrigin, error) {
				readCalls++
				return DNSOrigin{}, nil
			},
			setServers: func([]string) error { setCalls++; return nil },
			clearServers: func() error {
				clearCalls++
				return nil
			},
			run:          rec.run,
			defaultIface: fixedInterface("eth0"),
		}

		require.NoError(t, restoreSysDNSForTun("tun-easyss", DNSOrigin{Trusted: true}, ops))
		assert.Zero(t, readCalls)
		assert.Zero(t, setCalls, "trusted empty must never be written through the set path")
		assert.Equal(t, 1, clearCalls)
		assert.Equal(t, [][]string{
			{"resolvectl", "revert", "tun-easyss"},
			{"resolvectl", "default-route", "eth0", "yes"},
		}, rec.commands)
	})

	contents := map[string]struct {
		file    string
		missing string
	}{
		"removes nameservers written for the tunnel": {
			file:    "# comment\nsearch example.com\nnameserver 10.8.0.1\nnameserver 10.8.0.2\noptions timeout:1\n",
			missing: "10.8.0.",
		},
		"file already without nameservers stays without any": {
			file:    "search example.com\noptions timeout:1\n",
			missing: "",
		},
	}
	for name, tc := range contents {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			path := writeResolvConf(t, tc.file)
			rec := &fakeDNSCommand{}
			d := newTestLinuxDNS(path, rec)

			require.NoError(t, restoreSysDNSForTun("tun-easyss", DNSOrigin{Trusted: true}, d.ops()))

			got, err := os.ReadFile(path)
			require.NoError(t, err)
			text := string(got)
			assert.NotContains(t, text, "nameserver")
			assert.NotContains(t, strings.ToLower(text), "empty",
				"a trusted empty origin must not produce a literal empty nameserver")
			if tc.missing != "" {
				assert.NotContains(t, text, tc.missing)
			}
			assert.Contains(t, text, "search example.com")
			assert.Contains(t, text, "options timeout:1")
			servers, serr := sysDNSServersFromResolvConf(path)
			require.NoError(t, serr)
			assert.Empty(t, servers)
			assert.Equal(t, [][]string{
				{"resolvectl", "revert", "tun-easyss"},
				{"resolvectl", "default-route", "eth0", "yes"},
				{"resolvectl", "dns", "eth0"},
			}, rec.commands, "clear flushes the physical link servers without inventing an empty server argument")
		})
	}
}

func TestRestoreTrustedNonEmptyOriginWritesBack(t *testing.T) {
	t.Parallel()

	origin := DNSOrigin{
		Servers: []string{"223.5.5.5", "119.29.29.29", "2400:3200::1"},
		Trusted: true,
	}

	t.Run("writes servers in origin order and keeps other directives", func(t *testing.T) {
		t.Parallel()
		path := writeResolvConf(t, "# comment\nsearch example.com\nnameserver 10.8.0.1\noptions timeout:1\n")
		rec := &fakeDNSCommand{replies: map[string]string{
			"resolvectl dns eth0": "Link 2 (eth0): 10.8.0.1",
		}}
		d := newTestLinuxDNS(path, rec)

		require.NoError(t, restoreSysDNSForTun("tun-easyss", origin, d.ops()))

		assert.Equal(t, [][]string{
			{"resolvectl", "revert", "tun-easyss"},
			{"resolvectl", "default-route", "eth0", "yes"},
			{"resolvectl", "dns", "eth0"},
			{"resolvectl", "dns", "eth0", "223.5.5.5", "119.29.29.29", "2400:3200::1"},
		}, rec.commands)
		servers, err := sysDNSServersFromResolvConf(path)
		require.NoError(t, err)
		assert.Equal(t, origin.Servers, servers)
		got, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Contains(t, string(got), "# comment")
		assert.Contains(t, string(got), "search example.com")
		assert.Contains(t, string(got), "options timeout:1")
		assert.NotContains(t, string(got), "10.8.0.1")
	})

	t.Run("already matching origin skips the rewrite", func(t *testing.T) {
		t.Parallel()
		path := writeResolvConf(t, "search example.com\nnameserver 10.8.0.1\n")
		before, err := os.ReadFile(path)
		require.NoError(t, err)
		rec := &fakeDNSCommand{replies: map[string]string{
			"resolvectl dns eth0": "Link 2 (eth0): 223.5.5.5 119.29.29.29 2400:3200::1",
		}}
		d := newTestLinuxDNS(path, rec)

		require.NoError(t, restoreSysDNSForTun("tun-easyss", origin, d.ops()))

		assert.Equal(t, [][]string{
			{"resolvectl", "revert", "tun-easyss"},
			{"resolvectl", "default-route", "eth0", "yes"},
			{"resolvectl", "dns", "eth0"},
		}, rec.commands)
		after, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, before, after)
	})

	t.Run("unreadable current state still writes the trusted origin and reports the read error", func(t *testing.T) {
		t.Parallel()
		path := writeResolvConf(t, "nameserver empty\nsearch example.com\n")
		rec := &fakeDNSCommand{errs: map[string]error{
			"resolvectl dns eth0": errors.New("resolvectl not found"),
		}}
		d := newTestLinuxDNS(path, rec)

		err := restoreSysDNSForTun("tun-easyss", origin, d.ops())
		require.Error(t, err, "the failed read must be reported, not silently dropped")
		assert.Contains(t, err.Error(), "is not an IP address")
		assert.Contains(t, rec.commands, []string{"resolvectl", "dns", "eth0", "223.5.5.5", "119.29.29.29", "2400:3200::1"})
		got, rerr := os.ReadFile(path)
		require.NoError(t, rerr)
		assert.NotContains(t, string(got), "empty")
		assert.Contains(t, string(got), "search example.com")
		servers, serr := sysDNSServersFromResolvConf(path)
		require.NoError(t, serr)
		assert.Equal(t, origin.Servers, servers)
	})
}

func TestRestoreTrustedNonEmptyPartialFailuresAreJoined(t *testing.T) {
	t.Parallel()

	origin := DNSOrigin{Servers: []string{"223.5.5.5", "119.29.29.29"}, Trusted: true}

	t.Run("set command failure still writes resolv.conf", func(t *testing.T) {
		t.Parallel()
		errBoom := errors.New("resolvectl: bus error")
		path := writeResolvConf(t, "nameserver 10.8.0.1\nsearch example.com\n")
		rec := &fakeDNSCommand{
			replies: map[string]string{"resolvectl dns eth0": "Link 2 (eth0): 10.8.0.1"},
			errs:    map[string]error{"resolvectl dns eth0 223.5.5.5 119.29.29.29": errBoom},
		}
		d := newTestLinuxDNS(path, rec)

		err := restoreSysDNSForTun("tun-easyss", origin, d.ops())
		require.ErrorIs(t, err, errBoom)
		assert.Contains(t, rec.commands, []string{"resolvectl", "dns", "eth0", "223.5.5.5", "119.29.29.29"})
		servers, rerr := sysDNSServersFromResolvConf(path)
		require.NoError(t, rerr)
		assert.Equal(t, origin.Servers, servers, "the other store is still restored after the command failed")
	})

	t.Run("resolv.conf failure still issues the link command", func(t *testing.T) {
		t.Parallel()
		missing := filepath.Join(t.TempDir(), "missing", "resolv.conf")
		rec := &fakeDNSCommand{replies: map[string]string{
			"resolvectl dns eth0": "Link 2 (eth0): 10.8.0.1",
		}}
		d := newTestLinuxDNS(missing, rec)

		err := restoreSysDNSForTun("tun-easyss", origin, d.ops())
		require.ErrorIs(t, err, fs.ErrNotExist)
		assert.Contains(t, rec.commands, []string{"resolvectl", "dns", "eth0", "223.5.5.5", "119.29.29.29"})
	})

	t.Run("link restore failures are joined without skipping the origin restore", func(t *testing.T) {
		t.Parallel()
		errRevert := errors.New("revert: link vanished")
		errRoute := errors.New("default-route: denied")
		path := writeResolvConf(t, "nameserver 10.8.0.1\n")
		rec := &fakeDNSCommand{
			replies: map[string]string{"resolvectl dns eth0": "Link 2 (eth0): 10.8.0.1"},
			errs: map[string]error{
				"resolvectl revert tun-easyss":      errRevert,
				"resolvectl default-route eth0 yes": errRoute,
			},
		}
		d := newTestLinuxDNS(path, rec)

		err := restoreSysDNSForTun("tun-easyss", origin, d.ops())
		require.ErrorIs(t, err, errRevert)
		require.ErrorIs(t, err, errRoute)
		servers, rerr := sysDNSServersFromResolvConf(path)
		require.NoError(t, rerr)
		assert.Equal(t, origin.Servers, servers, "link failures must not prevent restoring the nameservers")
	})
}

func TestSetTunLinkDNSPinsResolverToTun(t *testing.T) {
	t.Parallel()

	rec := &fakeDNSCommand{}
	d := &linuxDNS{run: rec.run, defaultIface: fixedInterface("eth0")}

	require.NoError(t, d.setTunLinkDNS("tun-easyss", []string{"223.5.5.5"}))

	want := [][]string{
		{"resolvectl", "dns", "tun-easyss", "223.5.5.5"},
		{"resolvectl", "domain", "tun-easyss", "~."},
		{"resolvectl", "default-route", "tun-easyss", "yes"},
		{"resolvectl", "default-route", "eth0", "no"},
	}
	assert.Equal(t, want, rec.commands)
}

func TestEnsureSysDNSForTunReassertsState(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		// reply 是 "resolvectl default-route <link>" 查询返回的内容。
		reply string
		// wantCmds 统计该查询加上所有需要重新应用的命令数。
		wantCmds int
	}{
		// 物理链路仍不在 DNS 默认路由上：TUN 状态完好，只发出了查询。
		{"state in place", "Link 2 (eth0): no", 1},
		// NetworkManager 把 DNS 默认路由交还给了物理链路：解析将再次
		// 绕过隧道，因此需要重新应用状态（查询 + 四条命令）。
		{"physical link took it back", "Link 2 (eth0): yes", 5},
		{"query failed means reassert", "", 5},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := &fakeDNSCommand{replies: map[string]string{
				"resolvectl default-route eth0": tc.reply,
			}}
			d := &linuxDNS{run: rec.run, defaultIface: fixedInterface("eth0")}

			require.NoError(t, d.ensureSysDNSForTun("tun-easyss", []string{"223.5.5.5"}))
			assert.Len(t, rec.commands, tc.wantCmds, "issued %d commands (%v), want %d", len(rec.commands), rec.commands, tc.wantCmds)
		})
	}
}

func TestResolvectlBool(t *testing.T) {
	t.Parallel()

	cases := []struct{ in, want string }{
		{"Link 2 (wlp0s20f3): no", "no"},
		{"Link 2 (wlp0s20f3): yes", "yes"},
		// 链路名称绝不能与答案混淆。
		{"Link 2 (eno1): no", "no"},
		{"Link 2 (eno1): yes", "yes"},
		{"eno1", ""},
		{"", ""},
	}

	for _, tc := range cases {
		assert.Equal(t, tc.want, resolvectlBool(tc.in), "resolvectlBool(%q) = %q, want %q", tc.in, resolvectlBool(tc.in), tc.want)
	}
}
