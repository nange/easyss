package tun

import (
	"errors"
	"testing"

	"github.com/nange/easyss/v3/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type dnsSetForTunCall struct {
	device  string
	servers []string
}

type dnsRestoreCall struct {
	device string
	origin util.DNSOrigin
}

// fakeDNSPlatform 记录 Manager 对 DNS 平台的每次调用；所有方法只返回预置结果，不触碰真实 DNS。
type fakeDNSPlatform struct {
	kind         ScriptPlatform
	readOrigin   util.DNSOrigin
	readErr      error
	setErr       error
	setForTunErr error
	restoreErr   error

	readCalls      int
	setCalls       [][]string
	setForTunCalls []dnsSetForTunCall
	restoreCalls   []dnsRestoreCall
}

func (f *fakeDNSPlatform) platform() dnsPlatform {
	return dnsPlatform{
		kind: f.kind,
		readOrigin: func() (util.DNSOrigin, error) {
			f.readCalls++
			return f.readOrigin, f.readErr
		},
		setSysDNS: func(servers []string) error {
			f.setCalls = append(f.setCalls, append([]string(nil), servers...))
			return f.setErr
		},
		setForTun: func(device string, servers []string) error {
			f.setForTunCalls = append(f.setForTunCalls, dnsSetForTunCall{device: device, servers: append([]string(nil), servers...)})
			return f.setForTunErr
		},
		restore: func(device string, origin util.DNSOrigin) error {
			f.restoreCalls = append(f.restoreCalls, dnsRestoreCall{device: device, origin: origin})
			return f.restoreErr
		},
	}
}

// newDNSManager 直接构造只带 DNS 依赖的 Manager：不调用 New 的网关探测，也不启动引擎或打开 TUN。
func newDNSManager(dnsServer string, f *fakeDNSPlatform) *Manager {
	m := &Manager{
		cfg:  Config{Socks5Addr: "socks5://127.0.0.1:1", Device: "tun-easyss-test", DNSServer: dnsServer},
		dev:  DeviceConfig{Device: "tun-easyss-test"},
		plat: noopPlatform(),
	}
	m.plat.dns = f.platform()
	m.plat.saveDNS = func(m *Manager) error { return m.saveAndSetDNSStep() }
	m.plat.restoreDNS = func(m *Manager) error { return m.restoreDNSStep() }
	return m
}

func TestSaveDNSStepLinuxTrustedEmptyOriginStillSetsTunDNS(t *testing.T) {
	t.Parallel()

	f := &fakeDNSPlatform{kind: PlatformLinux, readOrigin: util.DNSOrigin{Trusted: true}}
	m := newDNSManager("198.18.0.2", f)

	require.NoError(t, m.saveAndSetDNSStep())
	require.Equal(t, 1, f.readCalls)
	assert.Equal(t, []dnsSetForTunCall{{device: "tun-easyss-test", servers: []string{"198.18.0.2"}}}, f.setForTunCalls,
		"a known-empty origin must still allow configuring the TUN resolver")
	assert.Empty(t, f.setCalls, "Linux sets TUN DNS through the link-aware path, not the plain setter")
	assert.True(t, m.dnsChanged)
	assert.Equal(t, util.DNSOrigin{Trusted: true}, m.originDNS)

	require.NoError(t, m.restoreDNSStep())
	require.Len(t, f.restoreCalls, 1)
	assert.Equal(t, "tun-easyss-test", f.restoreCalls[0].device)
	assert.Equal(t, util.DNSOrigin{Trusted: true}, f.restoreCalls[0].origin,
		"a trusted empty origin must reach the platform restore with its trust state intact")
}

func TestSaveDNSStepLinuxKnownNonEmptyOrigin(t *testing.T) {
	t.Parallel()

	origin := util.DNSOrigin{Servers: []string{"223.5.5.5", "119.29.29.29"}, Trusted: true}
	f := &fakeDNSPlatform{kind: PlatformLinux, readOrigin: origin}
	m := newDNSManager("198.18.0.2", f)

	require.NoError(t, m.saveAndSetDNSStep())
	assert.Equal(t, origin, m.originDNS)
	assert.True(t, m.dnsChanged)
	assert.Len(t, f.setForTunCalls, 1)

	require.NoError(t, m.restoreDNSStep())
	require.Len(t, f.restoreCalls, 1)
	assert.Equal(t, origin, f.restoreCalls[0].origin)
}

func TestSaveDNSStepUnknownOriginDoesNotTouchSystemDNS(t *testing.T) {
	t.Parallel()

	errRead := errors.New("resolvectl and resolv.conf unreadable")
	cases := []struct {
		name      string
		readErr   error
		readValue util.DNSOrigin
		wantErr   error
	}{
		{name: "read failure", readErr: errRead, readValue: util.DNSOrigin{Servers: []string{"9.9.9.9"}, Trusted: true}, wantErr: errRead},
		{name: "untrusted origin", readValue: util.DNSOrigin{Servers: []string{"9.9.9.9"}, Trusted: false}, wantErr: util.ErrDNSOriginUntrusted},
	}
	for _, kind := range []ScriptPlatform{PlatformLinux, PlatformDarwin} {
		for _, tc := range cases {
			t.Run(string(kind)+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				f := &fakeDNSPlatform{kind: kind, readOrigin: tc.readValue, readErr: tc.readErr}
				m := newDNSManager("198.18.0.2", f)

				err := m.saveAndSetDNSStep()
				require.ErrorIs(t, err, tc.wantErr)
				assert.Equal(t, 1, f.readCalls)
				assert.Empty(t, f.setForTunCalls, "an untrusted origin must not reach the TUN setter")
				assert.Empty(t, f.setCalls, "an untrusted origin must not reach the plain setter")
				assert.False(t, m.dnsChanged)
				assert.False(t, m.originDNS.Trusted)
				assert.Empty(t, m.originDNS.Servers, "a failed read must not store servers for later restore")

				require.NoError(t, m.restoreDNSStep())
				assert.Empty(t, f.restoreCalls, "nothing was modified, so restore must not run")
			})
		}
	}
}

func TestSaveDNSStepWithoutDNSServerSkipsEverything(t *testing.T) {
	t.Parallel()

	for _, kind := range []ScriptPlatform{PlatformLinux, PlatformDarwin} {
		t.Run(string(kind), func(t *testing.T) {
			t.Parallel()

			f := &fakeDNSPlatform{kind: kind, readOrigin: util.DNSOrigin{Servers: []string{"223.5.5.5"}, Trusted: true}}
			m := newDNSManager("", f)

			require.NoError(t, m.saveAndSetDNSStep())
			assert.Zero(t, f.readCalls, "no server to set means no need to read an origin")
			assert.Empty(t, f.setForTunCalls)
			assert.Empty(t, f.setCalls)
			assert.False(t, m.dnsChanged)
			assert.Equal(t, util.DNSOrigin{}, m.originDNS)

			require.NoError(t, m.restoreDNSStep())
			assert.Empty(t, f.restoreCalls)
		})
	}
}

func TestSaveDNSStepDarwinSemantics(t *testing.T) {
	t.Parallel()

	t.Run("existing custom DNS is left alone", func(t *testing.T) {
		t.Parallel()

		f := &fakeDNSPlatform{
			kind:       PlatformDarwin,
			readOrigin: util.DNSOrigin{Servers: []string{"192.168.1.1"}, Trusted: true},
		}
		m := newDNSManager("198.18.0.2", f)

		require.NoError(t, m.saveAndSetDNSStep())
		assert.Equal(t, 1, f.readCalls)
		assert.Empty(t, f.setCalls, "Darwin only overrides DNS that has no custom servers")
		assert.Empty(t, f.setForTunCalls)
		assert.False(t, m.dnsChanged)

		require.NoError(t, m.restoreDNSStep())
		assert.Empty(t, f.restoreCalls)
	})

	t.Run("trusted empty origin is set and marked", func(t *testing.T) {
		t.Parallel()

		f := &fakeDNSPlatform{kind: PlatformDarwin, readOrigin: util.DNSOrigin{Trusted: true}}
		m := newDNSManager("198.18.0.2", f)

		require.NoError(t, m.saveAndSetDNSStep())
		assert.Equal(t, [][]string{{"198.18.0.2"}}, f.setCalls)
		assert.Empty(t, f.setForTunCalls)
		assert.True(t, m.dnsChanged)
		assert.Equal(t, util.DNSOrigin{Trusted: true}, m.originDNS)

		require.NoError(t, m.restoreDNSStep())
		require.Len(t, f.restoreCalls, 1)
		assert.Equal(t, util.DNSOrigin{Trusted: true}, f.restoreCalls[0].origin)
	})
}

func TestSaveDNSStepPartialFailureStillRestores(t *testing.T) {
	t.Parallel()

	errSet := errors.New("resolvectl dns: failed")
	errRestore := errors.New("restore: resolv.conf is read-only")

	t.Run("linux TUN set failure", func(t *testing.T) {
		t.Parallel()

		origin := util.DNSOrigin{Servers: []string{"223.5.5.5"}, Trusted: true}
		f := &fakeDNSPlatform{kind: PlatformLinux, readOrigin: origin, setForTunErr: errSet}
		m := newDNSManager("198.18.0.2", f)

		err := m.saveAndSetDNSStep()
		require.ErrorIs(t, err, errSet)
		assert.True(t, m.dnsChanged, "a failed set may already have written one storage")
		assert.Equal(t, origin, m.originDNS)
		assert.Len(t, f.setForTunCalls, 1)

		f.restoreErr = errRestore
		err = m.restoreDNSStep()
		require.ErrorIs(t, err, errRestore)
		require.Len(t, f.restoreCalls, 1, "partial modification must still trigger restore")
		assert.Equal(t, origin, f.restoreCalls[0].origin)
	})

	t.Run("darwin set failure", func(t *testing.T) {
		t.Parallel()

		f := &fakeDNSPlatform{kind: PlatformDarwin, readOrigin: util.DNSOrigin{Trusted: true}, setErr: errSet}
		m := newDNSManager("198.18.0.2", f)

		err := m.saveAndSetDNSStep()
		require.ErrorIs(t, err, errSet)
		assert.True(t, m.dnsChanged)
		assert.Equal(t, util.DNSOrigin{Trusted: true}, m.originDNS)
		assert.Equal(t, [][]string{{"198.18.0.2"}}, f.setCalls)

		require.NoError(t, m.restoreDNSStep())
		require.Len(t, f.restoreCalls, 1)
		assert.Equal(t, util.DNSOrigin{Trusted: true}, f.restoreCalls[0].origin)
	})
}

func TestRestoreDNSStepPropagatesPlatformError(t *testing.T) {
	t.Parallel()

	errRestore := errors.New("restore failed")
	f := &fakeDNSPlatform{
		kind:       PlatformLinux,
		readOrigin: util.DNSOrigin{Servers: []string{"223.5.5.5"}, Trusted: true},
		restoreErr: errRestore,
	}
	m := newDNSManager("198.18.0.2", f)
	require.NoError(t, m.saveAndSetDNSStep())

	err := m.restoreDNSStep()
	require.ErrorIs(t, err, errRestore)
	assert.Len(t, f.restoreCalls, 1)
}

func TestRestoreDarwinSysDNSSemantics(t *testing.T) {
	t.Parallel()

	t.Run("trusted empty writes the Empty sentinel", func(t *testing.T) {
		t.Parallel()

		readCalls := 0
		var setCalls [][]string
		read := func() (util.DNSOrigin, error) {
			readCalls++
			return util.DNSOrigin{}, nil
		}
		set := func(servers []string) error {
			setCalls = append(setCalls, append([]string(nil), servers...))
			return nil
		}

		require.NoError(t, restoreDarwinSysDNS(util.DNSOrigin{Trusted: true}, read, set))
		assert.Zero(t, readCalls)
		assert.Equal(t, [][]string{{"empty"}}, setCalls,
			"macOS keeps the networksetup Empty sentinel for clearing DHCP-provided DNS")
	})

	t.Run("matching non-empty origin skips the write", func(t *testing.T) {
		t.Parallel()

		origin := util.DNSOrigin{Servers: []string{"223.5.5.5"}, Trusted: true}
		readCalls := 0
		var setCalls [][]string
		read := func() (util.DNSOrigin, error) {
			readCalls++
			return origin, nil
		}
		set := func(servers []string) error {
			setCalls = append(setCalls, servers)
			return nil
		}

		require.NoError(t, restoreDarwinSysDNS(origin, read, set))
		assert.Equal(t, 1, readCalls)
		assert.Empty(t, setCalls)
	})

	t.Run("different non-empty origin is written back", func(t *testing.T) {
		t.Parallel()

		origin := util.DNSOrigin{Servers: []string{"223.5.5.5", "119.29.29.29"}, Trusted: true}
		var setCalls [][]string
		read := func() (util.DNSOrigin, error) {
			return util.DNSOrigin{Servers: []string{"192.168.1.1"}, Trusted: true}, nil
		}
		set := func(servers []string) error {
			setCalls = append(setCalls, append([]string(nil), servers...))
			return nil
		}

		require.NoError(t, restoreDarwinSysDNS(origin, read, set))
		assert.Equal(t, [][]string{{"223.5.5.5", "119.29.29.29"}}, setCalls)
	})

	t.Run("untrusted origin touches nothing and reports the error", func(t *testing.T) {
		t.Parallel()

		read := func() (util.DNSOrigin, error) {
			t.Fatal("must not read DNS for an untrusted origin")
			return util.DNSOrigin{}, nil
		}
		set := func([]string) error {
			t.Fatal("must not write DNS for an untrusted origin")
			return nil
		}

		err := restoreDarwinSysDNS(util.DNSOrigin{Servers: []string{"223.5.5.5"}, Trusted: false}, read, set)
		require.ErrorIs(t, err, util.ErrDNSOriginUntrusted)
	})
}

func TestConfigureLocalDeviceMarksDNSTouchedOnlyWhenModified(t *testing.T) {
	t.Parallel()

	errRead := errors.New("read failed")
	errSet := errors.New("set failed")
	cases := []struct {
		name        string
		dnsServer   string
		dns         *fakeDNSPlatform
		wantTouched bool
		wantSet     int
	}{
		{
			name:        "empty DNS server",
			dnsServer:   "",
			dns:         &fakeDNSPlatform{kind: PlatformLinux, readOrigin: util.DNSOrigin{Servers: []string{"223.5.5.5"}, Trusted: true}},
			wantTouched: false,
		},
		{
			name:        "origin read failure",
			dnsServer:   "198.18.0.2",
			dns:         &fakeDNSPlatform{kind: PlatformLinux, readErr: errRead},
			wantTouched: false,
		},
		{
			name:        "origin untrusted",
			dnsServer:   "198.18.0.2",
			dns:         &fakeDNSPlatform{kind: PlatformLinux, readOrigin: util.DNSOrigin{Servers: []string{"223.5.5.5"}, Trusted: false}},
			wantTouched: false,
		},
		{
			name:        "set partially failed",
			dnsServer:   "198.18.0.2",
			dns:         &fakeDNSPlatform{kind: PlatformLinux, readOrigin: util.DNSOrigin{Servers: []string{"223.5.5.5"}, Trusted: true}, setForTunErr: errSet},
			wantTouched: true, wantSet: 1,
		},
		{
			name:        "set succeeded for trusted empty origin",
			dnsServer:   "198.18.0.2",
			dns:         &fakeDNSPlatform{kind: PlatformLinux, readOrigin: util.DNSOrigin{Trusted: true}},
			wantTouched: true, wantSet: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			m := newDNSManager(tc.dnsServer, tc.dns)
			m.plat.createDev = func(*Manager) error { return nil }

			require.NoError(t, m.configureLocalDevice())
			assert.Equal(t, tc.wantTouched, m.dnsTouched, "dnsTouched must mirror whether DNS could have been modified")
			assert.Len(t, tc.dns.setForTunCalls, tc.wantSet)
			assert.Empty(t, tc.dns.setCalls)
		})
	}
}
