//go:build darwin || linux

package tunhelper

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nange/easyss/v3/client/proxy"
	"github.com/nange/easyss/v3/client/tun"
	"github.com/nange/easyss/v3/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type helperDNSCall struct {
	device  string
	servers []string
}

type helperRestoreCall struct {
	device string
	origin util.DNSOrigin
}

// fakeHelperOps 记录 helper 生命周期对 DNS/路由/设备的调用；所有依赖都在测试实例里替换，
// 不打开真实 TUN、不执行平台脚本、不读写系统解析器。
type fakeHelperOps struct {
	lockPath      string
	origin        util.DNSOrigin
	readErr       error
	setErr        error
	ensureErr     error
	restoreErr    error
	routeErr      error
	openErr       error
	createErr     error
	routeCleanups int
	openCalls     int
	createCalls   int
	closeCalls    int
	sleepCalls    int
	setCalls      []helperDNSCall
	ensureCalls   []helperDNSCall
	restoreCalls  []helperRestoreCall
}

func (f *fakeHelperOps) ops() ops {
	return ops{
		lockPath: f.lockPath,
		probe:    func(string, string) (string, bool) { return "", false },
		rollback: func(tun.DeviceConfig) error { return nil },
		cleanupRoutes: func(ops, string, *proxy.TunConfig) error {
			f.routeCleanups++
			return f.routeErr
		},
		openDevice: func(string) (int, string, error) {
			f.openCalls++
			if f.openErr != nil {
				return -1, "", f.openErr
			}
			return 42, "tun-easyss-test", nil
		},
		sleep: func(time.Duration) {
			f.sleepCalls++
		},
		closeScript: func(string, tun.ScriptArgs) error {
			f.closeCalls++
			return nil
		},
		createScript: func(string, tun.ScriptArgs) error {
			f.createCalls++
			return f.createErr
		},
		readSysDNS: func() (util.DNSOrigin, error) {
			return f.origin, f.readErr
		},
		setSysDNS: func(device string, servers []string) error {
			f.setCalls = append(f.setCalls, helperDNSCall{device: device, servers: append([]string(nil), servers...)})
			return f.setErr
		},
		ensureSysDNS: func(device string, servers []string) error {
			f.ensureCalls = append(f.ensureCalls, helperDNSCall{device: device, servers: append([]string(nil), servers...)})
			return f.ensureErr
		},
		restoreSysDNS: func(device string, origin util.DNSOrigin) error {
			f.restoreCalls = append(f.restoreCalls, helperRestoreCall{device: device, origin: origin})
			return f.restoreErr
		},
	}
}

func newHelperDNSFixture(t *testing.T, dnsAddr string, f *fakeHelperOps) *tunHelper {
	t.Helper()
	if f.lockPath == "" {
		f.lockPath = filepath.Join(t.TempDir(), "easyss-tun.lock")
	}
	return &tunHelper{
		cfg:    &proxy.TunConfig{Device: "tun-easyss-test", DNSAddr: dnsAddr},
		ops:    f.ops(),
		fd:     -1,
		device: "tun-easyss-test",
	}
}

func startHelperConfigServer(t *testing.T, cfg proxy.TunConfig) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/tun" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(cfg)
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func TestSetupOriginReadFailureRefusesDNSChangeAndDoesNotRestore(t *testing.T) {
	t.Parallel()

	errRead := errors.New("resolvectl and resolv.conf unreadable")
	f := &fakeHelperOps{
		lockPath: filepath.Join(t.TempDir(), "easyss-tun.lock"),
		origin:   util.DNSOrigin{Servers: []string{"223.5.5.5"}, Trusted: true},
		readErr:  errRead,
	}
	h := &tunHelper{fd: -1, ops: f.ops()}

	addr := startHelperConfigServer(t, proxy.TunConfig{Device: "tun-easyss-test", DNSAddr: "198.18.0.2"})
	step, err := h.setup(addr)
	require.NoError(t, err, "setup step %q", step)
	assert.False(t, h.originDNS.Trusted, "a failed origin read must stay untrusted even if the fake returned Trusted=true")
	assert.Empty(t, h.originDNS.Servers)
	assert.False(t, h.dnsChanged)
	assert.Empty(t, f.setCalls)

	step, err = h.configure()
	require.ErrorIs(t, err, util.ErrDNSOriginUntrusted,
		"configure must fail before changing system DNS when the origin is untrusted")
	assert.Equal(t, "configure DNS", step, "the failure step must name DNS, not the create script")
	assert.Zero(t, f.sleepCalls, "an untrusted origin must fail before waiting for or creating the interface")
	assert.Zero(t, f.closeCalls, "an untrusted origin must fail before running the route close script")
	assert.Zero(t, f.createCalls, "an untrusted origin must fail before running the route create script")
	assert.Empty(t, f.setCalls, "no DNS setter may be called for an untrusted origin")
	assert.False(t, h.dnsChanged, "a refused DNS change must not be marked as applied")

	require.NoError(t, h.cleanup())
	assert.Empty(t, f.restoreCalls, "cleanup must not restore DNS that was never changed")
	assert.Equal(t, 1, f.routeCleanups, "route cleanup still runs for the device created by setup")
}

func TestSetupFailureLeavesDNSUnchanged(t *testing.T) {
	t.Parallel()

	errDevice := errors.New("open tun device: permission denied")
	f := &fakeHelperOps{
		lockPath: filepath.Join(t.TempDir(), "easyss-tun.lock"),
		origin:   util.DNSOrigin{Servers: []string{"223.5.5.5"}, Trusted: true},
		openErr:  errDevice,
	}
	h := &tunHelper{fd: -1, ops: f.ops()}

	addr := startHelperConfigServer(t, proxy.TunConfig{Device: "tun-easyss-test", DNSAddr: "198.18.0.2"})
	step, err := h.setup(addr)
	require.ErrorIs(t, err, errDevice)
	assert.Equal(t, "open tun device", step)
	assert.True(t, h.originDNS.Trusted, "the origin was read before the device failure")
	assert.False(t, h.dnsChanged)
	assert.Empty(t, f.setCalls)
	assert.Nil(t, h.lockFile, "setup failure releases the control lock")
	require.NoError(t, h.cleanup())
	assert.Empty(t, f.restoreCalls)
}

func TestConfigureDNSWithEmptyDNSAddrNeitherSetsNorRestores(t *testing.T) {
	t.Parallel()

	f := &fakeHelperOps{origin: util.DNSOrigin{Servers: []string{"223.5.5.5"}, Trusted: true}}
	h := newHelperDNSFixture(t, "", f)
	h.originDNS = f.origin

	require.NoError(t, h.configureDNS())
	assert.Empty(t, f.setCalls, "DNSAddr empty must not configure system DNS")
	assert.False(t, h.dnsChanged)

	require.NoError(t, h.cleanup())
	assert.Empty(t, f.restoreCalls, "DNSAddr empty must not restore system DNS")
}

func TestConfigureDNSWithUnsetOriginAndNoDNSAddrDoesNothing(t *testing.T) {
	t.Parallel()

	f := &fakeHelperOps{}
	h := newHelperDNSFixture(t, "", f)

	require.NoError(t, h.configureDNS(), "with no DNSAddr the trusted origin state is irrelevant")
	assert.Empty(t, f.setCalls)
	require.NoError(t, h.cleanup())
	assert.Empty(t, f.restoreCalls)
}

func TestConfigureDNSWithTrustedEmptyOriginIsAllowedAndRestored(t *testing.T) {
	t.Parallel()

	f := &fakeHelperOps{origin: util.DNSOrigin{Trusted: true}}
	h := newHelperDNSFixture(t, "198.18.0.2", f)
	h.originDNS = util.DNSOrigin{Trusted: true}

	require.NoError(t, h.configureDNS(), "a trusted empty origin must allow configuring TUN DNS")
	require.Len(t, f.setCalls, 1)
	assert.Equal(t, "tun-easyss-test", f.setCalls[0].device)
	assert.Equal(t, []string{"198.18.0.2"}, f.setCalls[0].servers)
	assert.True(t, h.dnsChanged)

	require.NoError(t, h.cleanup())
	require.Len(t, f.restoreCalls, 1, "cleanup must restore a trusted empty origin")
	assert.Equal(t, "tun-easyss-test", f.restoreCalls[0].device)
	assert.Equal(t, util.DNSOrigin{Trusted: true}, f.restoreCalls[0].origin,
		"the trusted-empty state must reach the restore operation intact")
}

func TestConfigureDNSPartialFailureStillRestoresOnCleanup(t *testing.T) {
	t.Parallel()

	errSet := errors.New("resolvectl dns: failed")
	f := &fakeHelperOps{
		origin: util.DNSOrigin{Servers: []string{"223.5.5.5"}, Trusted: true},
		setErr: errSet,
	}
	h := newHelperDNSFixture(t, "198.18.0.2", f)
	h.originDNS = f.origin

	err := h.configureDNS()
	require.ErrorIs(t, err, errSet)
	assert.True(t, h.dnsChanged, "a failed set may already have modified one store")
	require.Len(t, f.setCalls, 1)

	require.NoError(t, h.cleanup())
	require.Len(t, f.restoreCalls, 1, "cleanup must still restore after a partially failed set")
	assert.Equal(t, util.DNSOrigin{Servers: []string{"223.5.5.5"}, Trusted: true}, f.restoreCalls[0].origin)
}

func TestConfigureContinuesAfterSetterFailureAndCleanupRestores(t *testing.T) {
	t.Parallel()

	errSet := errors.New("resolvectl: command not found")
	f := &fakeHelperOps{
		origin: util.DNSOrigin{Servers: []string{"223.5.5.5"}, Trusted: true},
		setErr: errSet,
	}
	h := newHelperDNSFixture(t, "198.18.0.2", f)
	h.originDNS = f.origin

	step, err := h.configure()
	require.NoError(t, err, "a failed link store must not fail TUN startup: resolv.conf may already carry the resolver")
	assert.Empty(t, step)
	assert.Equal(t, 1, f.sleepCalls)
	assert.Equal(t, 1, f.closeCalls)
	assert.Equal(t, 1, f.createCalls, "route setup must still run before the DNS step")
	require.Len(t, f.setCalls, 1, "the DNS setter must still be attempted exactly once")
	assert.True(t, h.dnsChanged, "a failed setter may have partially modified DNS and must remain marked for restore")
	assert.Empty(t, f.restoreCalls, "restore happens on cleanup, not during configure")

	require.NoError(t, h.cleanup())
	require.Len(t, f.restoreCalls, 1, "cleanup must still restore after a partially failed setter")
	assert.Equal(t, util.DNSOrigin{Servers: []string{"223.5.5.5"}, Trusted: true}, f.restoreCalls[0].origin)
}

func TestCleanupReturnsRestoreErrorAndIsIdempotent(t *testing.T) {
	t.Parallel()

	errRestore := errors.New("restore system dns: resolv.conf is read-only")
	f := &fakeHelperOps{
		origin:     util.DNSOrigin{Servers: []string{"223.5.5.5"}, Trusted: true},
		restoreErr: errRestore,
	}
	h := newHelperDNSFixture(t, "198.18.0.2", f)
	h.originDNS = f.origin
	require.NoError(t, h.configureDNS())

	err := h.cleanup()
	require.ErrorIs(t, err, errRestore, "cleanup must return the restore failure so the caller can log it")
	require.Len(t, f.restoreCalls, 1)
	assert.Equal(t, 1, f.routeCleanups)

	require.NoError(t, h.cleanup(), "a second cleanup must be a no-op")
	assert.Len(t, f.restoreCalls, 1, "restore must run at most once per session")
	assert.Equal(t, 1, f.routeCleanups, "route cleanup must run at most once per session")
}

func TestCleanupAfterSendFDFailureWithoutDNSChangeDoesNotRestore(t *testing.T) {
	t.Parallel()

	f := &fakeHelperOps{
		origin:     util.DNSOrigin{Servers: []string{"223.5.5.5"}, Trusted: true},
		restoreErr: errors.New("restore must not be called"),
	}
	h := newHelperDNSFixture(t, "", f)
	h.originDNS = f.origin
	h.fd = 42

	err := h.sendFD(filepath.Join(t.TempDir(), "missing.sock"))
	require.Error(t, err)
	assert.False(t, h.fdSent)
	require.NoError(t, h.cleanup(), "a send failure before any DNS change must not trigger restore")
	assert.Empty(t, f.restoreCalls)
}

func TestCleanupAlsoRestoresWhenRouteCleanupFails(t *testing.T) {
	t.Parallel()

	errRoute := errors.New("TUN routes still present after cleanup")
	errRestore := errors.New("restore failed")
	f := &fakeHelperOps{
		origin:     util.DNSOrigin{Servers: []string{"223.5.5.5"}, Trusted: true},
		routeErr:   errRoute,
		restoreErr: errRestore,
	}
	h := newHelperDNSFixture(t, "198.18.0.2", f)
	h.originDNS = f.origin
	require.NoError(t, h.configureDNS())

	err := h.cleanup()
	require.ErrorIs(t, err, errRoute)
	require.ErrorIs(t, err, errRestore)
	require.Len(t, f.restoreCalls, 1, "route cleanup failure must not skip DNS restore")
}
