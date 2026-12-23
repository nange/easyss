package sysproxy

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	wsysproxy "github.com/wzshiming/sysproxy"
)

// fakeDesktop 记录全量写入的系统代理设置，替代真正的 wsysproxy.Set，测试不触碰本机配置。
type fakeDesktop struct {
	mu       sync.Mutex
	settings wsysproxy.Settings
	setCalls []wsysproxy.Settings
	setErr   error
	onSet    func(call int, store *wsysproxy.Settings, desired wsysproxy.Settings) error
}

func (f *fakeDesktop) set(desired wsysproxy.Settings) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.setCalls = append(f.setCalls, cloneDesktopSettings(desired))
	if f.onSet != nil {
		return f.onSet(len(f.setCalls), &f.settings, cloneDesktopSettings(desired))
	}
	if f.setErr != nil {
		return f.setErr
	}
	f.settings = cloneDesktopSettings(desired)
	return nil
}

func (f *fakeDesktop) current() wsysproxy.Settings {
	f.mu.Lock()
	defer f.mu.Unlock()

	return cloneDesktopSettings(f.settings)
}

func (f *fakeDesktop) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.setCalls)
}

func cloneDesktopSettings(settings wsysproxy.Settings) wsysproxy.Settings {
	settings.NoProxy = slices.Clone(settings.NoProxy)
	return settings
}

func newFakeDesktopState(t *testing.T, fake *fakeDesktop) *State {
	t.Helper()

	state := newTestState(t)
	state.setDesktop = fake.set
	return state
}

func enabledDesktopSettings(addr string) wsysproxy.Settings {
	return wsysproxy.Settings{
		HTTP:    addr,
		HTTPS:   addr,
		NoProxy: []string{"localhost", "127.0.0.1", "::1"},
	}
}

func requireDesktopSettings(t *testing.T, got, want wsysproxy.Settings) {
	t.Helper()

	msg := "desktop settings = %+v, want %+v"
	require.Equal(t, want.HTTP, got.HTTP, msg, got, want)
	require.Equal(t, want.HTTPS, got.HTTPS, msg, got, want)
	require.Equal(t, want.SOCKS, got.SOCKS, msg, got, want)
	require.Equal(t, want.FTP, got.FTP, msg, got, want)
	require.Equal(t, want.PAC, got.PAC, msg, got, want)
	require.Equal(t, want.AutoDetect, got.AutoDetect, msg, got, want)
	require.Len(t, got.NoProxy, len(want.NoProxy), msg, got, want)
	for i, bypass := range want.NoProxy {
		require.Equal(t, bypass, got.NoProxy[i], msg, got, want)
	}
}

func TestEnableWritesFullDesktopSettingsAndDisableClears(t *testing.T) {
	t.Parallel()

	const addr = "127.0.0.1:5080"
	fake := &fakeDesktop{settings: wsysproxy.Settings{
		HTTP: "old-http.example:8080", HTTPS: "old-https.example:8443",
		SOCKS: "old-socks.example:1080", FTP: "old-ftp.example:2121",
		PAC: "http://old-pac.example/proxy.pac", NoProxy: []string{"old-bypass.example"},
		AutoDetect: true,
	}}
	state := newFakeDesktopState(t, fake)

	err := state.Enable(addr)
	require.NoError(t, err, "Enable")
	requireDesktopSettings(t, fake.current(), enabledDesktopSettings(addr))

	err = state.Disable()
	require.NoError(t, err, "Disable")
	requireDesktopSettings(t, fake.current(), wsysproxy.Settings{})
	got := fake.callCount()
	require.Equal(t, 2, got, "desktop Set calls = %d, want 2", got)
}

func TestEnableDesktopFailureWithoutSessionEnvIsResidual(t *testing.T) {
	t.Parallel()

	writeErr := errors.New("registry locked")
	fake := &fakeDesktop{setErr: writeErr}
	state := newFakeDesktopState(t, fake)

	err := state.Enable("127.0.0.1:5080")
	require.ErrorIs(t, err, ErrResidual, "Enable = %v, want ErrResidual", err)
	require.ErrorIs(t, err, writeErr, "Enable = %v, want the desktop Set error wrapped", err)
	got := fake.callCount()
	require.Equal(t, 1, got, "desktop Set calls = %d, want 1", got)
}

// 从未启用系统代理的实例只做收尾调用，不得清空用户已有的代理设置。
func TestDisableWithoutTakeoverDoesNotWriteDesktop(t *testing.T) {
	t.Parallel()

	original := wsysproxy.Settings{
		HTTP: "user-http.example:8080", HTTPS: "user-https.example:8443",
		SOCKS: "user-socks.example:1080", PAC: "http://pac.example/proxy.pac",
		NoProxy: []string{"user-bypass.example"}, AutoDetect: true,
	}
	fake := &fakeDesktop{settings: original}
	state := newFakeDesktopState(t, fake)

	err := state.Disable()
	require.NoError(t, err, "Disable")
	require.Zero(t, fake.callCount(), "desktop Set calls = %d, want none without a preceding Enable", fake.callCount())
	requireDesktopSettings(t, fake.current(), original)
}

func TestDisableReportsDesktopFailureAfterTakeover(t *testing.T) {
	t.Parallel()

	const addr = "127.0.0.1:5080"
	closeErr := errors.New("registry locked")
	fake := &fakeDesktop{}
	state := newFakeDesktopState(t, fake)
	err := state.Enable(addr)
	require.NoError(t, err, "Enable")
	fake.setErr = closeErr

	err = state.Disable()
	require.ErrorIs(t, err, closeErr, "Disable = %v, want desktop Set error", err)
	got := fake.callCount()
	require.Equal(t, 2, got, "desktop Set calls = %d, want enable and clear attempts", got)

	fake.setErr = nil
	err = state.Disable()
	require.NoError(t, err, "retry Disable")
	requireDesktopSettings(t, fake.current(), wsysproxy.Settings{})
}

// 开启部分写入返回 ErrResidual 后，退出清理失败仍必须上报并保留重试。
func TestDisableReportsFailureAndRetriesAfterResidualEnable(t *testing.T) {
	t.Parallel()

	writeErr := errors.New("registry locked")
	closeErr := errors.New("registry still locked")
	fake := &fakeDesktop{}
	fake.onSet = func(call int, store *wsysproxy.Settings, desired wsysproxy.Settings) error {
		switch call {
		case 1:
			store.HTTP = desired.HTTP
			return writeErr
		case 2:
			return closeErr
		default:
			*store = cloneDesktopSettings(desired)
			return nil
		}
	}
	state := newFakeDesktopState(t, fake)

	err := state.Enable("127.0.0.1:5080")
	require.ErrorIs(t, err, ErrResidual, "Enable = %v, want ErrResidual wrapping the desktop Set error", err)
	require.ErrorIs(t, err, writeErr, "Enable = %v, want ErrResidual wrapping the desktop Set error", err)
	got := fake.callCount()
	require.Equal(t, 1, got, "desktop Set calls = %d, want 1", got)

	err = state.Disable()
	require.ErrorIs(t, err, closeErr, "Disable = %v, want the failed cleanup reported", err)
	got = fake.callCount()
	require.Equal(t, 2, got, "desktop Set calls after failed cleanup = %d, want 2", got)

	err = state.Disable()
	require.NoError(t, err, "retry Disable")
	got = fake.callCount()
	require.Equal(t, 3, got, "desktop Set calls after retry = %d, want 3", got)
	requireDesktopSettings(t, fake.current(), wsysproxy.Settings{})
}

// 完整的 Enable/Disable 必须串行：第一次写入阻塞时，后续关闭不得绕过锁先完成。
func TestEnableDisableSerializesDesktopWrites(t *testing.T) {
	t.Parallel()

	const addr = "127.0.0.1:5080"
	fake := &fakeDesktop{}
	entered := make(chan struct{})
	release := make(chan struct{})
	fake.onSet = func(call int, store *wsysproxy.Settings, desired wsysproxy.Settings) error {
		if call == 1 {
			close(entered)
			<-release
		}
		*store = cloneDesktopSettings(desired)
		return nil
	}
	state := newFakeDesktopState(t, fake)

	enableDone := make(chan error, 1)
	go func() { enableDone <- state.Enable(addr) }()
	<-entered

	disableDone := make(chan error, 1)
	go func() { disableDone <- state.Disable() }()
	select {
	case err := <-disableDone:
		require.Failf(t, "Disable completed while Enable still held the operation", "%v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)

	for name, done := range map[string]chan error{"Enable": enableDone, "Disable": disableDone} {
		select {
		case err := <-done:
			require.NoError(t, err, "%s", name)
		case <-time.After(2 * time.Second):
			require.Fail(t, name+" did not finish")
		}
	}
	requireDesktopSettings(t, fake.current(), wsysproxy.Settings{})
}
