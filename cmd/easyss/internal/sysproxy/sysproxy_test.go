package sysproxy

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	wsysproxy "github.com/wzshiming/sysproxy"
)

// fakeDesktop 是内存中的系统代理设置，替代 wsysproxy.Get/Set；测试不触碰运行机器的
// 真实系统代理。onGet/onSet 按调用序号（从 1 开始）替换默认读写行为，用于模拟失败。
type fakeDesktop struct {
	mu       sync.Mutex
	settings wsysproxy.Settings
	getCalls int
	setCalls []wsysproxy.Settings
	getErr   error
	setErr   error
	onGet    func(call int, store wsysproxy.Settings) (wsysproxy.Settings, error)
	onSet    func(call int, store *wsysproxy.Settings, desired wsysproxy.Settings) error
}

func newFakeDesktop(initial wsysproxy.Settings) *fakeDesktop {
	return &fakeDesktop{settings: cloneSettings(initial)}
}

func (f *fakeDesktop) get() (wsysproxy.Settings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.getCalls++
	if f.onGet != nil {
		return f.onGet(f.getCalls, cloneSettings(f.settings))
	}
	if f.getErr != nil {
		return wsysproxy.Settings{}, f.getErr
	}
	return cloneSettings(f.settings), nil
}

func (f *fakeDesktop) set(desired wsysproxy.Settings) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.setCalls = append(f.setCalls, cloneSettings(desired))
	if f.onSet != nil {
		return f.onSet(len(f.setCalls), &f.settings, cloneSettings(desired))
	}
	if f.setErr != nil {
		return f.setErr
	}
	f.settings = cloneSettings(desired)
	return nil
}

func (f *fakeDesktop) current() wsysproxy.Settings {
	f.mu.Lock()
	defer f.mu.Unlock()

	return cloneSettings(f.settings)
}

func (f *fakeDesktop) getCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.getCalls
}

func (f *fakeDesktop) setCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.setCalls)
}

func (f *fakeDesktop) setCall(index int) wsysproxy.Settings {
	f.mu.Lock()
	defer f.mu.Unlock()

	return cloneSettings(f.setCalls[index])
}

func newFakeDesktopState(t *testing.T, fake *fakeDesktop) *State {
	t.Helper()

	state := newTestState(t)
	state.desktop = desktopProxy{get: fake.get, set: fake.set}
	return state
}

func fullDesktopSettings() wsysproxy.Settings {
	return wsysproxy.Settings{
		HTTP:       "proxy.example:8080",
		HTTPS:      "secure.example:8443",
		SOCKS:      "socks.example:1080",
		FTP:        "ftp.example:2121",
		PAC:        "http://pac.example/proxy.pac",
		NoProxy:    []string{"localhost", ".corp.example"},
		AutoDetect: true,
	}
}

func requireSettingsEqual(t *testing.T, got, want wsysproxy.Settings, what string) {
	t.Helper()

	if !settingsEqual(got, want) {
		t.Fatalf("%s = %+v, want %+v", what, got, want)
	}
}

func TestEnableTakesOverAllDesktopSettingsAndDisableRestores(t *testing.T) {
	t.Parallel()

	original := fullDesktopSettings()
	fake := newFakeDesktop(original)
	state := newFakeDesktopState(t, fake)
	const addr = "127.0.0.1:5080"

	if err := state.Enable(addr); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	wantEnabled := wsysproxy.Settings{HTTP: addr, HTTPS: addr, NoProxy: slices.Clone(original.NoProxy)}
	requireSettingsEqual(t, fake.current(), wantEnabled, "enabled desktop settings")

	if err := state.Disable(addr); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	requireSettingsEqual(t, fake.current(), original, "restored desktop settings")

	sets := fake.setCallCount()
	if err := state.Disable("127.0.0.1:9999"); err != nil {
		t.Fatalf("Disable without snapshot: %v", err)
	}
	if got := fake.setCallCount(); got != sets {
		t.Fatalf("set calls after snapshot cleared = %d, want %d", got, sets)
	}
}

// 快照必须持有独立于 Set 入参的 NoProxy；系统实现若保留并就地改写传入切片，退出仍要恢复基线。
func TestSnapshotNoProxyIsIndependentOfWrittenSlice(t *testing.T) {
	t.Parallel()

	original := fullDesktopSettings()
	fake := newFakeDesktop(original)
	fake.onSet = func(call int, store *wsysproxy.Settings, desired wsysproxy.Settings) error {
		if call != 1 {
			*store = cloneSettings(desired)
			return nil
		}
		// 模拟平台实现保留 desired.NoProxy 并随后的就地改写。
		*store = desired
		desired.NoProxy[0] = "mutated.example"
		return nil
	}
	state := newFakeDesktopState(t, fake)

	if err := state.Enable("127.0.0.1:5080"); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if err := state.Disable("127.0.0.1:5080"); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	requireSettingsEqual(t, fake.current(), original, "restored settings after aliasing write")
}

func TestEnableReturnsOriginalErrorWhenFailedSetLeftBaseline(t *testing.T) {
	t.Parallel()

	original := fullDesktopSettings()
	fake := newFakeDesktop(original)
	writeErr := errors.New("registry locked")
	fake.onSet = func(int, *wsysproxy.Settings, wsysproxy.Settings) error { return writeErr }
	state := newFakeDesktopState(t, fake)

	err := state.Enable("127.0.0.1:5080")
	if !errors.Is(err, writeErr) {
		t.Fatalf("Enable = %v, want the original set error", err)
	}
	if errors.Is(err, ErrResidual) {
		t.Fatalf("Enable = %v, want no residual when the readback equals the baseline", err)
	}
	if got := fake.setCallCount(); got != 1 {
		t.Fatalf("set calls = %d, want only the failed desired write", got)
	}
	if got := fake.getCallCount(); got != 2 {
		t.Fatalf("get calls = %d, want baseline and readback", got)
	}
	requireSettingsEqual(t, fake.current(), original, "desktop settings after failed write")

	// 回滚/未写入成功时不留快照：无快照的 Disable 只清理匹配的本机地址，不应写回基线。
	if err := state.Disable("127.0.0.1:5080"); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if got := fake.setCallCount(); got != 1 {
		t.Fatalf("set calls after Disable = %d, want no snapshot write", got)
	}
}

// Set 会继续尝试其余项并只返回第一个错误，部分写入后必须读回、整快照回滚并再次读回校验。
func TestEnableRollsBackPartialWriteWhenSetFails(t *testing.T) {
	t.Parallel()

	original := fullDesktopSettings()
	fake := newFakeDesktop(original)
	writeErr := errors.New("registry locked")
	fake.onSet = func(call int, store *wsysproxy.Settings, desired wsysproxy.Settings) error {
		if call == 1 {
			store.HTTP = desired.HTTP
			store.SOCKS = desired.SOCKS
			return writeErr
		}
		*store = cloneSettings(desired)
		return nil
	}
	state := newFakeDesktopState(t, fake)

	err := state.Enable("127.0.0.1:5080")
	if !errors.Is(err, writeErr) {
		t.Fatalf("Enable = %v, want the original set error", err)
	}
	if errors.Is(err, ErrResidual) {
		t.Fatalf("Enable = %v, want no residual after a verified rollback", err)
	}
	if got := fake.setCallCount(); got != 2 {
		t.Fatalf("set calls = %d, want desired then rollback", got)
	}
	requireSettingsEqual(t, fake.setCall(1), original, "rollback write")
	requireSettingsEqual(t, fake.current(), original, "desktop settings after rollback")
	if got := fake.getCallCount(); got != 3 {
		t.Fatalf("get calls = %d, want baseline, readback and rollback verification", got)
	}

	// 回滚成功且校验一致时不留快照。
	if err := state.Disable("127.0.0.1:5080"); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if got := fake.setCallCount(); got != 2 {
		t.Fatalf("set calls after Disable = %d, want no snapshot write", got)
	}
}

// 读回与基线只有 NoProxy 不同也属于有偏差，必须触发整快照回滚，不能漏比切片字段。
func TestEnableRollsBackWhenReadbackNoProxyDiffers(t *testing.T) {
	t.Parallel()

	original := fullDesktopSettings()
	fake := newFakeDesktop(original)
	writeErr := errors.New("registry locked")
	fake.onSet = func(call int, store *wsysproxy.Settings, desired wsysproxy.Settings) error {
		if call == 1 {
			*store = cloneSettings(original)
			store.NoProxy = []string{"localhost", "other.example"}
			return writeErr
		}
		*store = cloneSettings(desired)
		return nil
	}
	state := newFakeDesktopState(t, fake)

	err := state.Enable("127.0.0.1:5080")
	if !errors.Is(err, writeErr) {
		t.Fatalf("Enable = %v, want the original set error", err)
	}
	if errors.Is(err, ErrResidual) {
		t.Fatalf("Enable = %v, want no residual after the rollback restored the NoProxy baseline", err)
	}
	if got := fake.setCallCount(); got != 2 {
		t.Fatalf("set calls = %d, want desired then rollback after the NoProxy readback difference", got)
	}
	requireSettingsEqual(t, fake.current(), original, "desktop settings after NoProxy rollback")
}

func TestEnableKeepsSnapshotForRetryOnResidual(t *testing.T) {
	t.Parallel()

	const addr = "127.0.0.1:5080"
	writeErr := errors.New("registry locked")

	tests := []struct {
		name         string
		breakDesktop func(fake *fakeDesktop)
	}{
		{
			name: "rollback set fails",
			breakDesktop: func(fake *fakeDesktop) {
				fake.onSet = func(call int, store *wsysproxy.Settings, desired wsysproxy.Settings) error {
					switch call {
					case 1:
						store.HTTP = desired.HTTP
						return writeErr
					case 2:
						return errors.New("rollback locked")
					default:
						*store = cloneSettings(desired)
						return nil
					}
				}
			},
		},
		{
			name: "rollback verification differs",
			breakDesktop: func(fake *fakeDesktop) {
				fake.onSet = func(call int, store *wsysproxy.Settings, desired wsysproxy.Settings) error {
					switch call {
					case 1:
						store.HTTP = desired.HTTP
						return writeErr
					case 2:
						*store = cloneSettings(desired)
						store.HTTPS = addr
						return nil
					default:
						*store = cloneSettings(desired)
						return nil
					}
				}
			},
		},
		{
			name: "readback get fails",
			breakDesktop: func(fake *fakeDesktop) {
				fake.onSet = func(call int, store *wsysproxy.Settings, desired wsysproxy.Settings) error {
					if call == 1 {
						store.HTTP = desired.HTTP
						return writeErr
					}
					*store = cloneSettings(desired)
					return nil
				}
				fake.onGet = func(call int, store wsysproxy.Settings) (wsysproxy.Settings, error) {
					if call == 2 {
						return wsysproxy.Settings{}, errors.New("readback failed")
					}
					return store, nil
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			original := fullDesktopSettings()
			fake := newFakeDesktop(original)
			tt.breakDesktop(fake)
			state := newFakeDesktopState(t, fake)

			err := state.Enable(addr)
			if !errors.Is(err, ErrResidual) {
				t.Fatalf("Enable = %v, want ErrResidual", err)
			}
			if !errors.Is(err, writeErr) {
				t.Fatalf("Enable = %v, want the original set error wrapped too", err)
			}
			if settingsEqual(fake.current(), original) {
				t.Fatal("test setup: desktop settings must differ from the baseline after the residual")
			}

			// 故障解除后，退出恢复必须能用保留的快照写回原设置，并在校验一致后清快照。
			fake.mu.Lock()
			fake.onSet, fake.onGet = nil, nil
			fake.mu.Unlock()
			if err := state.Disable(addr); err != nil {
				t.Fatalf("retry Disable: %v", err)
			}
			requireSettingsEqual(t, fake.current(), original, "desktop settings after retry")

			sets := fake.setCallCount()
			if err := state.Disable(addr); err != nil {
				t.Fatalf("Disable after successful restore: %v", err)
			}
			if got := fake.setCallCount(); got != sets {
				t.Fatalf("set calls after snapshot cleared = %d, want %d", got, sets)
			}
		})
	}
}

func TestDisableKeepsSnapshotUntilRestoreIsVerified(t *testing.T) {
	t.Parallel()

	const addr = "127.0.0.1:5080"

	tests := []struct {
		name         string
		breakRestore func(fake *fakeDesktop)
	}{
		{
			name: "restore set fails",
			breakRestore: func(fake *fakeDesktop) {
				fake.onSet = func(call int, store *wsysproxy.Settings, desired wsysproxy.Settings) error {
					if call == 2 {
						return errors.New("restore locked")
					}
					*store = cloneSettings(desired)
					return nil
				}
			},
		},
		{
			name: "verify get fails",
			breakRestore: func(fake *fakeDesktop) {
				fake.onGet = func(call int, store wsysproxy.Settings) (wsysproxy.Settings, error) {
					if call == 2 {
						return wsysproxy.Settings{}, errors.New("verify locked")
					}
					return store, nil
				}
			},
		},
		{
			name: "verify differs",
			breakRestore: func(fake *fakeDesktop) {
				fake.onGet = func(call int, store wsysproxy.Settings) (wsysproxy.Settings, error) {
					if call == 2 {
						store.HTTP = "drifted.example:8080"
					}
					return store, nil
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			original := fullDesktopSettings()
			fake := newFakeDesktop(original)
			state := newFakeDesktopState(t, fake)
			if err := state.Enable(addr); err != nil {
				t.Fatalf("Enable: %v", err)
			}
			tt.breakRestore(fake)

			if err := state.Disable(addr); err == nil {
				t.Fatal("Disable = nil, want the failed restore reported")
			}

			// 失败保留快照；故障解除后重试必须写回原设置，成功后才清快照。
			fake.mu.Lock()
			fake.onSet, fake.onGet = nil, nil
			fake.mu.Unlock()
			if err := state.Disable(addr); err != nil {
				t.Fatalf("retry Disable: %v", err)
			}
			requireSettingsEqual(t, fake.current(), original, "desktop settings after retry")

			sets := fake.setCallCount()
			if err := state.Disable(addr); err != nil {
				t.Fatalf("Disable after successful restore: %v", err)
			}
			if got := fake.setCallCount(); got != sets {
				t.Fatalf("set calls after snapshot cleared = %d, want %d", got, sets)
			}
		})
	}
}

func TestEnableGetFailureDoesNotWriteDesktop(t *testing.T) {
	t.Parallel()

	original := fullDesktopSettings()
	fake := newFakeDesktop(original)
	readErr := errors.New("session bus unavailable")
	fake.getErr = readErr
	state := newFakeDesktopState(t, fake)

	err := state.Enable("127.0.0.1:5080")
	if err == nil {
		t.Fatal("Enable = nil, want the get failure when no other mechanism applied")
	}
	if !errors.Is(err, readErr) {
		t.Fatalf("Enable = %v, want the get error wrapped", err)
	}
	if errors.Is(err, ErrResidual) {
		t.Fatalf("Enable = %v, want no residual when nothing was written", err)
	}
	if got := fake.setCallCount(); got != 0 {
		t.Fatalf("desktop Set calls = %d, want none after Get failed", got)
	}
	requireSettingsEqual(t, fake.current(), original, "desktop settings after get failure")
}

func TestDisableWithoutSnapshotOnlyClearsMatchingLocalProxy(t *testing.T) {
	t.Parallel()

	const addr = "127.0.0.1:5080"

	tests := []struct {
		name    string
		current wsysproxy.Settings
		want    wsysproxy.Settings
		wantSet bool
	}{
		{
			name: "both match and other settings kept",
			current: wsysproxy.Settings{
				HTTP: addr, HTTPS: addr, SOCKS: "socks.example:1080", FTP: "ftp.example:2121",
				PAC: "http://pac.example/proxy.pac", NoProxy: []string{"localhost"}, AutoDetect: true,
			},
			want: wsysproxy.Settings{
				SOCKS: "socks.example:1080", FTP: "ftp.example:2121",
				PAC: "http://pac.example/proxy.pac", NoProxy: []string{"localhost"}, AutoDetect: true,
			},
			wantSet: true,
		},
		{
			name: "only http matches",
			current: wsysproxy.Settings{
				HTTP: addr, HTTPS: "secure.example:8443", SOCKS: "socks.example:1080", NoProxy: []string{"localhost"},
			},
			want: wsysproxy.Settings{
				HTTPS: "secure.example:8443", SOCKS: "socks.example:1080", NoProxy: []string{"localhost"},
			},
			wantSet: true,
		},
		{
			name: "only https matches",
			current: wsysproxy.Settings{
				HTTP: "proxy.example:8080", HTTPS: addr, FTP: "ftp.example:2121", AutoDetect: true,
			},
			want: wsysproxy.Settings{
				HTTP: "proxy.example:8080", FTP: "ftp.example:2121", AutoDetect: true,
			},
			wantSet: true,
		},
		{
			name: "no match leaves user settings untouched",
			current: wsysproxy.Settings{
				HTTP: "127.0.0.1:9999", HTTPS: "secure.example:8443", SOCKS: "socks.example:1080",
				FTP: "ftp.example:2121", PAC: "http://pac.example/proxy.pac",
				NoProxy: []string{"localhost"}, AutoDetect: true,
			},
			want: wsysproxy.Settings{
				HTTP: "127.0.0.1:9999", HTTPS: "secure.example:8443", SOCKS: "socks.example:1080",
				FTP: "ftp.example:2121", PAC: "http://pac.example/proxy.pac",
				NoProxy: []string{"localhost"}, AutoDetect: true,
			},
			wantSet: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeDesktop(tt.current)
			state := newFakeDesktopState(t, fake)

			if err := state.Disable(addr); err != nil {
				t.Fatalf("Disable: %v", err)
			}
			requireSettingsEqual(t, fake.current(), tt.want, "desktop settings")

			wantSets := 0
			if tt.wantSet {
				wantSets = 1
			}
			if got := fake.setCallCount(); got != wantSets {
				t.Fatalf("set calls = %d, want %d", got, wantSets)
			}
			if tt.wantSet {
				requireSettingsEqual(t, fake.setCall(0), tt.want, "set payload")
			}
		})
	}
}

func TestEnableDoesNotRestoreStrongKillResidue(t *testing.T) {
	t.Parallel()

	const addr = "127.0.0.1:5080"
	const userHTTP = "proxy.example:8080"
	const userHTTPS = "secure.example:8443"
	base := wsysproxy.Settings{
		SOCKS:      "socks.example:1080",
		FTP:        "ftp.example:2121",
		PAC:        "http://pac.example/proxy.pac",
		NoProxy:    []string{"localhost", ".corp.example"},
		AutoDetect: true,
	}
	residue := func(httpProxy, httpsProxy string) wsysproxy.Settings {
		settings := cloneSettings(base)
		settings.HTTP, settings.HTTPS = httpProxy, httpsProxy
		return settings
	}

	tests := []struct {
		name         string
		before       wsysproxy.Settings
		wantRestored wsysproxy.Settings
	}{
		{name: "http residue", before: residue(addr, userHTTPS), wantRestored: residue("", userHTTPS)},
		{name: "https residue", before: residue(userHTTP, addr), wantRestored: residue(userHTTP, "")},
		{name: "both residue", before: residue(addr, addr), wantRestored: residue("", "")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeDesktop(tt.before)
			state := newFakeDesktopState(t, fake)

			if err := state.Enable(addr); err != nil {
				t.Fatalf("Enable: %v", err)
			}
			wantEnabled := wsysproxy.Settings{HTTP: addr, HTTPS: addr, NoProxy: slices.Clone(tt.before.NoProxy)}
			requireSettingsEqual(t, fake.current(), wantEnabled, "enabled desktop settings")

			if err := state.Disable(addr); err != nil {
				t.Fatalf("Disable: %v", err)
			}
			requireSettingsEqual(t, fake.current(), tt.wantRestored, "desktop settings after disable")
		})
	}
}

func TestRepeatedEnableKeepsFirstSnapshot(t *testing.T) {
	t.Parallel()

	const addr = "127.0.0.1:5080"
	const nextAddr = "127.0.0.1:5081"
	original := fullDesktopSettings()

	t.Run("same addr", func(t *testing.T) {
		t.Parallel()

		fake := newFakeDesktop(original)
		state := newFakeDesktopState(t, fake)
		for range 2 {
			if err := state.Enable(addr); err != nil {
				t.Fatalf("Enable: %v", err)
			}
		}
		if err := state.Disable(addr); err != nil {
			t.Fatalf("Disable: %v", err)
		}
		requireSettingsEqual(t, fake.current(), original, "restored first baseline")
	})

	t.Run("new addr reuses first baseline", func(t *testing.T) {
		t.Parallel()

		fake := newFakeDesktop(original)
		state := newFakeDesktopState(t, fake)
		if err := state.Enable(addr); err != nil {
			t.Fatalf("Enable: %v", err)
		}
		if err := state.Enable(nextAddr); err != nil {
			t.Fatalf("second Enable: %v", err)
		}
		wantEnabled := wsysproxy.Settings{
			HTTP: nextAddr, HTTPS: nextAddr, NoProxy: slices.Clone(original.NoProxy),
		}
		requireSettingsEqual(t, fake.current(), wantEnabled, "re-enabled desktop settings")

		if err := state.Disable(nextAddr); err != nil {
			t.Fatalf("Disable: %v", err)
		}
		requireSettingsEqual(t, fake.current(), original, "restored first baseline")
	})
}

// 完整的 Enable/Disable 必须串行：第一次 Enable 还在写入时，第二次 Enable 不得读走
// 当前已是 easyss 的设置当成基线，也不能绕过锁先完成。
func TestConcurrentEnableSerializesSnapshot(t *testing.T) {
	t.Parallel()

	const addr = "127.0.0.1:5080"
	original := fullDesktopSettings()
	fake := newFakeDesktop(original)
	entered := make(chan struct{})
	release := make(chan struct{})
	fake.onSet = func(call int, store *wsysproxy.Settings, desired wsysproxy.Settings) error {
		if call == 1 {
			close(entered)
			<-release
		}
		*store = cloneSettings(desired)
		return nil
	}
	state := newFakeDesktopState(t, fake)

	first := make(chan error, 1)
	go func() { first <- state.Enable(addr) }()
	<-entered
	second := make(chan error, 1)
	go func() { second <- state.Enable(addr) }()

	select {
	case err := <-second:
		t.Fatalf("second Enable completed while the first still held the operation: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	for i, done := range []chan error{first, second} {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Enable #%d: %v", i+1, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("Enable #%d did not finish", i+1)
		}
	}

	if err := state.Disable(addr); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	requireSettingsEqual(t, fake.current(), original, "restored settings after concurrent Enable")
}

func TestConcurrentEnableDisableKeepsSnapshotConsistent(t *testing.T) {
	t.Parallel()

	const addr = "127.0.0.1:5080"
	original := fullDesktopSettings()
	fake := newFakeDesktop(original)
	state := newFakeDesktopState(t, fake)

	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			for range 15 {
				var err error
				if i%2 == 0 {
					err = state.Enable(addr)
				} else {
					err = state.Disable(addr)
				}
				if err != nil {
					t.Errorf("concurrent desktop proxy operation: %v", err)
				}
			}
		})
	}
	wg.Wait()

	if err := state.Disable(addr); err != nil {
		t.Fatalf("final Disable: %v", err)
	}
	requireSettingsEqual(t, fake.current(), original, "restored settings after concurrent operations")

	sets := fake.setCallCount()
	if err := state.Disable(addr); err != nil {
		t.Fatalf("Disable after restored state: %v", err)
	}
	if got := fake.setCallCount(); got != sets {
		t.Fatalf("set calls after snapshot cleared = %d, want %d", got, sets)
	}
}
