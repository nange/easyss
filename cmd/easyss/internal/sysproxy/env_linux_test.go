//go:build linux

package sysproxy

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	wsysproxy "github.com/wzshiming/sysproxy"
)

const sysProxyEnvDump = `LANG=en_US.UTF-8
http_proxy=http://old.example:1234
NO_PROXY=example.com
PATH=/usr/bin
`

type recordedProxyEnvCmd struct {
	name string
	args []string
}

// newTestProxyEnvState 返回一个独立的会话环境状态，命令执行器被换成记录器：测试之间
// 不共享任何进程级状态，可以并行。
func newTestProxyEnvState(t *testing.T, run func(name string, args []string) (string, error)) (*State, *[]recordedProxyEnvCmd) {
	t.Helper()

	cmds := &[]recordedProxyEnvCmd{}
	state := &State{exec: func(name string, args ...string) (string, error) {
		*cmds = append(*cmds, recordedProxyEnvCmd{name: name, args: slices.Clone(args)})
		return run(name, args)
	}}

	return state, cmds
}

// stubProxyEnvExec 让每条命令都成功，并为 `systemctl --user show-environment`
// 提供 dump 内容；fail 为 true 时则让所有命令都失败。
func stubProxyEnvExec(t *testing.T, dump string, fail bool) (*State, *[]recordedProxyEnvCmd) {
	t.Helper()

	return newTestProxyEnvState(t, func(name string, args []string) (string, error) {
		if fail {
			return "", fmt.Errorf("%s: unavailable", name)
		}
		if name == "systemctl" && slices.Contains(args, "show-environment") {
			return dump, nil
		}
		return "", nil
	})
}

// newTestState 返回只注入桌面代理设置的 State：会话环境的命令一律失败，
// 测试不会触碰运行机器的 systemd/D-Bus 环境。
func newTestState(t *testing.T) *State {
	t.Helper()

	return &State{exec: func(name string, args ...string) (string, error) {
		return "", fmt.Errorf("%s: unavailable", name)
	}}
}

// stubFailingCommand 只让 failName 失败，以便测试回退到另一个环境存储的逻辑。
func stubFailingCommand(t *testing.T, failName string) (*State, *[]recordedProxyEnvCmd) {
	t.Helper()

	return newTestProxyEnvState(t, func(name string, args []string) (string, error) {
		if name == "systemctl" && slices.Contains(args, "show-environment") {
			return sysProxyEnvDump, nil
		}
		if name == failName {
			return "", fmt.Errorf("%s: unavailable", name)
		}
		return "", nil
	})
}

func sysProxyAssignments(addr string) []string {
	values := sysProxyEnvValues(addr)

	assignments := make([]string, 0, len(sysProxyEnvKeys))
	for _, key := range sysProxyEnvKeys {
		assignments = append(assignments, key+"="+values[key])
	}
	return assignments
}

// findProxyEnvCmd 返回名称匹配且参数包含所有期望元素的已记录命令的参数。
func findProxyEnvCmd(cmds []recordedProxyEnvCmd, name string, wanted ...string) []string {
	for _, cmd := range cmds {
		if cmd.name != name {
			continue
		}
		hasAll := true
		for _, want := range wanted {
			if !slices.Contains(cmd.args, want) {
				hasAll = false
				break
			}
		}
		if hasAll {
			return cmd.args
		}
	}
	return nil
}

// assertNoDBusSystemdFlag 守护两个环境存储之间的分工：向
// dbus-update-activation-environment 传递 --systemd 会使其同时写入 systemd
// 用户管理器，从而重新创建 `systemctl unset-environment` 刚刚删除的变量。
func assertNoDBusSystemdFlag(t *testing.T, cmds []recordedProxyEnvCmd) {
	t.Helper()

	for _, cmd := range cmds {
		if cmd.name == "dbus-update-activation-environment" {
			require.NotContains(t, cmd.args, "--systemd", "dbus-update-activation-environment must not use --systemd, got %v", cmd.args)
		}
	}
}

func TestSysProxyEnvValuesCoverEveryKey(t *testing.T) {
	t.Parallel()

	values := sysProxyEnvValues("127.0.0.1:5080")

	require.Len(t, values, len(sysProxyEnvKeys), "values cover %d keys, sysProxyEnvKeys lists %d", len(values), len(sysProxyEnvKeys))
	for _, key := range sysProxyEnvKeys {
		_, ok := values[key]
		require.True(t, ok, "no value for key %q", key)
	}

	const addr = "http://127.0.0.1:5080"
	for _, key := range []string{"http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"} {
		require.Equal(t, addr, values[key], "%s = %q, want %q", key, values[key], addr)
	}
	for _, key := range []string{"no_proxy", "NO_PROXY"} {
		require.Equal(t, sysProxyNoProxy, values[key], "%s = %q, want %q", key, values[key], sysProxyNoProxy)
	}
}

// TestSysProxyEnvValuesFollowBindAll 固定会话环境与 bind_all 同源：入口监听
// [::] 时 http_proxy 必须写同族回环 [::1]，否则不读桌面代理设置的程序
// （Hyprland 上的 Chromium、终端里的 curl）会连一个连不上的地址。
func TestSysProxyEnvValuesFollowBindAll(t *testing.T) {
	t.Parallel()

	values := sysProxyEnvValues("[::1]:5080")

	const addr = "http://[::1]:5080"
	for _, key := range []string{"http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"} {
		require.Equal(t, addr, values[key], "%s = %q, want %q", key, values[key], addr)
	}
}

func TestProxyEnvStateSetPublishesToSystemdUserManager(t *testing.T) {
	t.Parallel()

	state, cmds := stubProxyEnvExec(t, sysProxyEnvDump, false)

	applied, err := state.set("127.0.0.1:5080")
	require.NoError(t, err, "set")
	require.True(t, applied, "set reported that nothing was applied")

	wanted := append([]string{"--user", "set-environment"}, sysProxyAssignments("127.0.0.1:5080")...)
	args := findProxyEnvCmd(*cmds, "systemctl", wanted...)
	require.NotNil(t, args, "systemd user manager not updated, commands: %v", *cmds)

	// 一个存储就足够了：同时发布到 D-Bus 会重复工作，而且在 dbus-broker
	// 下还会指向完全相同的环境。
	args = findProxyEnvCmd(*cmds, "dbus-update-activation-environment")
	require.Nil(t, args, "D-Bus activation environment updated although systemd worked: %v", args)
}

func TestProxyEnvStateUnsetRestoresPreviousValues(t *testing.T) {
	t.Parallel()

	state, cmds := stubProxyEnvExec(t, sysProxyEnvDump, false)

	_, err := state.set("127.0.0.1:5080")
	require.NoError(t, err, "set")
	*cmds = nil

	applied, err := state.unset()
	require.NoError(t, err, "unset")
	require.True(t, applied, "unset reported that nothing was restored")

	// easyss 启动前已存在的变量会被恢复。
	restored := []string{"http_proxy=http://old.example:1234", "NO_PROXY=example.com"}
	args := findProxyEnvCmd(*cmds, "systemctl", append([]string{"--user", "set-environment"}, restored...)...)
	require.NotNil(t, args, "previous values not restored, commands: %v", *cmds)

	// easyss 引入的变量会被再次移除。
	unsetArgs := findProxyEnvCmd(*cmds, "systemctl", "--user", "unset-environment")
	require.NotNil(t, unsetArgs, "variables not unset, commands: %v", *cmds)
	for _, key := range []string{"https_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY"} {
		require.Contains(t, unsetArgs, key, "%s not unset, got %v", key, unsetArgs)
	}
	for _, key := range []string{"http_proxy", "NO_PROXY"} {
		require.NotContains(t, unsetArgs, key, "%s was unset even though it existed before, got %v", key, unsetArgs)
	}

	args = findProxyEnvCmd(*cmds, "dbus-update-activation-environment")
	require.Nil(t, args, "D-Bus activation environment touched although systemd was used: %v", args)
	assertNoDBusSystemdFlag(t, *cmds)
}

func TestProxyEnvStateSetFallsBackToDBus(t *testing.T) {
	t.Parallel()

	state, cmds := stubFailingCommand(t, "systemctl")

	applied, err := state.set("127.0.0.1:5080")
	require.NoError(t, err, "set")
	require.True(t, applied, "set did not fall back to the D-Bus activation environment")

	args := findProxyEnvCmd(*cmds, "dbus-update-activation-environment", sysProxyAssignments("127.0.0.1:5080")...)
	require.NotNil(t, args, "D-Bus activation environment not updated, commands: %v", *cmds)
	assertNoDBusSystemdFlag(t, *cmds)

	*cmds = nil

	_, err = state.unset()
	require.NoError(t, err, "unset")

	// dbus-daemon 无法删除变量，因此预先存在的值会被放回，而 easyss 添加
	// 的变量则被清空。
	wanted := []string{"http_proxy=http://old.example:1234", "https_proxy=", "NO_PROXY=example.com"}
	args = findProxyEnvCmd(*cmds, "dbus-update-activation-environment", wanted...)
	require.NotNil(t, args, "D-Bus activation environment not restored, commands: %v", *cmds)
	args = findProxyEnvCmd(*cmds, "systemctl", "--user", "unset-environment")
	require.Nil(t, args, "systemd was updated although the D-Bus store was used: %v", args)
}

func TestProxyEnvStateUnsetWithoutApplyIsNoop(t *testing.T) {
	t.Parallel()

	state, cmds := stubProxyEnvExec(t, sysProxyEnvDump, false)

	applied, err := state.unset()
	require.NoError(t, err, "unset")
	require.False(t, applied, "unset claimed to restore something without a preceding set")
	require.Empty(t, *cmds, "unexpected commands: %v", *cmds)
}

func TestProxyEnvStateSetReportsFailureWhenNoStoreIsReachable(t *testing.T) {
	t.Parallel()

	state, _ := stubProxyEnvExec(t, sysProxyEnvDump, true)

	applied, err := state.set("127.0.0.1:5080")
	require.False(t, applied, "set reported success although every command failed")
	require.Error(t, err, "expected an error when no environment store could be updated")

	// 失败的 set 不能让后续的 unset 误以为有工作要做。
	unsetApplied, unsetErr := state.unset()
	require.False(t, unsetApplied, "unset = (%v, %v), want (false, nil)", unsetApplied, unsetErr)
	require.NoError(t, unsetErr, "unset = (%v, %v), want (false, nil)", unsetApplied, unsetErr)
}

func TestProxyEnvStateUnsetKeepsStateWhenRestoreFails(t *testing.T) {
	t.Parallel()

	failSystemd := false
	state, _ := newTestProxyEnvState(t, func(name string, args []string) (string, error) {
		if name == "systemctl" && slices.Contains(args, "show-environment") {
			return sysProxyEnvDump, nil
		}
		if name == "systemctl" && failSystemd {
			return "", errors.New("systemd gone")
		}
		return "", nil
	})

	_, err := state.set("127.0.0.1:5080")
	require.NoError(t, err, "set")

	failSystemd = true
	applied, err := state.unset()
	require.False(t, applied, "unset = (%v, %v), want a failure", applied, err)
	require.Error(t, err, "unset = (%v, %v), want a failure", applied, err)

	// 快照在失败后仍然保留，因此重试——托盘撤销勾选并让用户再次点击——
	// 仍然可以恢复这些值。
	failSystemd = false
	applied, err = state.unset()
	require.NoError(t, err, "retry of unset")
	require.True(t, applied, "retry of unset restored nothing")
}

// 桌面设置写入失败时，Linux 会话环境仍可独立生效并让 Enable 成功。
func TestEnableFallsBackToSessionEnvWhenDesktopSetFails(t *testing.T) {
	t.Parallel()

	state, cmds := stubProxyEnvExec(t, sysProxyEnvDump, false)
	fake := &fakeDesktop{setErr: errors.New("session bus unavailable")}
	state.setDesktop = fake.set

	err := state.Enable("127.0.0.1:5080")
	require.NoError(t, err, "Enable = %v, want the session environment fallback to succeed", err)
	got := fake.callCount()
	require.Equal(t, 1, got, "desktop Set calls = %d, want 1", got)

	wanted := append([]string{"--user", "set-environment"}, sysProxyAssignments("127.0.0.1:5080")...)
	args := findProxyEnvCmd(*cmds, "systemctl", wanted...)
	require.NotNil(t, args, "session environment not updated, commands: %v", *cmds)
}

// 桌面接管确认成功后，即使会话环境撤销成功，桌面关闭失败也必须上报。
func TestDisableReportsDesktopFailureWhenSessionEnvSucceeds(t *testing.T) {
	t.Parallel()

	const addr = "127.0.0.1:5080"
	state, _ := stubProxyEnvExec(t, sysProxyEnvDump, false)
	fake := &fakeDesktop{}
	state.setDesktop = fake.set

	err := state.Enable(addr)
	require.NoError(t, err, "Enable")
	closeErr := errors.New("close locked")
	fake.mu.Lock()
	fake.onSet = func(call int, store *wsysproxy.Settings, desired wsysproxy.Settings) error {
		if call == 2 {
			return closeErr
		}
		*store = cloneDesktopSettings(desired)
		return nil
	}
	fake.mu.Unlock()

	err = state.Disable()
	require.ErrorIs(t, err, closeErr, "Disable = %v, want desktop close failure", err)

	fake.mu.Lock()
	fake.onSet = nil
	fake.mu.Unlock()
	err = state.Disable()
	require.NoError(t, err, "retry Disable")
	requireDesktopSettings(t, fake.current(), wsysproxy.Settings{})
}

// 桌面写入未确认成功、仅会话环境生效时，桌面清理失败只记警告，关闭必须成功。
func TestDisableToleratesDesktopFailureAfterEnvOnlyEnable(t *testing.T) {
	t.Parallel()

	const addr = "127.0.0.1:5080"
	state, _ := stubProxyEnvExec(t, sysProxyEnvDump, false)
	fake := &fakeDesktop{setErr: errors.New("dconf unavailable")}
	state.setDesktop = fake.set

	err := state.Enable(addr)
	require.NoError(t, err, "Enable")
	err = state.Disable()
	require.NoError(t, err, "Disable = %v, want session environment cleanup to succeed", err)
	got := fake.callCount()
	require.Equal(t, 2, got, "desktop Set calls = %d, want enable and clear attempts", got)
}

// 桌面设置已关闭时，会话环境撤销失败同样必须上报，避免新应用继承指向失效入口的变量。
func TestDisableReportsSessionEnvFailureWhenDesktopCleared(t *testing.T) {
	t.Parallel()

	const addr = "127.0.0.1:5080"
	failEnv := false
	state := &State{exec: func(name string, args ...string) (string, error) {
		if failEnv {
			return "", errors.New("session bus unavailable")
		}
		if name == "systemctl" && slices.Contains(args, "show-environment") {
			return sysProxyEnvDump, nil
		}
		return "", nil
	}}
	fake := &fakeDesktop{}
	state.setDesktop = fake.set

	err := state.Enable(addr)
	require.NoError(t, err, "Enable")
	failEnv = true
	err = state.Disable()
	require.Error(t, err, "Disable = nil, want session environment failure")

	failEnv = false
	err = state.Disable()
	require.NoError(t, err, "retry Disable")
	requireDesktopSettings(t, fake.current(), wsysproxy.Settings{})
}
