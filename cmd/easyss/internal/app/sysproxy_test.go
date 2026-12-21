package app

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	clientconfig "github.com/nange/easyss/v3/client/config"
	"github.com/nange/easyss/v3/cmd/easyss/internal/sysproxy"
)

// stubSysProxy 替换系统代理的设置/撤销钩子，记录被设置的地址与撤销地址，
// 使测试不必触碰运行测试的机器的真实系统代理配置。
func stubSysProxy(a *App, applyErr error) (applied *[]string, reverted *[]string) {
	applied = &[]string{}
	reverted = &[]string{}
	a.deps.sysProxyApply = func(addr string) error {
		*applied = append(*applied, addr)
		return applyErr
	}
	a.deps.sysProxyRevert = func(addr string) error {
		*reverted = append(*reverted, addr)
		return nil
	}
	return applied, reverted
}

func testApp(local clientconfig.LocalConfig) *App {
	return New(&clientconfig.ClientConfig{Local: local}, "")
}

func TestSetupSysProxyAppliesLocalHTTPAddr(t *testing.T) {
	app := testApp(clientconfig.LocalConfig{HTTPPort: 5080})
	applied, _ := stubSysProxy(app, nil)
	if !app.setupSysProxy() {
		t.Fatal("setupSysProxy = false, want true")
	}
	if want := []string{"127.0.0.1:5080"}; !slices.Equal(*applied, want) {
		t.Fatalf("applied addrs = %v, want %v", *applied, want)
	}
}

// TestSetupSysProxyFollowsBindAll 守护本 issue 的核心失败模式：bind_all 时本地
// HTTP 入口监听 [::]，系统代理必须指向同族回环 [::1]。写死 127.0.0.1 的实现
// 在只接受 IPv6 回环的环境里把系统指向一个连不上的入口（浏览器全部无法上网）。
func TestSetupSysProxyFollowsBindAll(t *testing.T) {
	app := testApp(clientconfig.LocalConfig{HTTPPort: 5080, BindAll: true})
	applied, _ := stubSysProxy(app, nil)
	if !app.setupSysProxy() {
		t.Fatal("setupSysProxy = false, want true")
	}
	if want := []string{"[::1]:5080"}; !slices.Equal(*applied, want) {
		t.Fatalf("applied addrs = %v, want %v", *applied, want)
	}
}

func TestSetupSysProxyHonorsDisableSwitch(t *testing.T) {
	app := testApp(clientconfig.LocalConfig{HTTPPort: 5080, DisableSysProxy: true})
	applied, _ := stubSysProxy(app, nil)
	if app.setupSysProxy() {
		t.Fatal("setupSysProxy = true, want false when disable_sys_proxy is set")
	}
	if len(*applied) != 0 {
		t.Fatalf("applied addrs = %v, want none", *applied)
	}
}

func TestSetupSysProxySkipsInvalidHTTPPort(t *testing.T) {
	app := testApp(clientconfig.LocalConfig{HTTPPort: 0})
	applied, _ := stubSysProxy(app, nil)
	if app.setupSysProxy() {
		t.Fatal("setupSysProxy = true, want false without a local HTTP port")
	}
	if len(*applied) != 0 {
		t.Fatalf("applied addrs = %v, want none", *applied)
	}
}

// setupSysProxy 失败只记警告并返回 false：调用方据此不撤销，
// 启动流程本身不会失败。
func TestSetupSysProxyFailureIsNotFatal(t *testing.T) {
	app := testApp(clientconfig.LocalConfig{HTTPPort: 5080})
	applied, _ := stubSysProxy(app, errors.New("gsettings: command not found"))
	if app.setupSysProxy() {
		t.Fatal("setupSysProxy = true, want false when applying fails")
	}
	if len(*applied) != 1 {
		t.Fatalf("apply called %d times, want 1", len(*applied))
	}
}

func TestTeardownSysProxyOnlyRevertsWhenApplied(t *testing.T) {
	app := testApp(clientconfig.LocalConfig{HTTPPort: 5080})
	_, reverted := stubSysProxy(app, nil)

	app.teardownSysProxy()
	if len(*reverted) != 0 {
		t.Fatalf("reverts = %v, want none without a preceding apply", *reverted)
	}

	if !app.setupSysProxy() {
		t.Fatal("setupSysProxy = false, want true")
	}
	app.teardownSysProxy()
	if want := []string{"127.0.0.1:5080"}; !slices.Equal(*reverted, want) {
		t.Fatalf("reverts = %v, want %v", *reverted, want)
	}

	// 状态已在第一次撤销时清掉，重复调用不得再次撤别人的系统代理。
	app.teardownSysProxy()
	if len(*reverted) != 1 {
		t.Fatalf("reverts = %v, want 1 after a repeated teardown", *reverted)
	}
}

// TestAppStopRevertsSysProxyAndStopsOnce 固定 App.Stop 成为唯一的退出序列：
// 撤销系统代理与停止会话都只发生一次，headless/托盘/无托盘路径共享它。
func TestAppStopRevertsSysProxyAndStopsOnce(t *testing.T) {
	app := testApp(clientconfig.LocalConfig{HTTPPort: 5080})
	_, reverted := stubSysProxy(app, nil)
	if !app.setupSysProxy() {
		t.Fatal("setupSysProxy = false, want true")
	}

	app.Stop()
	app.Stop()
	if want := []string{"127.0.0.1:5080"}; !slices.Equal(*reverted, want) {
		t.Fatalf("reverts = %v, want %v across repeated Stop calls", *reverted, want)
	}
}

// TestAppCloseRevertsEvenWhenNotApplied 固定 Close 与 Stop 的唯一语义差异：
// 托盘退出必须清理上一次运行/异步开关留下的系统代理，因此即使本进程没有
// 成功 apply 过（flag 为假），Close 仍会执行一次 revert。
func TestAppCloseRevertsEvenWhenNotApplied(t *testing.T) {
	app := testApp(clientconfig.LocalConfig{HTTPPort: 5080})
	_, reverted := stubSysProxy(app, nil)
	if app.sysProxyApplied.Load() {
		t.Fatal("a fresh App must not claim it applied the system proxy")
	}

	app.Close()
	if want := []string{"127.0.0.1:5080"}; !slices.Equal(*reverted, want) {
		t.Fatalf("reverts = %v, want %v even without a preceding apply", *reverted, want)
	}
	if app.sysProxyApplied.Load() {
		t.Fatal("Close must leave sysProxyApplied false")
	}
}

// 部分写入且补偿失败时系统代理可能仍指向本地端口：必须记为"已改动"，
// 退出时才会再撤销一次。
func TestSetSysProxyOnKeepsResidualApplied(t *testing.T) {
	app := testApp(clientconfig.LocalConfig{HTTPPort: 5080})
	_, _ = stubSysProxy(app, fmt.Errorf("%w: registry locked", sysproxy.ErrResidual))

	if err := app.setSysProxyOn("127.0.0.1:5080"); !errors.Is(err, sysproxy.ErrResidual) {
		t.Fatalf("setSysProxyOn = %v, want ErrResidual", err)
	}
	if !app.sysProxyApplied.Load() {
		t.Fatal("a residual system proxy must be recorded as applied")
	}
}

func TestSetSysProxyOnFailureWithoutResidualIsNotApplied(t *testing.T) {
	app := testApp(clientconfig.LocalConfig{HTTPPort: 5080})
	_, _ = stubSysProxy(app, errors.New("gsettings: command not found"))

	if err := app.setSysProxyOn("127.0.0.1:5080"); err == nil {
		t.Fatal("setSysProxyOn = nil, want an error")
	}
	if app.sysProxyApplied.Load() {
		t.Fatal("a failed apply without residual must not be recorded as applied")
	}
}

// setSysProxyOff 只有恢复成功才能清除 applied；失败时留给 Stop/Close 的后续收尾重试。
func TestSetSysProxyOffClearsAppliedOnlyOnSuccess(t *testing.T) {
	app := testApp(clientconfig.LocalConfig{HTTPPort: 5080})
	applied := []string{}
	fail := true
	app.deps.sysProxyRevert = func(addr string) error {
		applied = append(applied, addr)
		if fail {
			return errors.New("registry locked")
		}
		return nil
	}
	app.sysProxyApplied.Store(true)

	if err := app.setSysProxyOff(); err == nil {
		t.Fatal("setSysProxyOff = nil, want the revert failure")
	}
	if !app.sysProxyApplied.Load() {
		t.Fatal("a failed revert must keep applied so exit retries it")
	}

	fail = false
	if err := app.setSysProxyOff(); err != nil {
		t.Fatalf("setSysProxyOff: %v", err)
	}
	if app.sysProxyApplied.Load() {
		t.Fatal("a successful revert must clear applied")
	}
	if want := []string{"127.0.0.1:5080", "127.0.0.1:5080"}; !slices.Equal(applied, want) {
		t.Fatalf("revert addrs = %v, want %v", applied, want)
	}
}

// Close 先 setSysProxyOff 再 Stop：第一次恢复失败时 applied 必须保留，Stop 的收尾再试一次。
func TestCloseRetriesFailedRevertThroughStop(t *testing.T) {
	app := testApp(clientconfig.LocalConfig{HTTPPort: 5080})
	reverted := []string{}
	calls := 0
	app.deps.sysProxyRevert = func(addr string) error {
		calls++
		reverted = append(reverted, addr)
		if calls == 1 {
			return errors.New("registry locked")
		}
		return nil
	}
	app.sysProxyApplied.Store(true)

	app.Close()
	if want := []string{"127.0.0.1:5080", "127.0.0.1:5080"}; !slices.Equal(reverted, want) {
		t.Fatalf("revert addrs = %v, want %v", reverted, want)
	}
	if app.sysProxyApplied.Load() {
		t.Fatal("Close must clear applied once the retry succeeds")
	}
}

// 开启失败与关闭失败要给用户不同的动作；残留时还要提醒用户原代理设置未恢复。
func TestSysProxyErrorMessages(t *testing.T) {
	const addr = "127.0.0.1:5080"

	on := sysProxyErrorMessage(addr, true, errors.New("boom"))
	if !strings.Contains(on, "手动把 HTTP/HTTPS 代理设为 "+addr) {
		t.Fatalf("enable failure message %q must tell the user which address to set", on)
	}

	off := sysProxyErrorMessage(addr, false, errors.New("boom"))
	for _, want := range []string{"未能恢复原代理设置", "系统代理可能仍指向 " + addr, "手动关闭"} {
		if !strings.Contains(off, want) {
			t.Fatalf("disable failure message %q must contain %q", off, want)
		}
	}

	residual := sysProxyErrorMessage(addr, true, fmt.Errorf("%w: boom", sysproxy.ErrResidual))
	for _, want := range []string{"未能恢复原代理设置", "可能仍指向本地入口", addr} {
		if !strings.Contains(residual, want) {
			t.Fatalf("residual message %q must contain %q", residual, want)
		}
	}
	if strings.Contains(residual, "系统代理未更新") {
		t.Fatalf("residual message %q must not claim the system proxy stayed unchanged", residual)
	}
}
