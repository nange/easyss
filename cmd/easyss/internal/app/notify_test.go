//go:build !headless

package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/gogpu/systray"
	clientconfig "github.com/nange/easyss/v3/client/config"
	"github.com/nange/easyss/v3/client/tun"
	"github.com/nange/easyss/v3/cmd/easyss/internal/tray"
	"github.com/nange/easyss/v3/cmd/easyss/internal/tunhelper"
	"github.com/nange/easyss/v3/crypto"
	"github.com/nange/easyss/v3/runner"
	"github.com/stretchr/testify/require"
)

func TestFriendlyConfigError(t *testing.T) {
	var v any
	err := json.Unmarshal([]byte(`{"servers": [`), &v)
	var syntaxErr *json.SyntaxError
	require.ErrorAs(t, err, &syntaxErr, "expected *json.SyntaxError, got %T", err)
	got := friendlyConfigError(syntaxErr)
	require.Equal(t, "JSON配置文件解析失败："+syntaxErr.Error(), got, "unexpected JSON error message: %q", got)

	var mm map[string]int
	err = json.Unmarshal([]byte(`{"timeout": "abc"}`), &mm)
	var typeErr *json.UnmarshalTypeError
	require.ErrorAs(t, err, &typeErr, "expected *json.UnmarshalTypeError, got %T", err)
	got = friendlyConfigError(typeErr)
	require.Equal(t, "JSON配置文件解析失败："+typeErr.Error(), got, "unexpected JSON type error message: %q", got)

	got = friendlyConfigError(fs.ErrNotExist)
	require.Equal(t, "配置文件不存在："+fs.ErrNotExist.Error(), got, "unexpected not-exist message: %q", got)

	got = friendlyConfigError(errors.New("server is required"))
	require.Equal(t, "配置文件加载失败：server is required", got, "unexpected generic message: %q", got)
}

func TestFriendlyStartupError(t *testing.T) {
	// 当前平台的 net 错误：Unix 是 EADDRINUSE，Windows 是 WSAEADDRINUSE。
	msg := friendlyStartupError(addrInUseTestErr())
	require.Contains(t, msg, "本地端口可能被占用", "EADDRINUSE should get the port-in-use hint: %q", msg)

	// 空密码（crypto.ErrPasswordEmpty）。
	passwordErr := fmt.Errorf("derive master key: %w", crypto.ErrPasswordEmpty)
	msg = friendlyStartupError(passwordErr)
	require.Contains(t, msg, "服务器密码为空", "empty-password error should get the config hint: %q", msg)

	// HTTP 代理未启用 socks_port（runner.ErrSocksRequired）。
	socksRequiredErr := fmt.Errorf("runner: %w", runner.ErrSocksRequired)
	msg = friendlyStartupError(socksRequiredErr)
	require.Contains(t, msg, "socks_port 需大于 0", "socks-required error should get the config hint: %q", msg)

	// forward DNS 缺本地 socks5 入口（runner.ErrForwardDNSRequiresSocks）。
	forwardDNSErr := fmt.Errorf("runner: %w", runner.ErrForwardDNSRequiresSocks)
	msg = friendlyStartupError(forwardDNSErr)
	require.Contains(t, msg, "socks_port 需大于 0", "forward-dns error should get the config hint: %q", msg)

	other := errors.New("boom")
	msg = friendlyStartupError(other)
	require.Equal(t, "服务启动失败：boom", msg, "unexpected generic startup message: %q", msg)
}

func TestFriendlyStartupWarning(t *testing.T) {
	// 非致命的启动警告（例如自定义规则文件加载失败）保留 "启动警告" 前缀和详情。
	msg := friendlyStartupWarning(errors.New("load custom rule file: open direct.txt: no such file or directory"))
	require.Equal(t, "启动警告：load custom rule file: open direct.txt: no such file or directory", msg, "unexpected startup warning message: %q", msg)

	// 服务端域名解析失败（runner.ErrServerDomainUnresolved）单独给出
	// "网络可能尚未就绪、已在后台重试" 的说明，且 errors.Join 包装后仍能识别。
	resolveErr := errors.Join(
		errors.New("load custom rule file: boom"),
		fmt.Errorf("%w: proxy.example.com: %v", runner.ErrServerDomainUnresolved, errors.New("dns boom")),
	)
	msg = friendlyStartupWarning(resolveErr)
	for _, want := range []string{"启动警告", "网络尚未就绪", "后台自动重试", resolveErr.Error()} {
		require.Contains(t, msg, want, "server-domain warning %q is missing %q", msg, want)
	}

	// bind_all 无鉴权（runner.ErrProxyExposedWithoutAuth）要提示配置项，并与域名警告
	// 同时出现时逐条列出，不能只显示其中一条。
	exposureErr := fmt.Errorf("%w: socks5=[::]:1080", runner.ErrProxyExposedWithoutAuth)
	msg = friendlyStartupWarning(exposureErr)
	for _, want := range []string{"安全警告", "bind_all", "auth_username", "auth_password", exposureErr.Error()} {
		require.Contains(t, msg, want, "exposure warning %q is missing %q", msg, want)
	}
	msg = friendlyStartupWarning(errors.Join(exposureErr, resolveErr))
	for _, want := range []string{"安全警告", "网络尚未就绪"} {
		require.Contains(t, msg, want, "joined warning %q is missing %q", msg, want)
	}
}

// TestFriendlyStartupWarningJoinedFitsNotification 固定多警告的总长与去重：通知正文在
// Windows 上只有 255 个 UTF-16 单位（systray 的 szInfo），两条警告各带一份完整详情会
// 把后一条挤出可见区域；详情只保留在日志里。
func TestFriendlyStartupWarningJoinedFitsNotification(t *testing.T) {
	exposure := fmt.Errorf("%w: socks5=[::]:1080, http=[::]:2080", runner.ErrProxyExposedWithoutAuth)
	domain := fmt.Errorf("%w: proxy.example.com: %v", runner.ErrServerDomainUnresolved, errors.New("dns boom"))
	msg := friendlyStartupWarning(errors.Join(exposure, domain))

	for _, want := range []string{"安全警告", "网络尚未就绪"} {
		require.Contains(t, msg, want, "joined warning %q is missing %q", msg, want)
	}
	require.NotContains(t, msg, exposure.Error(), "detail must not be repeated per warning: %q", msg)
	require.NotContains(t, msg, domain.Error(), "detail must not be repeated per warning: %q", msg)
	n := len(utf16.Encode([]rune(msg)))
	require.LessOrEqual(t, n, 255, "joined warning is %d UTF-16 units, want <= 255: %q", n, msg)
}

func TestCanStartTunNow(t *testing.T) {
	require.True(t, canStartTunNow(nil), "nil core must be treated as ready")
	require.True(t, canStartTunNow(fakeDomainReadiness{}), "an uninitialized ready channel must be treated as ready")

	open := make(chan struct{})
	require.False(t, canStartTunNow(fakeDomainReadiness{ready: open}), "an open ready channel must defer the TUN start")
	close(open)
	require.True(t, canStartTunNow(fakeDomainReadiness{ready: open}), "a closed ready channel must allow the TUN start")
}

func TestWatchServerDomainReady(t *testing.T) {
	ui := newStubAppUI()
	notified := ui.domainReady

	ready, done := make(chan struct{}), make(chan struct{})
	a := &App{ui: ui}
	gen := coreGen.Add(1)
	a.watchServerDomainReady(fakeDomainReadiness{ready: ready, done: done}, gen, true, true)

	select {
	case msg := <-notified:
		require.Failf(t, "notified before the domain became ready", "%q", msg)
	case <-time.After(50 * time.Millisecond):
	}

	close(ready)
	select {
	case msg := <-notified:
		// TUN 被跳过时，恢复通知要额外提醒如何重新开启全局流量。
		for _, want := range []string{"已就绪", "重新开启"} {
			require.Contains(t, msg, want, "unexpected recovery notification %q, missing %q", msg, want)
		}
	case <-time.After(2 * time.Second):
		require.Fail(t, "no notification after the domain became ready")
	}

	// 启动即就绪（pending=false）不派发通知。
	ready2, done2 := make(chan struct{}), make(chan struct{})
	close(ready2)
	a.watchServerDomainReady(fakeDomainReadiness{ready: ready2, done: done2}, coreGen.Add(1), false, false)
	select {
	case msg := <-notified:
		require.Failf(t, "a non-degraded start must not notify on recovery", "%q", msg)
	case <-time.After(50 * time.Millisecond):
	}

	// 核心被替换（序号更新）后，过期核心不再弹通知。
	ready3, done3 := make(chan struct{}), make(chan struct{})
	a.watchServerDomainReady(fakeDomainReadiness{ready: ready3, done: done3}, coreGen.Add(1), true, false)
	coreGen.Add(1) // 模拟下一次 App.Start
	close(ready3)
	select {
	case msg := <-notified:
		require.Failf(t, "a stale core must not notify", "%q", msg)
	case <-time.After(50 * time.Millisecond):
	}

	// 核心已停止：就绪信号到达也不通知（TUN 被跳过的提示走同一通道）。
	ready4, done4 := make(chan struct{}), make(chan struct{})
	ui4 := newStubAppUI()
	a4 := &App{ui: ui4}
	a4.watchServerDomainReady(fakeDomainReadiness{ready: ready4, done: done4}, coreGen.Add(1), true, true)
	close(done4)
	close(ready4)
	select {
	case msg := <-ui4.domainReady:
		require.Failf(t, "a stopped core must not notify", "%q", msg)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestFriendlyTunError(t *testing.T) {
	// 由 Stop() 取消的启动（关闭开关、切换服务器、退出应用）不算失败：
	// 不得显示任何内容，否则每次关闭 TUN 都会弹出一条通知。
	msg := friendlyTunError(context.Canceled)
	require.Empty(t, msg, "context.Canceled must not notify, got %q", msg)
	msg = friendlyTunError(fmt.Errorf("tun: start engine: %w", context.Canceled))
	require.Empty(t, msg, "a wrapped context.Canceled must not notify, got %q", msg)
	msg = friendlyTunError(nil)
	require.Empty(t, msg, "nil error must not notify, got %q", msg)

	// 用户取消了 pkexec/osascript 授权对话框：提权器在 helper 启动前退出，
	// 这是用户意图而非故障，因此同样保持静默。
	cancelled := fmt.Errorf("%w: pkexec: exit status 126: Request dismissed", tunhelper.ErrStartup)
	msg = friendlyTunError(cancelled)
	require.Empty(t, msg, "a cancelled auth dialog must not notify, got %q", msg)
	osascript := fmt.Errorf("%w: osascript: exit status 1: User canceled", tunhelper.ErrStartup)
	msg = friendlyTunError(osascript)
	require.Empty(t, msg, "a cancelled admin dialog must not notify, got %q", msg)

	// 缺少权限时保留可操作的建议提示。
	perm := fmt.Errorf("tun: create device: open /dev/net/tun: %w", fs.ErrPermission)
	msg = friendlyTunError(perm)
	require.Contains(t, msg, "需要管理员权限", "an fs.ErrPermission failure should get the elevation hint: %q", msg)

	// 创建脚本失败（非权限原因）走 typed sentinel，文案说明已回滚。
	createErr := fmt.Errorf("%w: exit status 1", tun.ErrCreateDevice)
	msg = friendlyTunError(createErr)
	require.Contains(t, msg, "已回滚", "a create-device failure should get the rollback hint: %q", msg)

	// 其他任何错误都会同时说明缺失的功能、代理核心仍然可用的事实，
	// 以及底层原因。
	engineErr := errors.New("tun: start engine: boom")
	msg = friendlyTunError(engineErr)
	for _, want := range []string{"Tun2socks 启动失败", "系统全局流量未生效", "代理（SOCKS5/HTTP）仍可正常使用", engineErr.Error()} {
		require.Contains(t, msg, want, "generic TUN message %q is missing %q", msg, want)
	}
}

// TestTrayTunStartFailureUnchecksTheMenu 守住失败后菜单必须回到未勾选：引擎没在跑，
// 勾着会让用户以为它在跑。会话拆除由 session.rollbackFailedTunStart 负责，不在此用例范围。
func TestTrayTunStartFailureUnchecksTheMenu(t *testing.T) {
	a := &trayApp{App: New(&clientconfig.ClientConfig{}, ""), shell: tray.NewShell()}

	a.object = tray.NewObjectMenu(systray.NewMenu(), &clientconfig.ClientConfig{}, func() {}, func() {})
	a.object.SetTunChecked(true)

	a.tunStartFailed(fmt.Errorf("%w: boom", tun.ErrCreateDevice))
	require.False(t, a.object.TunChecked(), "失败后菜单必须回到未勾选")

	// 主动停止（context.Canceled）：同样回滚勾选，但不打扰用户（消息为空）。
	a.object.SetTunChecked(true)
	a.tunStartFailed(fmt.Errorf("tun: start engine: %w", context.Canceled))
	require.False(t, a.object.TunChecked(), "被主动取消的启动同样必须回滚菜单")
}

// TestTunStartFailureTextIsEmptyForUserCancelledStarts 固化"不打扰用户"的判定：
// 用户主动造成的失败（停止、关闭开关、取消授权）不产生任何面向用户的消息，
// 其余失败必须带上下文。
func TestTunStartFailureTextIsEmptyForUserCancelledStarts(t *testing.T) {
	msg := friendlyTunError(context.Canceled)
	require.Empty(t, msg, "a cancelled start must not produce a message, got %q", msg)
	msg = friendlyTunError(fmt.Errorf("%w: boom", tun.ErrCreateDevice))
	require.Contains(t, msg, "Tun2socks 启动失败", "a real failure must produce a message, got %q", msg)
}
