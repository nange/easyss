//go:build !headless && linux

package logview

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// maxUnixSocketPath 是保守的 sun_path 预算：Linux 允许 108 字节，超限时 bind 只报
// "invalid argument"，看不出真正原因。
const maxUnixSocketPath = 104

// waylandRuntimeDir 返回一个短目录：临时根目录可能很深，而 Unix socket 的 sun_path
// 只有约 108 字节，超限时 bind 只报 "invalid argument"。
func waylandRuntimeDir(t *testing.T, withSocket bool) string {
	t.Helper()

	dir, err := os.MkdirTemp("", "easyss-wl")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	socketPath := filepath.Join(dir, "wayland-0")
	if len(socketPath) > maxUnixSocketPath {
		// 被测代码的任何部分都不依赖路径长度，因此临时根目录过深
		// 只是环境限制，不是测试失败。
		t.Skipf("temp root leaves no sun_path budget: %d bytes for %s", len(socketPath), socketPath)
	}

	if withSocket {
		ln, err := net.Listen("unix", socketPath)
		require.NoError(t, err, "listen on %s", socketPath)
		t.Cleanup(func() { ln.Close() }) //nolint:errcheck

		// 测试前提：Unix listener 确实是 socket，因此 firstWaylandDisplay
		// 中基于 ModeSocket 的检查（而非名称）才会接受它。
		info, err := os.Stat(socketPath)
		require.NoError(t, err)
		require.NotZero(t, info.Mode()&os.ModeSocket, "%s is not a socket: mode %v", socketPath, info.Mode())
	}

	return dir
}

func TestFirstWaylandDisplay(t *testing.T) {
	t.Run("运行目录不存在", func(t *testing.T) {
		got := firstWaylandDisplay(filepath.Join(waylandRuntimeDir(t, false), "missing"))
		assert.Empty(t, got, "firstWaylandDisplay = %q, want empty", got)
	})

	t.Run("没有 wayland socket", func(t *testing.T) {
		dir := waylandRuntimeDir(t, false)
		// 不匹配的条目，以及名称匹配但不是 socket 的文件：只有真正的
		// socket 才会被返回，否则名为 wayland-0 的过期锁文件会被当作
		// WAYLAND_DISPLAY 传给托盘。
		err := os.WriteFile(filepath.Join(dir, "bus"), nil, 0o600)
		require.NoError(t, err)
		err = os.WriteFile(filepath.Join(dir, "wayland-0"), nil, 0o600)
		require.NoError(t, err)
		got := firstWaylandDisplay(dir)
		assert.Empty(t, got, "firstWaylandDisplay = %q, want empty", got)
	})

	t.Run("返回第一个 wayland socket", func(t *testing.T) {
		got, want := firstWaylandDisplay(waylandRuntimeDir(t, true)), "wayland-0"
		assert.Equal(t, want, got, "firstWaylandDisplay = %q, want %q", got, want)
	})

	// 该辅助函数只会被传入不会失败的 GLOB 模式
	// （目录与 "wayland-*" 的 filepath.Join），因此 ErrBadPattern
	// 分支没有可达的输入可供测试。
}

func TestSessionLaunchPassesThroughNonRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root wraps the command with runuser")
	}

	argv := []string{"xdg-open", "/tmp/easyss.log"}
	got := sessionLaunch(argv)
	require.Equal(t, argv, got, "sessionLaunch = %v, want %v", got, argv)
}
