//go:build !headless

package logview

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/nange/easyss/v3/util"
	"github.com/stretchr/testify/require"
)

// fakeBin 是 fakeLookPath 报告的、也是下面所有预期所用的可执行文件路径。
// 它在所有平台上都保持 POSIX 风格：它填充的终端表只在 linux 上使用。
func fakeBin(name string) string {
	return "/usr/bin/" + name
}

// binName 从路径中剥离目录部分，对 POSIX 和 Windows 分隔符一视同仁，
// 以便下面的 fake 在所有平台上行为一致。
func binName(path string) string {
	return path[strings.LastIndexAny(path, `/\`)+1:]
}

// fakeLookPath 模拟一个只包含给定可执行文件的 PATH。
func fakeLookPath(installed ...string) func(string) (string, error) {
	available := make(map[string]bool, len(installed))
	for _, bin := range installed {
		available[binName(bin)] = true
	}

	return func(name string) (string, error) {
		if available[binName(name)] {
			return fakeBin(binName(name)), nil
		}
		return "", exec.ErrNotFound
	}
}

// 日志是不带 BOM 的 UTF-8：Windows PowerShell 5.1 的 Get-Content 默认按 ANSI 代码页解码，
// 少了 -Encoding UTF8 中文就是乱码；路径必须按字面量传入并转义单引号。
func TestWindowsLogViewerArgv(t *testing.T) {
	cases := []struct {
		name string
		path string
		want string
	}{
		{
			name: "plain path",
			path: `C:\Users\nange\Easyss\easyss.log`,
			want: `Get-Content -LiteralPath 'C:\Users\nange\Easyss\easyss.log' -Wait -Tail 100 -Encoding UTF8`,
		},
		{
			name: "wildcard characters stay literal",
			path: `C:\logs [old]\easyss.log`,
			want: `Get-Content -LiteralPath 'C:\logs [old]\easyss.log' -Wait -Tail 100 -Encoding UTF8`,
		},
		{
			name: "single quote is doubled",
			path: `C:\Users\o'neil\easyss.log`,
			want: `Get-Content -LiteralPath 'C:\Users\o''neil\easyss.log' -Wait -Tail 100 -Encoding UTF8`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			argv := windowsLogViewerArgv(tc.path)
			got := strings.Join(argv[:4], " ")
			require.Equal(t, "cmd /c start powershell", got, "launcher = %q, want cmd /c start powershell", got)
			got = argv[len(argv)-1]
			require.Equal(t, tc.want, got, "script = %q, want %q", got, tc.want)
		})
	}
}

// 托盘在 macOS 上用 Terminal.app 跟踪日志，启动时必须先展示最近 logTailLines 行。
// 路径要过 AppleScript 和 shell 两层引用，下面逐项固定住转义后的脚本。
func TestDarwinLogViewerArgv(t *testing.T) {
	cases := []struct {
		name string
		path string
		want string
	}{
		{
			name: "plain path",
			path: "/Users/nange/Easyss/easyss.log",
			want: `tell application "Terminal" to do script "tail -n {lines} -f /Users/nange/Easyss/easyss.log"`,
		},
		{
			name: "spaces",
			path: "/Users/nange/Easyss dir/easyss.log",
			want: `tell application "Terminal" to do script "tail -n {lines} -f '/Users/nange/Easyss dir/easyss.log'"`,
		},
		{
			name: "double quote",
			path: `/tmp/a"b.log`,
			want: `tell application "Terminal" to do script "tail -n {lines} -f '/tmp/a\"b.log'"`,
		},
		{
			name: "backslash",
			path: `/tmp/a\b.log`,
			want: `tell application "Terminal" to do script "tail -n {lines} -f '/tmp/a\\b.log'"`,
		},
		{
			name: "single quote",
			path: "/tmp/it's.log",
			want: `tell application "Terminal" to do script "tail -n {lines} -f '/tmp/it'\\''s.log'"`,
		},
		{
			// 路径被单引号包住，$ 和反引号不会在 shell 里展开。
			name: "shell metacharacters",
			path: "/tmp/$HOME`whoami`.log",
			want: "tell application \"Terminal\" to do script \"tail -n {lines} -f '/tmp/$HOME`whoami`.log'\"",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			argv := darwinLogViewerArgv(tc.path)
			require.Len(t, argv, 5, "argv = %q, want osascript with two -e scripts", argv)
			require.Equal(t, "osascript", argv[0], "argv = %q, want osascript with two -e scripts", argv)
			require.Equal(t, "-e", argv[1], "argv = %q, want osascript with two -e scripts", argv)
			require.Equal(t, "-e", argv[3], "argv = %q, want osascript with two -e scripts", argv)
			wantScript := strings.ReplaceAll(tc.want, "{lines}", strconv.Itoa(logTailLines))
			require.Equal(t, wantScript, argv[2], "script = %q, want %q", argv[2], wantScript)
			wantActivate := `tell application "Terminal" to activate`
			require.Equal(t, wantActivate, argv[4], "activate script = %q, want %q", argv[4], wantActivate)
		})
	}
}

// TestDarwinLogViewerArgvCompiles 用 osacompile 校验脚本语法：漏转义时 osascript 只在
// 运行时才报语法错误，而 StartDetached 丢弃退出码，用户只会看到「点了没反应」。
func TestDarwinLogViewerArgvCompiles(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("osacompile is available on macOS only")
	}
	osa, err := exec.LookPath("osacompile")
	if err != nil {
		t.Skipf("osacompile not found: %v", err)
	}

	paths := []string{
		"/tmp/plain.log",
		"/tmp/a dir/easyss.log",
		`/tmp/a"b.log`,
		`/tmp/a\b.log`,
		"/tmp/it's.log",
		"/tmp/$HOME" + "`whoami`.log",
	}
	for _, path := range paths {
		argv := darwinLogViewerArgv(path)
		out := filepath.Join(t.TempDir(), "viewer.scpt")
		cmd := exec.Command(osa, "-o", out, "-e", argv[2], "-e", argv[4])
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "osacompile rejected the script for %q: %v\n%s", path, err, output)
	}
}

func TestBinName(t *testing.T) {
	// fake 必须在每个平台上解析出相同的可执行文件，因此这里直接断言分隔符
	// 的处理，而不是依赖 filepath——它的 Windows 版本同样接受反斜杠。
	cases := map[string]string{
		"foot":                      "foot",
		"/usr/bin/foot":             "foot",
		`\usr\bin\foot`:             "foot",
		`C:\Program Files\foot.exe`: "foot.exe",
		"":                          "",
	}

	for in, want := range cases {
		got := binName(in)
		require.Equal(t, want, got, "binName(%q) = %q, want %q", in, got, want)
	}
}

// testLogOpener 返回带生产实现的日志查看器，测试在构造后只覆盖自己需要的那一项。
func testLogOpener() Opener { return Default() }

func TestLogViewerArgv(t *testing.T) {
	const logPath = "/home/nange/Easyss/easyss.log"
	tailArgv := []string{"tail", "-n", strconv.Itoa(logTailLines), "-f", logPath}

	cases := []struct {
		name      string
		terminal  string
		installed []string
		want      []string
	}{
		{
			name:      "omarchy: TERMINAL points at the xdg launcher",
			terminal:  "xdg-terminal-exec",
			installed: []string{"xdg-terminal-exec", "alacritty"},
			want:      append([]string{fakeBin("xdg-terminal-exec"), "--"}, tailArgv...),
		},
		{
			// XDG 启动器优先于其下方的 Wayland 终端：这正是会话本身会使用的。
			name:      "xdg launcher wins without TERMINAL",
			installed: []string{"xdg-terminal-exec", "alacritty", "foot"},
			want:      append([]string{fakeBin("xdg-terminal-exec"), "--"}, tailArgv...),
		},
		{
			name:      "TERMINAL=foot",
			terminal:  "foot",
			installed: []string{"foot", "alacritty"},
			want:      append([]string{fakeBin("foot"), "-e"}, tailArgv...),
		},
		{
			name:      "TERMINAL given as an absolute path",
			terminal:  fakeBin("foot"),
			installed: []string{"foot"},
			want:      append([]string{fakeBin("foot"), "-e"}, tailArgv...),
		},
		{
			name:      "unknown TERMINAL falls back to the xterm -e convention",
			terminal:  "myterm",
			installed: []string{"myterm"},
			want:      append([]string{fakeBin("myterm"), "-e"}, tailArgv...),
		},
		{
			name:      "known TERMINAL that is not installed falls back to the table",
			terminal:  "kitty",
			installed: []string{"alacritty"},
			want:      append([]string{fakeBin("alacritty"), "-e"}, tailArgv...),
		},
		{
			name:      "unknown TERMINAL that is not installed falls back to the table",
			terminal:  "ghostty-ng",
			installed: []string{"foot"},
			want:      append([]string{fakeBin("foot"), "-e"}, tailArgv...),
		},
		{
			name:      "wayland terminals come before the x11 ones",
			installed: []string{"alacritty", "gnome-terminal"},
			want:      append([]string{fakeBin("alacritty"), "-e"}, tailArgv...),
		},
		{
			name:      "gnome-terminal keeps its -- separator",
			installed: []string{"gnome-terminal"},
			want:      append([]string{fakeBin("gnome-terminal"), "--"}, tailArgv...),
		},
		{
			name:      "kitty takes the command without a separator",
			installed: []string{"kitty"},
			want:      append([]string{fakeBin("kitty")}, tailArgv...),
		},
		{
			name:      "wezterm",
			installed: []string{"wezterm"},
			want:      append([]string{fakeBin("wezterm"), "start", "--"}, tailArgv...),
		},
		{
			// 只接受单个 shell 字符串的终端，其命令会被拼接并加引号。
			name:      "xfce4-terminal takes a shell string",
			installed: []string{"xfce4-terminal"},
			want:      []string{fakeBin("xfce4-terminal"), "--command", fmt.Sprintf("tail -n %d -f %s", logTailLines, logPath)},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("TERMINAL", c.terminal)
			o := testLogOpener()
			o.lookPath = fakeLookPath(c.installed...)

			got, err := o.logViewerArgv(logPath)
			require.NoError(t, err, "logViewerArgv returned an error")
			require.Equal(t, c.want, got, "unexpected argv:\n got: %q\nwant: %q", got, c.want)
		})
	}
}

func TestLogViewerArgvQuotesPathsInShellStrings(t *testing.T) {
	t.Setenv("TERMINAL", "")
	o := testLogOpener()
	o.lookPath = fakeLookPath("xfce4-terminal")

	const logPath = "/home/nange/Easyss dir/it's.log"
	got, err := o.logViewerArgv(logPath)
	require.NoError(t, err, "logViewerArgv returned an error")

	want := []string{fakeBin("xfce4-terminal"), "--command", fmt.Sprintf(`tail -n %d -f '/home/nange/Easyss dir/it'\''s.log'`, logTailLines)}
	require.Equal(t, want, got, "unexpected argv:\n got: %q\nwant: %q", got, want)
}

func TestLogViewerArgvWithoutTerminal(t *testing.T) {
	t.Setenv("TERMINAL", "")
	o := testLogOpener()
	o.lookPath = fakeLookPath()

	_, err := o.logViewerArgv("/tmp/easyss.log")
	require.ErrorIs(t, err, errNoTerminalEmulator, "expected errNoTerminalEmulator, got %v", err)
	// 错误消息必须说明探测了哪些程序：旧版本只报告
	// "no supported terminal emulator found"，完全没有提示日志查看器
	// 为什么拒绝打开。
	for _, bin := range []string{"xdg-terminal-exec", "alacritty", "foot", "gnome-terminal"} {
		require.Contains(t, err.Error(), bin, "error %q should list the probed terminal %q", err, bin)
	}
}

func TestOpenLogFileErrors(t *testing.T) {
	for _, filePath := range []string{"", "   "} {
		_, err := testLogOpener().Open(filePath)
		require.ErrorIs(t, err, errLogFileNotConfigured, "expected errLogFileNotConfigured for %q, got %v", filePath, err)
	}

	missing := filepath.Join(t.TempDir(), "not-there.log")
	_, err := testLogOpener().Open(missing)
	require.ErrorIs(t, err, fs.ErrNotExist, "expected fs.ErrNotExist for a missing log file, got %v", err)
}

// writeTestLog 写入一个包含 "line 1" .. "line N" 各行的日志文件。
func writeTestLog(t *testing.T, lines int) string {
	t.Helper()

	filePath := filepath.Join(t.TempDir(), "easyss.log")
	content := make([]string, 0, lines)
	for i := 1; i <= lines; i++ {
		content = append(content, fmt.Sprintf("line %d", i))
	}
	err := os.WriteFile(filePath, []byte(strings.Join(content, "\n")+"\n"), 0o600)
	require.NoError(t, err, "write test log")

	return filePath
}

// stubDefaultApp 让 opener 记录交给桌面默认应用程序的路径，而不真正打开窗口。
func stubDefaultApp(o *Opener) *string {
	opened := new(string)
	o.open = func(path string) error {
		*opened = path
		return nil
	}
	return opened
}

func TestOpenLogSnapshot(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the snapshot fallback is used on linux only")
	}

	const totalLines = logSnapshotLines + 50
	logPath := writeTestLog(t, totalLines)
	o := testLogOpener()
	opened := stubDefaultApp(&o)

	err := o.openLogSnapshot(logPath)
	require.NoError(t, err, "openLogSnapshot failed")
	require.NotEmpty(t, *opened, "expected the snapshot to be handed to the default application")
	t.Cleanup(func() { _ = os.Remove(*opened) })

	info, err := os.Stat(*opened)
	require.NoError(t, err, "snapshot not found")
	// 托盘可能以 root 身份运行，因此快照必须对打开它的桌面用户可读。
	got := info.Mode().Perm()
	require.Equal(t, os.FileMode(0o644), got, "snapshot mode = %o, want 644", got)

	data, err := os.ReadFile(*opened)
	require.NoError(t, err, "read snapshot")
	content := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	require.Len(t, content, logSnapshotLines, "snapshot has %d lines, want %d", len(content), logSnapshotLines)
	require.Equal(t, fmt.Sprintf("line %d", totalLines-logSnapshotLines+1), content[0], "snapshot starts at %q, want the tail of the log", content[0])
	last := content[len(content)-1]
	require.Equal(t, fmt.Sprintf("line %d", totalLines), last, "snapshot ends at %q, want line %d", last, totalLines)
}

// TestOpenLogFileFallsBackWithoutTerminal 覆盖在没有安装任何受支持终端模拟器
// 的桌面上的完整流程：日志以快照方式打开，而不是直接失败。
func TestOpenLogFileFallsBackWithoutTerminal(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the terminal table is used on linux only")
	}

	logPath := writeTestLog(t, 5)
	t.Setenv("TERMINAL", "")
	o := testLogOpener()
	o.lookPath = fakeLookPath()
	opened := stubDefaultApp(&o)

	fallback, err := o.Open(logPath)
	require.NoError(t, err, "Open failed")
	require.True(t, fallback, "expected the snapshot fallback to be reported")
	require.NotEmpty(t, *opened, "expected the snapshot to be handed to the default application")
	t.Cleanup(func() { _ = os.Remove(*opened) })
}

func TestStartDetached(t *testing.T) {
	err := util.StartDetached(nil)
	require.Error(t, err, "expected an error for an empty command")
	err = util.StartDetached([]string{filepath.Join(t.TempDir(), "does-not-exist")})
	require.Error(t, err, "expected an error for a missing executable")

	if runtime.GOOS == "windows" {
		t.Skip("the true(1) helper is not available on windows")
	}
	trueBin, err := exec.LookPath("true")
	if err != nil {
		t.Skipf("true not found: %v", err)
	}
	// 必须在不等待子进程的情况下返回。
	err = util.StartDetached([]string{trueBin})
	require.NoError(t, err, "util.StartDetached failed")
}

// TestLogViewerArgvOnHost 针对运行测试的机器的真实 PATH 解析终端表，
// 这正是托盘在运行时的行为。在没有终端模拟器的主机上会跳过该测试。
func TestLogViewerArgvOnHost(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the terminal table is used on linux only")
	}

	const logPath = "/tmp/easyss.log"
	o := testLogOpener()
	argv, err := o.logViewerArgv(logPath)
	if err != nil {
		t.Skipf("no terminal emulator available on this host: %v", err)
	}

	if term := strings.TrimSpace(os.Getenv("TERMINAL")); term != "" {
		bin, lookErr := exec.LookPath(strings.Fields(term)[0])
		if lookErr == nil {
			require.Equal(t, bin, argv[0], "$TERMINAL=%q should win, got %q", term, argv[0])
		}
	}

	joined := strings.Join(argv, " ")
	require.Contains(t, joined, fmt.Sprintf("tail -n %d -f", logTailLines), "argv %q does not tail %s", argv, logPath)
	require.Contains(t, joined, logPath, "argv %q does not tail %s", argv, logPath)
	_, err = os.Stat(argv[0])
	require.NoError(t, err, "resolved terminal %q is not executable", argv[0])

	t.Logf("resolved terminal argv: %q (TERMINAL=%q)", argv, os.Getenv("TERMINAL"))
}

func TestFriendlyCatLogError(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{nil, ""},
		{errLogFileNotConfigured, "日志文件未配置：请在 config.json 中设置 log.file_path，日志才会写入文件。"},
		{errNoTerminalEmulator, "未找到可用的终端模拟器：请安装 xdg-terminal-exec、alacritty、foot 等终端，或设置 $TERMINAL 环境变量。"},
		{fs.ErrNotExist, "日志文件不存在：" + fs.ErrNotExist.Error()},
		{fs.ErrPermission, "没有权限读取日志文件：" + fs.ErrPermission.Error()},
		{errors.New("boom"), "打开日志失败：boom"},
	}

	for _, c := range cases {
		got := FriendlyError(c.err)
		require.Equal(t, c.want, got, "FriendlyError(%v) = %q, want %q", c.err, got, c.want)
	}
}
