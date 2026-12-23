//go:build !headless

package tray

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/png"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gogpu/systray"
	"github.com/nange/easyss/v3/cmd/easyss/icon"
	"github.com/nange/easyss/v3/selfupdate"
	"github.com/stretchr/testify/require"
)

// fakeUpdateUI 记录状态机写了哪些界面动作；真实托盘上的徽标与通知无法断言。
type fakeUpdateUI struct {
	notified     []string
	readyNotices []string
	badges       int
	badgeTooltip string
	tooltips     []string
}

func (f *fakeUpdateUI) Notify(msg string) { f.notified = append(f.notified, msg) }

func (f *fakeUpdateUI) NotifyIfReady(msg string) { f.readyNotices = append(f.readyNotices, msg) }

func (f *fakeUpdateUI) SetIconAndTooltip(_ []byte, tooltip string) {
	f.badges++
	f.badgeTooltip = tooltip
}

func (f *fakeUpdateUI) SetTooltip(text string) { f.tooltips = append(f.tooltips, text) }

func newTestUpdater(ui UpdateUI) *Updater {
	return NewUpdater(UpdateDeps{
		Menu: systray.NewMenu(),
		UI:   ui,
		Port: func() int { return 0 },
		Check: func(context.Context, *selfupdate.Client) (*selfupdate.Release, error) {
			return nil, errors.New("offline")
		},
		// 真实实现成功时会退出进程；测试若误走下载/重启路径，返回错误比 nil 更早暴露。
		Download: func(context.Context, int, *selfupdate.Release) error {
			return errors.New("download is not expected in this test")
		},
		Install: func() error { return errors.New("install is not expected in this test") },
		Every:   time.Hour,
		Closing: make(chan struct{}),
	})
}

func TestUpdateAvailableLabels(t *testing.T) {
	label := updateAvailableItemLabel("v3.0.1")
	require.Equal(t, "发现新版本 v3.0.1，点击更新", label, "unexpected menu label: %q", label)

	tooltip := updateTooltipText("v3.0.1")
	require.True(t, strings.HasPrefix(tooltip, AppName+": "), "tooltip should start with the app name: %q", tooltip)
	require.Contains(t, tooltip, "v3.0.1", "tooltip should carry the latest tag: %q", tooltip)

	long := updateTooltipText(strings.Repeat("x", 500))
	n := len([]rune(long))
	require.LessOrEqual(t, n, updateTooltipMax, "tooltip rune length = %d, want <= %d", n, updateTooltipMax)
}

func TestUpdateUpToDateText(t *testing.T) {
	got, want := updateUpToDateText("v3.0.1"), "已是最新版本(v3.0.1)"
	require.Equal(t, want, got, "unexpected up-to-date text: got %q, want %q", got, want)
}

func TestUpdateCheckLoopRepeats(t *testing.T) {
	closing := make(chan struct{})
	u := NewUpdater(UpdateDeps{
		Menu: systray.NewMenu(),
		UI:   &fakeUpdateUI{},
		Port: func() int { return 0 },
		Check: func(context.Context, *selfupdate.Client) (*selfupdate.Release, error) {
			return nil, errors.New("offline")
		},
		Install: func() error { return nil },
		Every:   10 * time.Millisecond,
		Closing: closing,
	})

	// 测 runUpdateCheckLoop 而非 autoCheckUpdate：后者先等 updateCheckDelay（一分钟），且对未注入
	// git tag 的构建完全跳过循环。run 用桩函数——真实路径会把状态留在 "checking" 直到 4 秒后的
	// scheduleUpdateMenuReset，等于把定时器回调泄漏到测试二进制的其余部分。
	checked := make(chan struct{})
	var once sync.Once
	var checks atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		u.runUpdateCheckLoop(func() {
			if checks.Add(1) >= 2 {
				once.Do(func() { close(checked) })
			}
		})
	}()

	select {
	case <-checked:
	case <-time.After(2 * time.Second):
		require.Fail(t, "periodic update check did not repeat")
	}

	close(closing)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		require.Fail(t, "check loop did not stop on shutdown")
	}
}

func TestTimedUpdateCheckIntervalJitter(t *testing.T) {
	minInterval := time.Duration(float64(updateCheckInterval) * (1 - updateCheckJitter))
	maxInterval := time.Duration(float64(updateCheckInterval) * (1 + updateCheckJitter))

	sawDifferent := false
	for range 50 {
		got := UpdateCheckInterval()
		require.GreaterOrEqual(t, got, minInterval, "interval %v outside [%v, %v]", got, minInterval, maxInterval)
		require.LessOrEqual(t, got, maxInterval, "interval %v outside [%v, %v]", got, minInterval, maxInterval)
		if got != updateCheckInterval {
			sawDifferent = true
		}
	}
	require.True(t, sawDifferent, "jitter never changed the interval")
}

func TestShouldNotifyOncePerTag(t *testing.T) {
	u := &Updater{}

	require.True(t, u.shouldNotify("v3.0.1"), "first notification for a tag should be shown")
	require.False(t, u.shouldNotify("v3.0.1"), "the same tag must not notify twice (e.g. on the next periodic check)")
	require.True(t, u.shouldNotify("v3.0.2"), "a newer tag should notify again")
}

func TestCheckUpdateRefusesActiveStates(t *testing.T) {
	// 状态机是菜单处理器、周期循环与安装器之间的唯一守卫：检查中与下载中不得再查 API。
	// Available 是例外——周期检查必须能从它重进 Checking，否则发现一次更新后再也看不到后续 release。
	var calls atomic.Int64
	u := newTestUpdater(&fakeUpdateUI{})
	u.check = func(context.Context, *selfupdate.Client) (*selfupdate.Release, error) {
		calls.Add(1)
		return nil, errors.New("offline")
	}
	u.state.Store(updateStateDownloading)

	u.checkUpdate(context.Background(), false)

	got := calls.Load()
	require.Zero(t, got, "check calls = %d, want 0 while an update is downloading", got)
}

// TestBeginUpdateCheckAcceptsAvailable 固定状态停在 Available 时下一次检查仍能进 Checking，
// 否则 24h 周期循环永远被 CAS 挡掉。
func TestBeginUpdateCheckAcceptsAvailable(t *testing.T) {
	u := &Updater{}
	u.state.Store(updateStateAvailable)

	wasAvailable, ok := u.beginUpdateCheck()
	require.True(t, ok, "check must be allowed to start while an update is available")
	require.True(t, wasAvailable, "beginUpdateCheck must report that the previous state was Available")
	got := u.state.Load()
	require.Equal(t, updateStateChecking, got, "state = %d, want checking", got)
}

// TestFinishUpdateCheckRestoresAvailable 固定没发现更新时也回到 Available 并保留菜单标签，不能丢掉待处理更新。
func TestFinishUpdateCheckRestoresAvailable(t *testing.T) {
	u := newTestUpdater(&fakeUpdateUI{})
	u.pendingUpdate = &selfupdate.Release{TagName: "v99.0.0"}
	u.state.Store(updateStateChecking)

	u.finishUpdateCheck(true)

	got := u.state.Load()
	require.Equal(t, updateStateAvailable, got, "state = %d, want available", got)
	gotTag := u.pendingUpdateTag()
	require.Equal(t, "v99.0.0", gotTag, "pending update = %q, want v99.0.0", gotTag)
}

// TestNotifyUpdateAvailableRefreshesBadgeOncePerTag 固定四个渠道的契约：徽标/tooltip/菜单项
// 每次检测都刷新，系统通知每个 tag 只发一次。
func TestNotifyUpdateAvailableRefreshesBadgeOncePerTag(t *testing.T) {
	ui := &fakeUpdateUI{}
	u := newTestUpdater(ui)

	u.notifyUpdateAvailable("v3.0.1")
	u.notifyUpdateAvailable("v3.0.1")

	require.Len(t, ui.notified, 1, "system notifications = %d, want 1 for a repeated tag", len(ui.notified))
	require.Contains(t, ui.notified[0], "v3.0.1", "notification lost the tag: %q", ui.notified[0])
	refreshes := ui.badges + len(ui.tooltips)
	require.Equal(t, 2, refreshes, "badge/tooltip refreshes = %d, want 2 (one per check)", refreshes)
	if ui.badges > 0 {
		require.Contains(t, ui.badgeTooltip, "v3.0.1", "badge tooltip lost the tag: %q", ui.badgeTooltip)
	} else {
		require.Contains(t, ui.tooltips[0], "v3.0.1", "fallback tooltip lost the tag: %q", ui.tooltips[0])
	}
}

// TestRunDownloadReportsDownloadFailure 固定下载失败要回到 Available 并让菜单项可重试。
func TestRunDownloadReportsDownloadFailure(t *testing.T) {
	ui := &fakeUpdateUI{}
	u := newTestUpdater(ui)
	u.download = func(context.Context, int, *selfupdate.Release) error {
		return errors.New("download failed")
	}
	u.install = func() error {
		require.Fail(t, "install must not run after a failed download")
		return nil
	}
	u.state.Store(updateStateDownloading)
	u.setUpdateItem("正在下载 v3.0.1 ...", true)

	u.runDownload(context.Background(), &selfupdate.Release{TagName: "v3.0.1"})

	got := u.state.Load()
	require.Equal(t, updateStateAvailable, got, "state = %d, want available", got)
	require.False(t, u.item.IsDisabled(), "菜单项必须恢复为可点击")
	require.Len(t, ui.notified, 1, "unexpected notifications: %q", ui.notified)
	require.Contains(t, ui.notified[0], "更新失败", "unexpected notifications: %q", ui.notified)
}

// TestRunDownloadReportsRestartFailure 固定"下载成功但重启失败"的收尾：通知、菜单项与状态都要回滚。
func TestRunDownloadReportsRestartFailure(t *testing.T) {
	ui := &fakeUpdateUI{}
	u := newTestUpdater(ui)
	u.download = func(context.Context, int, *selfupdate.Release) error { return nil }
	u.install = func() error { return errors.New("restart failed") }
	u.state.Store(updateStateDownloading)
	u.setUpdateItem("正在下载 v3.0.1 ...", true)

	u.runDownload(context.Background(), &selfupdate.Release{TagName: "v3.0.1"})

	got := u.state.Load()
	require.Equal(t, updateStateAvailable, got, "state = %d, want available", got)
	require.False(t, u.item.IsDisabled(), "菜单项必须恢复为可点击")
	require.Len(t, ui.notified, 2, "notifications = %q, want update + restart failure", ui.notified)
	require.Contains(t, ui.notified[0], "已更新到 v3.0.1", "first notification should report the installed tag: %q", ui.notified[0])
	require.Contains(t, ui.notified[1], "重启失败", "second notification should report the restart failure: %q", ui.notified[1])
}

// TestInteractiveCheckReportsFailure 固定交互式检查的失败会经界面通知，而不是只写日志。
func TestInteractiveCheckReportsFailure(t *testing.T) {
	ui := &fakeUpdateUI{}
	u := newTestUpdater(ui)
	u.check = func(context.Context, *selfupdate.Client) (*selfupdate.Release, error) {
		return nil, errors.New("network down")
	}

	u.checkUpdate(context.Background(), true)

	require.Len(t, ui.readyNotices, 1, "ready notices = %d, want 1", len(ui.readyNotices))
	require.Contains(t, ui.readyNotices[0], "检查更新失败", "unexpected failure notice: %q", ui.readyNotices[0])
}

func TestUpdateBadge(t *testing.T) {
	base := solidImage(32, 32, color.RGBA{R: 0x12, G: 0x34, B: 0x56, A: 0xFF})

	badged, err := icon.UpdateBadge(base)
	require.NoError(t, err, "UpdateBadge")

	img := decodePNG(t, badged)
	got, want := img.Bounds(), image.Rect(0, 0, 32, 32)
	require.Equal(t, want, got, "badged bounds = %v, want %v", got, want)

	changed := false
	for y := 0; y < 16 && !changed; y++ {
		for x := 16; x < 32; x++ {
			r, _, _, _ := img.At(x, y).RGBA()
			if r != 0x1212 { // 8 位的 0x12 放大到 16 位
				changed = true
				break
			}
		}
	}
	require.True(t, changed, "badge did not change any pixel in the top-right area")

	r, g, b, a := img.At(0, 31).RGBA()
	require.Equal(t, color.RGBA64{R: 0x1212, G: 0x3434, B: 0x5656, A: 0xffff},
		color.RGBA64{R: uint16(r), G: uint16(g), B: uint16(b), A: uint16(a)}, "badge leaked outside the top-right area")
}

func TestUpdateBadgeKeepsTransparency(t *testing.T) {
	// 模板图标（macOS）是单色蒙版：透明度必须穿过角标叠加层，否则菜单栏显示一个黑色方块。
	transparent := image.NewRGBA(image.Rect(0, 0, 44, 44))
	var buf bytes.Buffer
	err := png.Encode(&buf, transparent)
	require.NoError(t, err, "encode fixture")

	badged, err := icon.UpdateBadge(buf.Bytes())
	require.NoError(t, err, "UpdateBadge")

	img := decodePNG(t, badged)
	_, _, _, alpha := img.At(20, 42).RGBA()
	require.Zero(t, alpha, "alpha at (20,42) = %d, want 0", alpha)

	badgeDrawn := false
	for y := range 44 {
		for x := range 44 {
			if _, _, _, a := img.At(x, y).RGBA(); a != 0 {
				badgeDrawn = true
				break
			}
		}
		if badgeDrawn {
			break
		}
	}
	require.True(t, badgeDrawn, "badge was not drawn on a transparent icon")
}

func TestUpdateBadgeDecodeError(t *testing.T) {
	_, err := icon.UpdateBadge([]byte("not a png"))
	require.Error(t, err, "UpdateBadge should fail on undecodable icon data")
}

func solidImage(w, h int, c color.Color) []byte {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, c)
		}
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func decodePNG(t *testing.T, data []byte) image.Image {
	t.Helper()

	img, err := png.Decode(bytes.NewReader(data))
	require.NoError(t, err, "decode PNG")
	return img
}
