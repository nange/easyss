//go:build !headless

package tray

import (
	"errors"
	"testing"

	"github.com/gogpu/systray"
	clientconfig "github.com/nange/easyss/v3/client/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRadioMenuKeepsOneOptionSelected(t *testing.T) {
	menu := systray.NewMenu()
	applied := make(chan string, 4)
	items := NewRadioMenu(menu, []RadioOption{
		{Key: "auto", Label: "自动", Checked: true},
		{Key: "direct", Label: "直接连接"},
	}, func(key string) { applied <- key })

	require.True(t, items[0].IsChecked())
	require.False(t, items[1].IsChecked())

	items[1].InvokeClick()
	require.Equal(t, "direct", <-applied)
	require.False(t, items[0].IsChecked())
	require.True(t, items[1].IsChecked())

	// 点击已选中项：仍保持唯一勾选，不能被取消。
	items[1].InvokeClick()
	require.Equal(t, "direct", <-applied)
	require.True(t, items[1].IsChecked())

	items[0].InvokeClick()
	require.Equal(t, "auto", <-applied)
	require.True(t, items[0].IsChecked())
	require.False(t, items[1].IsChecked())
}

func TestCheckboxClickTogglesBeforeHandler(t *testing.T) {
	seen := make(chan bool, 2)
	var item *systray.MenuItem
	item = systray.NewMenu().AddCheckbox("开关", false, func() { seen <- item.IsChecked() })

	item.InvokeClick()
	require.True(t, <-seen)
	require.True(t, item.IsChecked())

	item.InvokeClick()
	require.False(t, <-seen)
	require.False(t, item.IsChecked())
}

func TestApplyCheckAppliesTheClickedState(t *testing.T) {
	var item *systray.MenuItem
	done := make(chan struct{})
	var got bool
	item = systray.NewMenu().AddCheckbox("开关", false, func() {
		checked := item.IsChecked()
		go func() {
			ApplyCheck(item, checked, func(on bool) error {
				got = on
				return nil
			}, func(bool, error) {
				assert.Fail(t, "apply must succeed")
			})
			close(done)
		}()
	})

	item.InvokeClick()
	<-done

	require.True(t, got)
	require.True(t, item.IsChecked())
}

func TestApplyCheckRollsBackOnFailure(t *testing.T) {
	var item *systray.MenuItem
	done := make(chan struct{})
	failure := errors.New("boom")
	var gotOn bool
	var gotErr error
	item = systray.NewMenu().AddCheckbox("开关", false, func() {
		checked := item.IsChecked()
		go func() {
			ApplyCheck(item, checked, func(bool) error { return failure }, func(on bool, err error) {
				gotOn, gotErr = on, err
			})
			close(done)
		}()
	})

	item.InvokeClick()
	<-done

	require.False(t, item.IsChecked(), "失败后必须回到点击前的状态")
	require.True(t, gotOn)
	require.ErrorIs(t, gotErr, failure)
}

func TestServerMenuClickSelectsOnlyClickedServer(t *testing.T) {
	cfg := &clientconfig.ClientConfig{Servers: []*clientconfig.ServerProfile{
		{Host: "a.example", Port: 443, Default: true},
		{Host: "b.example", Port: 443},
	}}
	selected := make(chan int, 2)
	s := NewServerMenu(systray.NewMenu(), cfg, func(idx int) { selected <- idx })

	require.True(t, s.Checked(0))
	s.items[1].InvokeClick()
	require.Equal(t, 1, <-selected)
	require.False(t, s.Checked(0), "单选组必须取消旧服务器")
	require.True(t, s.Checked(1))

	// 再次点击当前项：原生单选组保持选中，回调仍会触发，由调用方忽略重复选择。
	s.items[1].InvokeClick()
	require.Equal(t, 1, <-selected)
	require.False(t, s.Checked(0))
	require.True(t, s.Checked(1))
}

func TestServerMenuUsesConfiguredDefaultIndexForDuplicateAddresses(t *testing.T) {
	cfg := &clientconfig.ClientConfig{Servers: []*clientconfig.ServerProfile{
		{Host: "same.example", Port: 443, Name: "第一条"},
		{Host: "same.example", Port: 443, Name: "第二条", Default: true},
	}}
	selected := make(chan int, 1)
	s := NewServerMenu(systray.NewMenu(), cfg, func(idx int) { selected <- idx })

	require.False(t, s.Checked(0), "同地址但非默认配置不能同时被选中")
	require.True(t, s.Checked(1))

	s.items[0].InvokeClick()
	require.Equal(t, 0, <-selected)
	require.True(t, s.Checked(0))
	require.False(t, s.Checked(1))
}

func TestServerMenuShowsConfiguredName(t *testing.T) {
	cfg := &clientconfig.ClientConfig{Servers: []*clientconfig.ServerProfile{
		{Host: "a.example", Port: 443, Name: "香港节点", Default: true},
		{Host: "b.example", Port: 443},
	}}
	s := NewServerMenu(systray.NewMenu(), cfg, func(int) {})

	require.Equal(t, []string{"香港节点", "b.example:443"}, s.labels)
	// 通知文案同时给出展示名与身份，未配 name 时不重复地址。
	require.Equal(t, "香港节点 (a.example:443)", s.DisplayName(0))
	require.Equal(t, "b.example:443", s.DisplayName(1))
	require.Equal(t, "a.example:443", s.Addr(0))
}

func TestServerMenuTracksSelection(t *testing.T) {
	cfg := &clientconfig.ClientConfig{Servers: []*clientconfig.ServerProfile{
		{Host: "a.example", Port: 443, Default: true},
		{Host: "b.example", Port: 443},
	}}
	s := NewServerMenu(systray.NewMenu(), cfg, func(int) {})

	require.True(t, s.Checked(0))

	s.SetChecked(1)
	require.False(t, s.Checked(0))
	require.True(t, s.Checked(1))
	require.Equal(t, "b.example:443", s.Addr(1))
}

// TestServerMenuKeepsMetricsOnSelectedServer 固化"指标只属于当前选中项"：切换后旧行
// 必须回到纯标签（两行都带 ms/速度会让人以为两个服务器都在跑），新行等下一轮统计再填。
func TestServerMenuKeepsMetricsOnSelectedServer(t *testing.T) {
	cfg := &clientconfig.ClientConfig{Servers: []*clientconfig.ServerProfile{
		{Host: "a.example", Port: 443, Default: true},
		{Host: "b.example", Port: 443},
	}}
	s := NewServerMenu(systray.NewMenu(), cfg, func(int) {})

	s.updateMetrics(60, "649 B/s")
	require.Contains(t, titleAt(s, 0), "60ms")
	require.Equal(t, "b.example:443", titleAt(s, 1))

	s.SetChecked(1)
	require.Equal(t, "a.example:443", titleAt(s, 0), "旧服务器不能再带指标")
	require.Equal(t, "b.example:443", titleAt(s, 1), "新服务器等下一轮统计")

	s.updateMetrics(30, "1.2 KB/s")
	require.Equal(t, "a.example:443", titleAt(s, 0))
	require.Contains(t, titleAt(s, 1), "30ms")

	// 重复确认同一个选择不算切换：指标要保留，不能闪成纯标签。
	s.SetChecked(1)
	require.Contains(t, titleAt(s, 1), "30ms")
}

// TestServerMenuTruncatesEveryRow 固化"菜单里没有超长行"：菜单宽度由最宽的行决定，Windows
// 的加速键列（指标）跟着菜单右边缘走，一行超长就会把选中行的指标推到很右边。通知文案不受影响。
func TestServerMenuTruncatesEveryRow(t *testing.T) {
	cfg := &clientconfig.ClientConfig{Servers: []*clientconfig.ServerProfile{
		{Host: "a.example", Port: 443, Default: true},
		{Host: "very-long-branch-office-hostname.for.the-hongkong-region.example.com", Port: 443},
	}}
	s := NewServerMenu(systray.NewMenu(), cfg, func(int) {})

	require.Equal(t, cfg.ServerListNames(), s.labels, "通知文案要继续用完整名字")
	require.NotEqual(t, s.labels[1], s.shown[1], "长标签必须截断")
	for idx := range cfg.Servers {
		require.Equal(t, s.shown[idx], s.rendered[idx], "初始标题必须与截断标签一致")
		require.LessOrEqual(t, measureTextWidth(s.shown[idx]), maxLabelWidth, "第 %d 行超宽", idx)
	}

	// 从长标签行切走时，旧行回写的是纯标签，也必须是截断后的那份。
	s.SetChecked(1)
	s.updateMetrics(60, "649 B/s")
	s.SetChecked(0)
	require.Equal(t, s.shown[1], s.rendered[1], "旧行回写必须是截断后的标签")
	require.LessOrEqual(t, measureTextWidth(s.rendered[1]), maxLabelWidth, "旧行回写超宽")
}

// TestServerMenuRewritesOnlyChangedTitles 固化"每轮只下发变化的行"：全量重写在 darwin 上
// 是每项一次主线程同步往返，而统计循环每 2s 就有一轮。
func TestServerMenuRewritesOnlyChangedTitles(t *testing.T) {
	cfg := &clientconfig.ClientConfig{Servers: []*clientconfig.ServerProfile{
		{Host: "a.example", Port: 443, Default: true},
		{Host: "b.example", Port: 443},
	}}
	s := NewServerMenu(systray.NewMenu(), cfg, func(int) {})

	writes := 0
	s.setLabel = func(item *systray.MenuItem, label string) {
		writes++
		item.SetLabel(label)
	}

	s.updateMetrics(60, "649 B/s")
	require.Equal(t, 1, writes, "只有选中行的标题会变")

	s.updateMetrics(60, "649 B/s")
	require.Equal(t, 1, writes, "标题没变就不该再下发")

	s.SetChecked(1)
	require.Equal(t, 2, writes, "切换只回写旧行，新行等下一轮统计")

	s.SetChecked(1)
	require.Equal(t, 2, writes, "重复确认同一选择不产生写入")

	s.updateMetrics(30, "1.2 KB/s")
	require.Equal(t, 3, writes, "新选中行拿到指标后只写一次")
}

// titleAt 读条目当前应显示的标题：systray 不暴露 MenuItem 的 label，走同一份推导。
func titleAt(s *ServerMenu, idx int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.titleLocked(idx)
}
