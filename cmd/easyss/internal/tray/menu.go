//go:build !headless

package tray

import (
	"github.com/gogpu/systray"
	clientconfig "github.com/nange/easyss/v3/client/config"
)

// RadioOption 是一组互斥勾选项中的一项。
type RadioOption struct {
	Key     string
	Label   string
	Checked bool
}

// 菜单项互斥由 systray 原生单选组维护；同一菜单里只有一组单选，组名固定。
const radioGroup = "radio"

func NewRadioMenu(m *systray.Menu, options []RadioOption, apply func(string)) []*systray.MenuItem {
	items := make([]*systray.MenuItem, 0, len(options))
	for _, opt := range options {
		key := opt.Key
		// 回调运行在平台 UI 线程上，配置写入放到新 goroutine 避免阻塞菜单。
		item := m.AddRadio(radioGroup, opt.Label, func() { go apply(key) })
		if opt.Checked {
			item.SetChecked(true)
		}
		items = append(items, item)
	}
	return items
}

// ObjectMenu 是"代理对象"的两个开关。
type ObjectMenu struct {
	browser *systray.MenuItem
	tun     *systray.MenuItem
}

func NewObjectMenu(m *systray.Menu, cfg *clientconfig.ClientConfig, onBrowser, onTun func()) *ObjectMenu {
	return &ObjectMenu{
		browser: m.AddCheckbox("浏览器(设置系统代理)", !cfg.Local.DisableSysProxy, onBrowser),
		tun:     m.AddCheckbox("系统全局流量(Tun2socks)", cfg.Local.EnableTun2socks, onTun),
	}
}

func (p *ObjectMenu) BrowserChecked() bool { return p.browser.IsChecked() }

// BrowserItem 返回"浏览器"开关，供通用 ApplyCheck 回滚复用。
func (p *ObjectMenu) BrowserItem() *systray.MenuItem { return p.browser }

func (p *ObjectMenu) TunChecked() bool { return p.tun.IsChecked() }

func (p *ObjectMenu) SetTunChecked(checked bool) { p.tun.SetChecked(checked) }

// ApplyCheck 执行复选框点击后的开关动作。systray 在回调前已翻转勾选，on 即点击后的
// 目标状态；失败时回滚到点击前。
func ApplyCheck(item *systray.MenuItem, on bool, apply func(on bool) error, onError func(on bool, err error)) {
	if err := apply(on); err != nil {
		item.SetChecked(!on)
		onError(on, err)
	}
}
