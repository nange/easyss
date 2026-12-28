//go:build !linux

package sysproxy

// State 在 Linux 之外不管理会话环境（set/unset 是空操作）；系统级代理由内嵌的
// desktopState 全量写入或关闭，Windows 还会修正设置页无法解析的绕过列表与单地址形式。
type State struct {
	desktopState
}

func (*State) set(string) (bool, error) { return false, nil }

func (*State) unset() (bool, error) { return false, nil }
