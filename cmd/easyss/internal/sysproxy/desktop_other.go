//go:build !windows

package sysproxy

import wsysproxy "github.com/wzshiming/sysproxy"

func newDesktopSetter() func(wsysproxy.Settings) error {
	return wsysproxy.Set
}
