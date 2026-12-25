//go:build !linux

package util

import (
	"fmt"
	"slices"
)

// 除 Linux 外的平台按网络服务/连接维护 DNS 并经由路由表解析，因此 TUN 路由会把
// 查询带入隧道，不需要任何按链路（per-link）的解析器状态。
func SetSysDNSForTun(_ string, v []string) error {
	return SetSysDNS(v)
}

// EnsureSysDNSForTun 在这些平台上无需重新断言任何配置。
func EnsureSysDNSForTun(_ string, _ []string) error {
	return nil
}

// RestoreSysDNSOriginForTun 恢复 TUN 启动前保存的 DNS 服务器；macOS 的空 origin 仍映射为
// networksetup 的 Empty 语义。
func RestoreSysDNSOriginForTun(_ string, origin DNSOrigin) error {
	if !origin.Trusted {
		return fmt.Errorf("%w: refusing to restore system dns", ErrDNSOriginUntrusted)
	}
	if len(origin.Servers) == 0 {
		return SetSysDNS([]string{"empty"})
	}

	curr, err := SysDNS()
	if err != nil {
		return err
	}
	if slices.Equal(curr, origin.Servers) {
		return nil
	}
	return SetSysDNS(origin.Servers)
}
