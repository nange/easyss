package util

import "errors"

// DNSOrigin 是变更系统 DNS 前读到的原始解析器配置。Trusted 为 false 时 Servers 不可作为
// 恢复依据；Trusted 为 true 且 Servers 为空表示系统明确没有配置 nameserver。
type DNSOrigin struct {
	Servers []string
	Trusted bool
}

// ErrDNSOriginUntrusted 表示恢复请求携带的 origin 不可信。
var ErrDNSOriginUntrusted = errors.New("system dns origin is untrusted")

// ReadSysDNSOrigin 读取当前系统 DNS 及其可信状态；读取失败时返回零值 origin 与错误。
func ReadSysDNSOrigin() (DNSOrigin, error) {
	servers, err := SysDNS()
	if err != nil {
		return DNSOrigin{}, err
	}
	return DNSOrigin{Servers: servers, Trusted: true}, nil
}

// RestoreSysDNSForTun 是保留的兼容入口：显式传入的列表按可信 origin 解释；Linux 上空列表
// 走显式清空 nameserver，不产生 "empty" 哨兵。
func RestoreSysDNSForTun(tunDevice string, origin []string) error {
	return RestoreSysDNSOriginForTun(tunDevice, DNSOrigin{Servers: origin, Trusted: true})
}
