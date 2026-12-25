//go:build darwin || linux

package tunhelper

import (
	"time"

	"github.com/nange/easyss/v3/client/proxy"
	"github.com/nange/easyss/v3/client/tun"
	"github.com/nange/easyss/v3/util"
)

// ops 是一次 TUN 会话的平台操作：控制锁路径、路由残留探测、提权回滚与系统 DNS。
// 生产实现由 defaultOps 提供，测试构造自己的实例即可注入；零值不会回落到生产实现。
type ops struct {
	lockPath string
	probe    func(device, tunGW string) (string, bool)
	rollback func(tun.DeviceConfig) error

	// cleanupRoutes 执行路由关闭脚本与残留探测；测试替换后 cleanup 不触碰真实路由。
	cleanupRoutes func(ops ops, device string, cfg *proxy.TunConfig) error
	// openDevice 创建 TUN 设备；测试替换后 setup 不打开 /dev/net/tun。
	openDevice func(name string) (fd int, actualDevice string, err error)
	// sleep 等待内核初始化接口；测试替换后 configure 不真实等待。
	sleep func(time.Duration)
	// closeScript / createScript 执行平台路由脚本；测试替换后 configure 不触碰真实路由。
	closeScript  func(device string, args tun.ScriptArgs) error
	createScript func(device string, args tun.ScriptArgs) error

	// 系统 DNS 依赖：读取可信 origin、设置/重断言 TUN DNS、按可信状态恢复。
	readSysDNS    func() (util.DNSOrigin, error)
	setSysDNS     func(tunDevice string, servers []string) error
	ensureSysDNS  func(tunDevice string, servers []string) error
	restoreSysDNS func(tunDevice string, origin util.DNSOrigin) error
}
