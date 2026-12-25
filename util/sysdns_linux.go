//go:build linux

package util

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
)

// linuxDNS 是 Linux 系统 DNS 读写的全部外部依赖。生产实例由 defaultLinuxDNS 显式填充；
// 零值不可用，测试构造自己的实例把路径与命令指向临时目录和 fake。
type linuxDNS struct {
	resolvPath   string
	run          tunDNSCmd
	defaultIface func() (string, error)
}

func defaultLinuxDNS() *linuxDNS {
	return &linuxDNS{
		resolvPath:   "/etc/resolv.conf",
		run:          Command,
		defaultIface: defaultInterface,
	}
}

func SetSysDNS(v []string) error {
	return defaultLinuxDNS().setSysDNS(v)
}

func SysDNS() ([]string, error) {
	origin, err := defaultLinuxDNS().readOrigin()
	if err != nil {
		return nil, err
	}
	return origin.Servers, nil
}

func defaultInterface() (string, error) {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return "", err
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Scan() // 跳过表头
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 8 && fields[1] == "00000000" && fields[3] == "0003" {
			return fields[0], nil
		}
	}
	return "", fmt.Errorf("default interface not found")
}

var resolvectlDNSRe = regexp.MustCompile(`:\s*(.+)`)

func parseResolvectlDNS(output string) []string {
	m := resolvectlDNSRe.FindStringSubmatch(output)
	if len(m) < 2 {
		return nil
	}
	return strings.Fields(m[1])
}

// validateDNSServers 只接受非空 IP 列表：任何空串、空白或非 IP（包括 "empty"）都不得进入
// resolvectl 或 resolv.conf。
func validateDNSServers(servers []string) error {
	if len(servers) == 0 {
		return fmt.Errorf("dns servers must not be empty")
	}
	return validateDNSServerEntries(servers)
}

// validateDNSServerEntries 允许空列表（系统中本来就没有配置 resolver）。
func validateDNSServerEntries(servers []string) error {
	for i, s := range servers {
		if s == "" || strings.TrimSpace(s) != s || !IsIP(s) {
			return fmt.Errorf("dns server %d %q is not an IP address", i, s)
		}
	}
	return nil
}

func validateTunDevice(device string) error {
	if device == "" || strings.ContainsAny(device, " \t\r\n") {
		return fmt.Errorf("invalid tun device %q", device)
	}
	return nil
}

func (d *linuxDNS) readOrigin() (DNSOrigin, error) {
	if iface, err := d.defaultIface(); err == nil {
		out, err := d.run("resolvectl", "dns", iface)
		if err == nil {
			servers := parseResolvectlDNS(out)
			if len(servers) > 0 {
				if err := validateDNSServerEntries(servers); err != nil {
					return DNSOrigin{}, fmt.Errorf("resolvectl dns %s: %w", iface, err)
				}
				return DNSOrigin{Servers: servers, Trusted: true}, nil
			}
		}
	}

	servers, err := d.readResolv()
	if err != nil {
		return DNSOrigin{}, err
	}
	return DNSOrigin{Servers: servers, Trusted: true}, nil
}

func (d *linuxDNS) readResolv() ([]string, error) {
	servers, err := sysDNSServersFromResolvConf(d.resolvPath)
	if err != nil {
		return nil, fmt.Errorf("read dns servers from %s: %w", d.resolvPath, err)
	}
	if err := validateDNSServerEntries(servers); err != nil {
		return nil, fmt.Errorf("parse %s: %w", d.resolvPath, err)
	}
	return servers, nil
}

func (d *linuxDNS) setSysDNS(v []string) error {
	if err := validateDNSServers(v); err != nil {
		return err
	}

	var errs []error
	if iface, err := d.defaultIface(); err != nil {
		errs = append(errs, fmt.Errorf("find default interface: %w", err))
	} else if _, err := d.run("resolvectl", append([]string{"dns", iface}, v...)...); err != nil {
		errs = append(errs, fmt.Errorf("resolvectl dns %s: %w", iface, err))
	}
	if err := d.rewriteResolvConf(v); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// clearSysDNS 是可信空 origin 的恢复操作：清掉链路与 resolv.conf 的 nameserver，
// 不向任何存储写入空服务器或 "empty" 哨兵。
func (d *linuxDNS) clearSysDNS() error {
	var errs []error
	if iface, err := d.defaultIface(); err != nil {
		errs = append(errs, fmt.Errorf("find default interface: %w", err))
	} else if _, err := d.run("resolvectl", "dns", iface); err != nil {
		errs = append(errs, fmt.Errorf("resolvectl dns %s: %w", iface, err))
	}
	if err := d.rewriteResolvConf(nil); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (d *linuxDNS) rewriteResolvConf(servers []string) error {
	path := d.resolvPath
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}

	lines := make([]string, 0, len(servers)+8)
	for line := range strings.SplitSeq(string(data), "\n") {
		if isNameserverLine(line) {
			continue
		}
		lines = append(lines, line)
	}
	for _, s := range servers {
		lines = append(lines, "nameserver "+s)
	}

	content := strings.Join(lines, "\n")
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func isNameserverLine(line string) bool {
	fields := strings.Fields(line)
	return len(fields) > 0 && fields[0] == "nameserver"
}

func SysDNSViaOSAScript() ([]string, error) {
	return nil, fmt.Errorf("SysDNSViaOSAScript is only supported on macOS")
}

func SetSysDNSViaOSAScript(servers []string) error {
	return fmt.Errorf("SetSysDNSViaOSAScript is only supported on macOS")
}

// tunDNSCmd 执行一条 resolvectl 命令。TUN DNS 变更经由 struct 字段注入，测试因此可以断言
// 命令序列而不触碰本机解析器。
type tunDNSCmd func(name string, args ...string) (string, error)

// SetSysDNSForTun 为 TUN 模式配置 DNS 解析。按链路配置才是关键：systemd-resolved
// 查询某条链路的解析器时把 socket 固定到该链路的设备上，物理链路的解析器因此从
// 物理网卡发出查询、绕过 TUN，客户端会连到被污染路径返回的任意地址。
func SetSysDNSForTun(tunDevice string, v []string) error {
	return defaultLinuxDNS().setSysDNSForTun(tunDevice, v)
}

func (d *linuxDNS) setSysDNSForTun(tunDevice string, v []string) error {
	if err := validateDNSServers(v); err != nil {
		return err
	}
	if err := validateTunDevice(tunDevice); err != nil {
		return err
	}
	// 两个存储都要尝试；一个失败不应阻止另一个被恢复/写入，错误在最后合并上报。
	return errors.Join(d.setTunLinkDNS(tunDevice, v), d.setSysDNS(v))
}

// EnsureSysDNSForTun 重新断言 TUN DNS 状态：NetworkManager 在漫游、DHCP 续租时
// 重写链路 DNS，其中一种重写会让物理链路重新成为 DNS 默认路由、解析绕过隧道。
func EnsureSysDNSForTun(tunDevice string, v []string) error {
	return defaultLinuxDNS().ensureSysDNSForTun(tunDevice, v)
}

func (d *linuxDNS) ensureSysDNSForTun(tunDevice string, v []string) error {
	if err := validateDNSServers(v); err != nil {
		return err
	}
	if err := validateTunDevice(tunDevice); err != nil {
		return err
	}
	iface, err := d.defaultIface()
	if err != nil {
		return fmt.Errorf("find default interface: %w", err)
	}

	out, err := d.run("resolvectl", "default-route", iface)
	if err == nil && resolvectlBool(out) == "no" {
		return nil
	}
	return d.setTunLinkDNS(tunDevice, v)
}

// linuxDNSOps 是恢复路径依赖的操作集合；linuxDNS.ops 提供绑定到本实例的生产实现，
// 测试可以直接替换任意一项。
type linuxDNSOps struct {
	readOrigin   func() (DNSOrigin, error)
	setServers   func([]string) error
	clearServers func() error
	run          tunDNSCmd
	defaultIface func() (string, error)
}

func (d *linuxDNS) ops() linuxDNSOps {
	return linuxDNSOps{
		readOrigin:   d.readOrigin,
		setServers:   d.setSysDNS,
		clearServers: d.clearSysDNS,
		run:          d.run,
		defaultIface: d.defaultIface,
	}
}

// RestoreSysDNSOriginForTun 撤销 SetSysDNSForTun：TUN 链路的设置随接口一起消失，
// 只需把物理链路交还给解析器并恢复调用方保存的服务器。
func RestoreSysDNSOriginForTun(tunDevice string, origin DNSOrigin) error {
	return defaultLinuxDNS().restoreSysDNSForTun(tunDevice, origin)
}

func (d *linuxDNS) restoreSysDNSForTun(tunDevice string, origin DNSOrigin) error {
	return restoreSysDNSForTun(tunDevice, origin, d.ops())
}

func restoreSysDNSForTun(tunDevice string, origin DNSOrigin, ops linuxDNSOps) error {
	var errs []error

	// 接口此时通常已消失，revert 失败属常态。
	if _, err := ops.run("resolvectl", "revert", tunDevice); err != nil {
		errs = append(errs, fmt.Errorf("resolvectl revert %s: %w", tunDevice, err))
	}
	if iface, err := ops.defaultIface(); err != nil {
		errs = append(errs, fmt.Errorf("find default interface: %w", err))
	} else if _, err := ops.run("resolvectl", "default-route", iface, "yes"); err != nil {
		errs = append(errs, fmt.Errorf("resolvectl default-route %s yes: %w", iface, err))
	}

	if !origin.Trusted {
		errs = append(errs, fmt.Errorf("%w: refusing to rewrite nameservers", ErrDNSOriginUntrusted))
		return errors.Join(errs...)
	}
	if len(origin.Servers) == 0 {
		if err := ops.clearServers(); err != nil {
			errs = append(errs, fmt.Errorf("clear system dns: %w", err))
		}
		return errors.Join(errs...)
	}
	if err := validateDNSServers(origin.Servers); err != nil {
		errs = append(errs, fmt.Errorf("restore dns origin: %w", err))
		return errors.Join(errs...)
	}

	curr, readErr := ops.readOrigin()
	if readErr == nil && curr.Trusted && slices.Equal(curr.Servers, origin.Servers) {
		return errors.Join(errs...)
	}
	if readErr != nil {
		errs = append(errs, fmt.Errorf("read current system dns: %w", readErr))
	}
	if err := ops.setServers(origin.Servers); err != nil {
		errs = append(errs, fmt.Errorf("restore system dns: %w", err))
	}
	return errors.Join(errs...)
}

// setTunLinkDNS 把解析器固定到 TUN 设备，并把物理链路移出 DNS 默认路由。
func (d *linuxDNS) setTunLinkDNS(tunDevice string, v []string) error {
	if err := validateDNSServers(v); err != nil {
		return err
	}
	if err := validateTunDevice(tunDevice); err != nil {
		return err
	}
	iface, err := d.defaultIface()
	if err != nil {
		return fmt.Errorf("find default interface: %w", err)
	}

	args := append([]string{"dns", tunDevice}, v...)
	if _, err := d.run("resolvectl", args...); err != nil {
		return fmt.Errorf("resolvectl dns %s: %w", tunDevice, err)
	}

	for _, cmd := range [][]string{
		{"domain", tunDevice, "~."},
		{"default-route", tunDevice, "yes"},
		{"default-route", iface, "no"},
	} {
		if _, err := d.run("resolvectl", cmd...); err != nil {
			return fmt.Errorf("resolvectl %s: %w", strings.Join(cmd, " "), err)
		}
	}
	return nil
}

// resolvectlBool 只取输出（如 "Link 2 (eno1): no"）冒号后的 "yes"/"no"，
// 这样链路名称永远不会被误匹配。
func resolvectlBool(out string) string {
	_, after, ok := strings.CutLast(out, ":")
	if !ok {
		return ""
	}
	return strings.TrimSpace(after)
}
