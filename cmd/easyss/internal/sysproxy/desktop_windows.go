//go:build windows

package sysproxy

import (
	"fmt"
	"net"
	"strings"

	wsysproxy "github.com/wzshiming/sysproxy"
	"golang.org/x/sys/windows/registry"
)

const internetSettingsPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// windowsDesktop 在 wsysproxy 的旧注册表写入之后，修正 Windows 11 设置页无法解析的
// 两处值：裸 IPv6 绕过项，以及 HTTP/HTTPS 同址时的分协议 ProxyServer。
type windowsDesktop struct {
	setLegacy func(wsysproxy.Settings) error
	setSingle func(string) error
}

func newDesktopSetter() func(wsysproxy.Settings) error {
	return (&windowsDesktop{
		setLegacy: wsysproxy.Set,
		setSingle: setWindowsSingleProxy,
	}).set
}

func (d *windowsDesktop) set(settings wsysproxy.Settings) error {
	normalized := windowsDesktopSettings(settings)
	if err := d.setLegacy(normalized); err != nil {
		return err
	}
	single := windowsSingleProxyServer(normalized)
	if single == "" {
		return nil
	}
	if err := d.setSingle(single); err != nil {
		return fmt.Errorf("set Windows single-address proxy: %w", err)
	}
	return nil
}

func windowsDesktopSettings(settings wsysproxy.Settings) wsysproxy.Settings {
	settings.NoProxy = windowsNoProxy(settings.NoProxy)
	return settings
}

func windowsNoProxy(entries []string) []string {
	normalized := make([]string, 0, len(entries))
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, ":") && net.ParseIP(entry) != nil {
			entry = "[" + entry + "]"
		}
		normalized = append(normalized, entry)
	}
	return normalized
}

// windowsSingleProxyServer 返回 WinINET 的单地址形式；该形式作用于 SOCKS 之外的
// 协议，因此 FTP 也会走同一代理。这是 Windows 设置页能正确显示地址与端口的代价。
func windowsSingleProxyServer(settings wsysproxy.Settings) string {
	if settings.SOCKS == "" && settings.FTP == "" &&
		settings.HTTP != "" && settings.HTTP == settings.HTTPS {
		return settings.HTTP
	}
	return ""
}

func setWindowsSingleProxy(proxy string) error {
	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open Internet Settings: %w", err)
	}
	defer func() { _ = key.Close() }()

	if err := key.SetStringValue("ProxyServer", proxy); err != nil {
		return fmt.Errorf("write ProxyServer: %w", err)
	}
	if err := key.SetDWordValue("ProxyEnable", 1); err != nil {
		return fmt.Errorf("write ProxyEnable: %w", err)
	}
	return notifyWinINET()
}
