package sysproxy

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	clientconfig "github.com/nange/easyss/v3/client/config"
	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/util"
	wsysproxy "github.com/wzshiming/sysproxy"
)

// sysProxyNoProxy 让发往本机入口的流量绕过系统代理，否则对本地 HTTP 入口 /stats 的请求
// 会被送进监听在同一地址的代理。Linux 会话环境的 no_proxy 与桌面设置共用这一列表。
const sysProxyNoProxy = "localhost,127.0.0.1,::1"

// Addr 返回系统代理与会话环境应指向的本地 HTTP 入口地址，与入口的监听地址
// 同源（见 util.LocalProxyDialAddr）：bind_all 时入口监听 [::]，这里必须给同族回环
// [::1]，写死 127.0.0.1 会让系统代理指向一个连不上的入口。
func Addr(cfg *clientconfig.ClientConfig) string {
	return util.LocalProxyDialAddr(cfg.Local.BindAll, cfg.Local.HTTPPort)
}

// ErrResidual 表示开启系统代理时桌面设置写入失败且没有会话环境可回退：Set 可能已部分写入，
// 调用方必须把它当作"已改动系统代理"，在退出时再关闭一次。
var ErrResidual = errors.New("system proxy settings may be partially applied; cleanup required on exit")

// desktopState 是桌面代理的全量写入入口。desktopMu 串行化完整的 Enable/Disable 与写入，
// 并在 Linux 上先于会话环境的 State.mu 获取。
type desktopState struct {
	desktopMu  sync.Mutex
	setDesktop func(wsysproxy.Settings) error
	// desktopDirty 表示本实例调用过桌面 Set，关闭时需要尝试清空。
	desktopDirty bool
	// desktopApplied 表示桌面 Set 曾成功，关闭失败必须上报，不能靠会话环境成功掩盖。
	desktopApplied bool
	// desktopResidual 表示开启返回了 ErrResidual：桌面 Set 可能已部分写入且没有会话环境回退。
	desktopResidual bool
}

// New 返回平台实现的系统代理状态。
func New() *State {
	state := &State{}
	state.setDesktop = newDesktopSetter()
	return state
}

// Enable 写入完整的桌面代理状态并发布 Linux 会话环境：HTTP/HTTPS 指向本地入口，
// 关闭 SOCKS/PAC/自动检测并只保留本机旁路；Windows 同址单地址会让 FTP 也走代理。
func (s *State) Enable(addr string) error {
	s.desktopMu.Lock()
	defer s.desktopMu.Unlock()

	desired := wsysproxy.Settings{
		HTTP:    addr,
		HTTPS:   addr,
		NoProxy: strings.Split(sysProxyNoProxy, ","),
	}
	s.desktopDirty = true
	settingsErr := wrapProxyErr("set desktop proxy settings", s.setDesktop(desired))
	if settingsErr == nil {
		s.desktopApplied = true
		s.desktopResidual = false
	}
	envApplied, envErr := s.set(addr)

	if settingsErr != nil {
		if !envApplied {
			s.desktopResidual = true
			return fmt.Errorf("%w: %w", ErrResidual, errors.Join(settingsErr, envErr))
		}
		log.Warn("[SYSPROXY] desktop proxy settings not applied cleanly, relying on the session environment", "err", settingsErr)
	}
	if envErr != nil {
		log.Warn("[SYSPROXY] session environment not updated", "err", envErr)
	}

	log.Info("[SYSPROXY] proxy enabled", "addr", addr)
	return nil
}

// Disable 在本实例接管过桌面设置时写入空 Settings 将其关闭，并撤销 Linux 会话环境。
// 已确认接管或开启返回过 ErrResidual 时桌面关闭失败必须上报并保留重试；仅会话环境生效时只记警告。
func (s *State) Disable() error {
	s.desktopMu.Lock()
	defer s.desktopMu.Unlock()

	var settingsErr error
	if s.desktopDirty {
		settingsErr = wrapProxyErr("disable desktop proxy settings", s.setDesktop(wsysproxy.Settings{}))
		if settingsErr == nil {
			s.desktopDirty = false
			s.desktopApplied = false
			s.desktopResidual = false
		}
	}
	_, envErr := s.unset()

	if settingsErr != nil {
		if s.desktopApplied || s.desktopResidual {
			return errors.Join(settingsErr, envErr)
		}
		log.Warn("[SYSPROXY] desktop proxy settings not cleared after an unconfirmed takeover", "err", settingsErr)
	}
	if envErr != nil {
		return envErr
	}

	log.Info("[SYSPROXY] proxy disabled")
	return nil
}

// wrapProxyErr 给错误加上标签，但不会把 nil 错误变成非 nil，这样每一步都成功时
// errors.Join 仍会报告成功。
func wrapProxyErr(msg string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", msg, err)
}
