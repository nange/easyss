package sysproxy

import (
	"errors"
	"fmt"
	"slices"
	"sync"

	clientconfig "github.com/nange/easyss/v3/client/config"
	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/util"
	wsysproxy "github.com/wzshiming/sysproxy"
)

// Addr 返回系统代理与会话环境应指向的本地 HTTP 入口地址，与入口的监听地址
// 同源（见 util.LocalProxyDialAddr）：bind_all 时入口监听 [::]，这里必须给同族回环
// [::1]，写死 127.0.0.1 会让系统代理指向一个连不上的入口。
func Addr(cfg *clientconfig.ClientConfig) string {
	return util.LocalProxyDialAddr(cfg.Local.BindAll, cfg.Local.HTTPPort)
}

// ErrResidual 表示开启系统代理时写入报错后，读回失败、回滚失败或回滚校验仍不一致：
// 系统代理可能仍指向本地入口，或原代理设置未恢复。调用方必须把它当作"已改动系统
// 代理"，在退出时再恢复一次。
var ErrResidual = errors.New("system proxy settings were not restored; proxy may still point to the local entry")

// desktopProxy 是系统级代理设置的批量读写入口；测试注入内存实现，避免改动运行测试
// 的机器的真实系统代理设置。
type desktopProxy struct {
	get func() (wsysproxy.Settings, error)
	set func(wsysproxy.Settings) error
}

// desktopSnapshot 保存首次接管桌面代理前的完整设置；addr 是保存快照时接管的本地入口。
// before.HTTP/HTTPS 已剔除与 addr 相同的强杀残留，NoProxy 与外部切片隔离。
type desktopSnapshot struct {
	before wsysproxy.Settings
	addr   string
}

// desktopState 管桌面代理设置的读写入口与本次接管前的快照。desktopMu 串行化完整的
// Enable/Disable 及快照读写，且在 Linux 上先于会话环境的 State.mu 获取。
type desktopState struct {
	desktop   desktopProxy
	desktopMu sync.Mutex
	before    *desktopSnapshot
}

// New 返回平台实现的会话环境状态。
func New() *State {
	state := &State{}
	state.desktop = desktopProxy{
		get: wsysproxy.Get,
		set: wsysproxy.Set,
	}
	return state
}

// Enable 让桌面代理设置（gsettings/kioslaverc/注册表/networksetup）与 Linux 会话环境
// 指向本地 HTTP 入口——Chromium 在无法识别的桌面（含 Hyprland）上忽略 gsettings。
// 任一机制生效即返回 nil；桌面设置先读取完整快照，由 Disable 恢复。
func (s *State) Enable(addr string) error {
	s.desktopMu.Lock()
	defer s.desktopMu.Unlock()

	settingsErr := s.applyDesktop(addr)
	envApplied, envErr := s.set(addr)

	if settingsErr != nil && !envApplied {
		return errors.Join(settingsErr, envErr)
	}
	if settingsErr != nil {
		log.Warn("[SYSPROXY] desktop proxy settings not applied cleanly, relying on the session environment", "err", settingsErr)
	}
	if envErr != nil {
		log.Warn("[SYSPROXY] session environment not updated", "err", envErr)
	}

	log.Info("[SYSPROXY] proxy enabled", "addr", addr)
	return nil
}

// Disable 恢复首次接管前的桌面代理设置并撤销会话环境。有快照时桌面恢复失败必须上报；
// 无快照时桌面清理与会话环境任一方成功即返回 nil。
func (s *State) Disable(addr string) error {
	s.desktopMu.Lock()
	defer s.desktopMu.Unlock()

	hadSnapshot := s.before != nil
	settingsErr := s.restoreDesktop(addr)
	envApplied, envErr := s.unset()

	if settingsErr != nil && (hadSnapshot || !envApplied) {
		return errors.Join(settingsErr, envErr)
	}
	if settingsErr != nil {
		log.Warn("[SYSPROXY] desktop proxy settings not restored", "err", settingsErr)
	}
	if envErr != nil {
		log.Warn("[SYSPROXY] session environment not restored", "err", envErr)
	}

	log.Info("[SYSPROXY] proxy disabled")
	return nil
}

// applyDesktop 读取首次基线并写入 desired；已有快照时沿用首次基线，不把本次写入的
// easyss 地址当成用户原设置。Set 报错后读回比对，有偏差则整快照回滚并校验。
func (s *State) applyDesktop(addr string) error {
	baseline, err := s.desktopBaseline(addr)
	if err != nil {
		return wrapProxyErr("get desktop proxy settings", err)
	}

	desired := wsysproxy.Settings{
		HTTP:    addr,
		HTTPS:   addr,
		NoProxy: slices.Clone(baseline.NoProxy),
	}
	setErr := s.desktop.set(desired)
	if setErr == nil {
		s.before = &desktopSnapshot{before: cloneSettings(baseline), addr: addr}
		return nil
	}
	setErr = wrapProxyErr("set desktop proxy settings", setErr)

	// Set 会继续尝试其余项并只返回第一个错误，报错不代表没有写入。
	after, readErr := s.desktop.get()
	if readErr != nil {
		return s.keepResidualError(addr, baseline, errors.Join(setErr, wrapProxyErr("read back desktop proxy settings", readErr)))
	}
	if settingsEqual(after, baseline) {
		s.before = nil
		return setErr
	}

	rollbackErr := s.desktop.set(cloneSettings(baseline))
	if rollbackErr == nil {
		verify, verifyErr := s.desktop.get()
		if verifyErr == nil && settingsEqual(verify, baseline) {
			s.before = nil
			return setErr
		}
		if verifyErr != nil {
			rollbackErr = wrapProxyErr("verify rolled back desktop proxy settings", verifyErr)
		} else {
			rollbackErr = fmt.Errorf("desktop proxy settings after rollback = %+v, want %+v", verify, baseline)
		}
	}
	return s.keepResidualError(addr, baseline, errors.Join(setErr, wrapProxyErr("rollback desktop proxy settings", rollbackErr)))
}

// desktopBaseline 返回已隔离并剔除强杀残留的基线；已有快照时不再读取当前设置，
// 避免把本次写入的 easyss 地址当成用户原设置。
func (s *State) desktopBaseline(addr string) (wsysproxy.Settings, error) {
	var baseline wsysproxy.Settings
	if s.before != nil {
		log.Info("[SYSPROXY] desktop proxy snapshot already kept, reusing the first baseline", "addr", s.before.addr)
		baseline = cloneSettings(s.before.before)
	} else {
		before, err := s.desktop.get()
		if err != nil {
			return wsysproxy.Settings{}, err
		}
		baseline = cloneSettings(before)
	}

	if baseline.HTTP == addr {
		baseline.HTTP = ""
	}
	if baseline.HTTPS == addr {
		baseline.HTTPS = ""
	}
	return baseline, nil
}

// keepResidualError 保留基线供退出时重试，并把导致无法确认恢复的错误归入 ErrResidual。
func (s *State) keepResidualError(addr string, baseline wsysproxy.Settings, err error) error {
	s.before = &desktopSnapshot{before: cloneSettings(baseline), addr: addr}
	return fmt.Errorf("%w: %w", ErrResidual, err)
}

// restoreDesktop 有快照时整快照写回并读回校验，一致后才清快照；无快照时只清理
// HTTP/HTTPS 中指向当前本机入口的地址，用户其它代理设置原样保留。
func (s *State) restoreDesktop(addr string) error {
	if s.before == nil {
		return s.clearLocalProxy(addr)
	}

	snapshot := cloneSettings(s.before.before)
	if err := s.desktop.set(snapshot); err != nil {
		return wrapProxyErr("restore desktop proxy settings", err)
	}
	got, err := s.desktop.get()
	if err != nil {
		return wrapProxyErr("verify restored desktop proxy settings", err)
	}
	if !settingsEqual(got, snapshot) {
		return fmt.Errorf("desktop proxy settings after restore = %+v, want %+v (snapshot for %s)", got, snapshot, s.before.addr)
	}

	s.before = nil
	return nil
}

// clearLocalProxy 在没有快照时只清空等于本机入口 addr 的 HTTP/HTTPS，其它字段原样写回。
func (s *State) clearLocalProxy(addr string) error {
	current, err := s.desktop.get()
	if err != nil {
		return wrapProxyErr("get desktop proxy settings", err)
	}

	cleared := false
	if current.HTTP == addr {
		current.HTTP = ""
		cleared = true
	}
	if current.HTTPS == addr {
		current.HTTPS = ""
		cleared = true
	}
	if !cleared {
		return nil
	}
	if err := s.desktop.set(cloneSettings(current)); err != nil {
		return wrapProxyErr("clear local desktop proxy settings", err)
	}
	return nil
}

// cloneSettings 隔离 NoProxy 切片，避免调用方或系统实现改写切片时影响快照与待写入值。
func cloneSettings(settings wsysproxy.Settings) wsysproxy.Settings {
	settings.NoProxy = slices.Clone(settings.NoProxy)
	return settings
}

// settingsEqual 完整比较两份设置；NoProxy 是切片，必须用 slices.Equal。
func settingsEqual(a, b wsysproxy.Settings) bool {
	return a.HTTP == b.HTTP && a.HTTPS == b.HTTPS && a.SOCKS == b.SOCKS &&
		a.FTP == b.FTP && a.PAC == b.PAC && a.AutoDetect == b.AutoDetect &&
		slices.Equal(a.NoProxy, b.NoProxy)
}

// wrapProxyErr 给错误加上标签，但不会把 nil 错误变成非 nil，这样每一步都成功时
// errors.Join 仍会报告成功。
func wrapProxyErr(msg string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", msg, err)
}
