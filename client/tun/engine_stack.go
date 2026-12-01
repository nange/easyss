package tun

import (
	"fmt"
	"io"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync/atomic"

	"github.com/docker/go-units"
	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"github.com/xjasonlyu/tun2socks/v2/core/device/iobased"
	"github.com/xjasonlyu/tun2socks/v2/core/option"
	"github.com/xjasonlyu/tun2socks/v2/engine"
	tunlog "github.com/xjasonlyu/tun2socks/v2/log"
	"github.com/xjasonlyu/tun2socks/v2/proxy"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"

	"github.com/nange/easyss/v3/log"
)

// watchedDevice 把设备读写的失败交给上层。上游 iobased 的 dispatchLoop 在 Read 返回错误时
// 静默退出，而 engine.Start 早已返回成功——没有这层包装，读侧已死的隧道仍显示为运行中。
type watchedDevice struct {
	rw      io.ReadWriter
	onError func(error)
	failed  atomic.Bool
	closing atomic.Bool
}

func (d *watchedDevice) Read(p []byte) (int, error) {
	n, err := d.rw.Read(p)
	if err != nil {
		d.report(err)
	}
	return n, err
}

func (d *watchedDevice) Write(p []byte) (int, error) {
	n, err := d.rw.Write(p)
	if err != nil {
		d.report(err)
	}
	return n, err
}

// 只上报第一次失败；回调必须离开读 goroutine，因为拆除会等这条循环退出。
func (d *watchedDevice) report(err error) {
	if d.closing.Load() || !d.failed.CompareAndSwap(false, true) {
		return
	}
	go d.onError(err)
}

// 主动关闭前先置位，否则 Close 引发的读错误会被当成隧道故障。
func (d *watchedDevice) markClosing() { d.closing.Store(true) }

// fd 路径不走上游 engine.Start：它把设备读循环藏进 iobased，读错误只表现为静默退出。
// 这里用同一个 iobased 端点自建 netstack，唯一目的是让读失败可见。
func (m *Manager) startEngineStack() error {
	m.mu.Lock()
	key, fd := m.engineKey, m.cfg.DeviceFD
	m.mu.Unlock()

	if key == nil {
		return fmt.Errorf("tun: engine key is not prepared")
	}

	if fd <= 0 {
		// Windows 的 wintun 与 root 下按名字创建设备仍交给上游，行为保持不变。
		engine.Insert(key)
		return engine.Start()
	}
	return m.startFDStack(key, fd)
}

func (m *Manager) startFDStack(key *engine.Key, fd int) error {
	if err := m.configureEngine(key); err != nil {
		return err
	}

	if err := ensureNonblockFD(fd); err != nil {
		return fmt.Errorf("tun: set device fd nonblocking: %w", err)
	}

	file := os.NewFile(uintptr(fd), "easyss-tun")
	if file == nil {
		return fmt.Errorf("tun: wrap device fd %d", fd)
	}

	// darwin/iOS 的 utun 每包带 4 字节地址族头，偏移与上游 parseFD 保持一致。
	offset := 0
	if runtime.GOOS == "darwin" {
		offset = 4
	}
	watch := &watchedDevice{
		rw:      file,
		onError: func(err error) { m.reportEngineFailure(err) },
	}
	ep, err := iobased.New(watch, uint32(key.MTU), offset)
	if err != nil {
		_ = file.Close()
		return fmt.Errorf("tun: create link endpoint: %w", err)
	}

	opts, err := engineOptions(key)
	if err != nil {
		_ = file.Close()
		return err
	}
	st, err := core.CreateStack(&core.Config{
		LinkEndpoint:     ep,
		TransportHandler: tunnel.T(),
		ICMPHandler:      m.icmpHandler(),
		Options:          opts,
	})
	if err != nil {
		_ = file.Close()
		return fmt.Errorf("tun: create netstack: %w", err)
	}

	m.mu.Lock()
	m.engineStack, m.engineLink, m.engineFile, m.engineWatch = st, ep, file, watch
	m.mu.Unlock()
	return nil
}

// configureEngine 复刻上游 engine.Start 的 general 步骤：日志级别、上游代理与 UDP 超时
// 是全局单例状态，自建栈也必须先写进去。
func (m *Manager) configureEngine(key *engine.Key) error {
	if level, err := tunlog.ParseLevel(key.LogLevel); err == nil {
		tunlog.SetLogger(tunlog.Must(tunlog.NewLeveled(level)))
	}

	p, err := parseProxyAddr(key.Proxy)
	if err != nil {
		return err
	}
	tunnel.T().SetProxy(p)
	if key.UDPTimeout > 0 {
		tunnel.T().SetUDPTimeout(key.UDPTimeout)
	}
	return nil
}

func parseProxyAddr(addr string) (proxy.Proxy, error) {
	raw := addr
	if !strings.Contains(raw, "://") {
		raw = "socks5://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("tun: invalid socks5 address %q: %w", addr, err)
	}
	p, err := proxy.Parse(u)
	if err != nil {
		return nil, fmt.Errorf("tun: unsupported socks5 address %q: %w", addr, err)
	}
	return p, nil
}

func engineOptions(key *engine.Key) ([]option.Option, error) {
	var opts []option.Option
	if key.TCPModerateReceiveBuffer {
		opts = append(opts, option.WithTCPModerateReceiveBuffer(true))
	}
	if key.TCPSendBufferSize != "" {
		size, err := units.RAMInBytes(key.TCPSendBufferSize)
		if err != nil {
			return nil, fmt.Errorf("tun: invalid tcp send buffer size: %w", err)
		}
		opts = append(opts, option.WithTCPSendBufferSize(int(size)))
	}
	if key.TCPReceiveBufferSize != "" {
		size, err := units.RAMInBytes(key.TCPReceiveBufferSize)
		if err != nil {
			return nil, fmt.Errorf("tun: invalid tcp receive buffer size: %w", err)
		}
		opts = append(opts, option.WithTCPReceiveBufferSize(int(size)))
	}
	return opts, nil
}

// 非 fd 路径仍走上游 engine.Stop；fd 路径只回收本进程自己建的栈与设备。
func (m *Manager) stopEngineStack(reason string) {
	m.mu.Lock()
	st, link, file, watch := m.engineStack, m.engineLink, m.engineFile, m.engineWatch
	m.engineStack, m.engineLink, m.engineFile, m.engineWatch = nil, nil, nil, nil
	fdPath := m.cfg.DeviceFD > 0
	m.mu.Unlock()

	if !fdPath {
		stopEngine(reason)
		return
	}

	// 顺序与上游 FD.Close 一致：先关设备唤醒 dispatchLoop，再关 link endpoint 唤醒
	// outboundLoop；少关其中任何一个，stack.Wait 都会永久阻塞。
	if watch != nil {
		watch.markClosing()
	}
	if file != nil {
		_ = file.Close()
	}
	if link != nil {
		link.Close()
	}
	if st != nil {
		st.Close()
		st.Wait()
	}
}

func (m *Manager) reportEngineFailure(err error) {
	log.Error("[TUN] engine device io failed, the tunnel stopped forwarding", "err", err)

	m.mu.Lock()
	fn := m.onEngineFailure
	m.mu.Unlock()
	if fn != nil {
		fn(m, err)
	}
}

func (m *Manager) icmpHandler() adapter.NetworkHandler {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.icmpH == nil {
		return nil
	}
	return m.icmpH
}

// SetEngineFailureHandler 注册"设备读写失败"回调，引擎失效只上报一次。回调在独立
// goroutine 上执行，拆除 TUN 由接收方负责。
func (m *Manager) SetEngineFailureHandler(fn func(*Manager, error)) {
	m.mu.Lock()
	m.onEngineFailure = fn
	m.mu.Unlock()
}
