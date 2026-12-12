package tun

import (
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/xjasonlyu/tun2socks/v2/engine"
	"golang.org/x/sys/unix"
)

// 这个文件里的栈测试会写 tun2socks 的全局单例（代理与 UDP 超时），因此不并行。

func fdTestConfig(fd int) Config {
	return Config{
		Socks5Addr:   "socks5://127.0.0.1:1",
		Device:       "utun-easyss-test",
		DeviceFD:     fd,
		MTU:          1500,
		Interface:    "lo0",
		LocalGateway: "127.0.0.1",
		UDPTimeout:   5 * time.Minute,
		LogLevel:     "warn",
	}
}

func testEngineKey() *engine.Key {
	return &engine.Key{
		MTU:                      1500,
		Device:                   "fd://test",
		LogLevel:                 "warn",
		Proxy:                    "socks5://127.0.0.1:1",
		UDPTimeout:               5 * time.Minute,
		TCPModerateReceiveBuffer: true,
		TCPSendBufferSize:        tunTCPSendBufferSize,
		TCPReceiveBufferSize:     tunTCPReceiveBufferSize,
	}
}

// TestFDStackLifecycle 钉住 fd 路径自建 netstack 的启动与回收：设备由本进程持有，
// 停止后栈与文件都必须被释放，否则下一次会话会读到上一次的残留。
func TestFDStackLifecycle(t *testing.T) {
	// 裸 fd 只交给引擎包装一次：用 os.Pipe 会让两个 *os.File 争用同一 fd 的 poller。
	var fds [2]int
	require.NoError(t, unix.Pipe(fds[:]))
	defer unix.Close(fds[1]) //nolint:errcheck

	m := newStubManager(fdTestConfig(fds[0]))
	require.NoError(t, m.startFDStack(testEngineKey(), fds[0]))

	m.mu.Lock()
	started := m.engineStack != nil && m.engineFile != nil
	m.mu.Unlock()
	require.True(t, started, "fd stack and its device must be owned by the manager")

	m.stopEngineStack("test")

	m.mu.Lock()
	stopped := m.engineStack == nil && m.engineFile == nil
	m.mu.Unlock()
	require.True(t, stopped, "stop must release the stack and the device")
}

// TestWatchedDeviceReportsReadFailureOnce 覆盖读失败的可见性：同一次故障只上报一次，
// 上层据此拆除 TUN，重复上报会让界面弹出多条通知。
func TestWatchedDeviceReportsReadFailureOnce(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	defer r.Close() //nolint:errcheck

	var calls atomic.Int32
	d := &watchedDevice{rw: r, onError: func(error) { calls.Add(1) }}

	require.NoError(t, w.Close())
	buf := make([]byte, 16)
	_, err = d.Read(buf)
	require.Error(t, err)
	_, _ = d.Read(buf)

	require.Eventually(t, func() bool { return calls.Load() == 1 },
		time.Second, 5*time.Millisecond, "read failure must be reported exactly once")
}

// TestWatchedDeviceIgnoresErrorsWhileClosing 钉住主动关闭不触发故障上报：Stop 关闭
// 设备一定会让读循环返回错误，误报会让每次正常关闭都弹"TUN 故障"。
func TestWatchedDeviceIgnoresErrorsWhileClosing(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	defer r.Close() //nolint:errcheck

	var calls atomic.Int32
	d := &watchedDevice{rw: r, onError: func(error) { calls.Add(1) }}
	d.markClosing()

	require.NoError(t, w.Close())
	_, err = d.Read(make([]byte, 16))
	require.Error(t, err)

	time.Sleep(50 * time.Millisecond)
	require.Zero(t, calls.Load(), "a closing device must not report a failure")
}
