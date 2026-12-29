package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"

	clientconfig "github.com/nange/easyss/v3/client/config"
	"github.com/nange/easyss/v3/client/router"
	"github.com/nange/easyss/v3/config"
	"github.com/stretchr/testify/require"
	"github.com/xjasonlyu/tun2socks/v2/dialer"
)

func TestIsInterfaceStaleError(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"enetdown", syscall.ENETDOWN, true},
		{"enodev", syscall.ENODEV, true},
		{"enetunreach", syscall.ENETUNREACH, true},
		{"ehostunreach", syscall.EHOSTUNREACH, true},
		{"einval", syscall.EINVAL, true},
		{"refused", syscall.ECONNREFUSED, false},
		{"timeout", context.DeadlineExceeded, false},
		{"wrapped", fmt.Errorf("dial tcp: %w", syscall.ENETDOWN), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			{
				got := isInterfaceStaleError(c.err)
				require.Equal(t, c.want, got, "isInterfaceStaleError(%v) = %v, want %v", c.err, got, c.want)
			}
		})
	}
}

func TestRefreshDirectDialer(t *testing.T) {
	t.Parallel()

	c := &Client{}
	c.bound.Store(boundIface{name: "en0", index: 4})
	c.dialer.Store(dialer.New())

	en1 := &net.Interface{Index: 7, Name: "en1", Flags: net.FlagUp}

	t.Run("interface changed", func(t *testing.T) {
		c.sys.detectIface = func() (*net.Interface, error) { return en1, nil }
		require.True(t, c.refreshDirectDialer(), "expected refresh to replace the dialer")
		got, _ := c.bound.Load().(boundIface)
		require.False(t, got.name != "en1" || got.index != 7, "bound = %+v, want en1/index 7", got)
		require.NotNil(t, c.dialer.Load(), "dialer should not be nil after refresh")
	})

	t.Run("unchanged interface", func(t *testing.T) {
		c.sys.detectIface = func() (*net.Interface, error) { return en1, nil }
		require.False(t, c.refreshDirectDialer(), "expected no refresh for the same interface")
	})

	t.Run("detection failure keeps old dialer", func(t *testing.T) {
		c.sys.detectIface = func() (*net.Interface, error) { return nil, errors.New("no route") }
		require.False(t, c.refreshDirectDialer(), "expected no refresh on detection failure")
		got, _ := c.bound.Load().(boundIface)
		require.Equal(t, "en1", got.name, "bound = %+v, want previous en1 kept", got)
	})
}

// newTestClient 构建一个最小化的 Client，带 router，并通过 tunEnabled 设置初始 TUN 状态。
func newTestClient(t *testing.T, tunEnabled bool) *Client {
	t.Helper()

	rt, err := router.New(router.Config{})
	require.NoError(t, err, "router.New")

	c := &Client{cfg: &clientconfig.ClientConfig{}, router: rt}
	if tunEnabled {
		c.tunState.Store(uint32(TunArmed))
	}
	c.bound.Store(boundIface{name: "en0", index: 4})
	c.dialer.Store(dialer.New())
	return c
}

func TestDialWithConfigRefreshesAndRetriesOnStaleError(t *testing.T) {
	t.Parallel()

	c := newTestClient(t, true)

	// 我们"休眠"期间接口发生了变化。
	c.sys.detectIface = func() (*net.Interface, error) {
		return &net.Interface{Index: 9, Name: "en9", Flags: net.FlagUp}, nil
	}

	calls := 0
	c.sys.dialBound = func(_ *Client, ctx context.Context, network, addr string) (net.Conn, error) {
		calls++
		if calls == 1 {
			return nil, syscall.ENETDOWN
		}
		return &net.TCPConn{}, nil
	}

	conn, err := c.dialWithConfig(context.Background(), "tcp", "1.2.3.4:80")
	require.NoError(t, err, "dialWithConfig")
	require.NotNil(t, conn, "expected a connection after the refresh retry")
	require.Equal(t, 2, calls, "bound dial calls = %d, want 2 (fail + retry)", calls)
	got, _ := c.bound.Load().(boundIface)
	require.False(t, got.name != "en9" || got.index != 9, "bound = %+v, want refreshed to en9/index 9", got)
}

func TestDialWithConfigNoRetryOnNonStaleError(t *testing.T) {
	t.Parallel()

	c := newTestClient(t, true)

	c.sys.detectIface = func() (*net.Interface, error) {
		return &net.Interface{Index: 9, Name: "en9", Flags: net.FlagUp}, nil
	}

	calls := 0
	c.sys.dialBound = func(_ *Client, ctx context.Context, network, addr string) (net.Conn, error) {
		calls++
		return nil, syscall.ECONNREFUSED
	}

	conn, err := c.dialWithConfig(context.Background(), "tcp", "1.2.3.4:80")
	require.ErrorIs(t, err, syscall.ECONNREFUSED, "err = %v, want ECONNREFUSED", err)
	require.Nil(t, conn, "expected nil connection")
	require.Equal(t, 1, calls, "bound dial calls = %d, want 1 (no retry)", calls)
	got, _ := c.bound.Load().(boundIface)
	require.Equal(t, "en0", got.name, "bound = %+v, want previous en0 kept", got)
}

// TestTunArmedControlsTheBoundDialPath 固定"运行期 TUN 状态来自状态机、
// 不来自配置快照"：TUN 关闭时直连拨号不得走绑定接口的拨号器，Armed 之后才走。
func TestTunArmedControlsTheBoundDialPath(t *testing.T) {
	t.Parallel()

	c := newTestClient(t, false)

	boundCalls := 0
	c.sys.dialBound = func(*Client, context.Context, string, string) (net.Conn, error) {
		boundCalls++
		return &net.TCPConn{}, nil
	}

	// TUN 关闭：走普通 net.Dialer（刻意拨一个必然被拒绝的端口），
	// 绑定接口的拨号路径不得被碰到。
	{
		_, err := c.dialWithConfig(context.Background(), "tcp", "127.0.0.1:1")
		require.Error(t, err, "expected an error from the plain dialer")
	}
	require.Equal(t, 0, boundCalls, "bound dial calls = %d, want 0 while TUN is off", boundCalls)

	// TUN 打开：同一个客户端现在必须走绑定接口的拨号器。
	require.NoError(t, c.SetTunState(TunArmed))
	conn, err := c.dialWithConfig(context.Background(), "tcp", "127.0.0.1:1")
	require.NoError(t, err, "dialWithConfig after SetTunState(TunArmed)")
	require.False(t, conn == nil || boundCalls != 1, "bound dial calls = %d (conn=%v), want 1 after TUN is on", boundCalls, conn)
}

// TestTunStateTransitions 固定单一状态机的不变量：forwarding 不能脱离 Armed，拆除必须先回到 Armed。
func TestTunStateTransitions(t *testing.T) {
	t.Parallel()

	c := newTestClient(t, false)

	require.Error(t, c.SetTunState(TunForwarding), "Off must not jump directly to Forwarding")
	require.Equal(t, TunOff, c.TunState())

	require.NoError(t, c.SetTunState(TunArmed))
	require.True(t, c.TunModeEnabled())
	require.False(t, c.TunForwardingEnabled())

	require.NoError(t, c.SetTunState(TunForwarding))
	require.True(t, c.TunModeEnabled())
	require.True(t, c.TunForwardingEnabled())

	require.Error(t, c.SetTunState(TunOff), "Forwarding must stop at Armed before Off")
	require.NoError(t, c.SetTunState(TunArmed))
	require.NoError(t, c.SetTunState(TunOff))
	require.False(t, c.TunModeEnabled())
	require.False(t, c.TunForwardingEnabled())

	require.NoError(t, c.SetTunState(TunOff), "same-state transition must be idempotent")
}

func TestDialWithConfigNoRefreshWhenBindingUnchanged(t *testing.T) {
	t.Parallel()

	c := newTestClient(t, true)

	// 与启动时记录的接口相同：刷新不得替换它，因此重试仍使用同一个 dialer。
	c.sys.detectIface = func() (*net.Interface, error) {
		return &net.Interface{Index: 4, Name: "en0", Flags: net.FlagUp}, nil
	}

	calls := 0
	c.sys.dialBound = func(_ *Client, ctx context.Context, network, addr string) (net.Conn, error) {
		calls++
		if calls == 1 {
			return nil, syscall.ENETDOWN
		}
		return &net.TCPConn{}, nil
	}

	_, err := c.dialWithConfig(context.Background(), "tcp", "1.2.3.4:80")
	require.ErrorIs(t, err, syscall.ENETDOWN, "err = %v, want ENETDOWN from the first dial", err)
	require.Equal(t, 1, calls, "bound dial calls = %d, want 1 (refresh found no change, no retry)", calls)
}

func TestDialWithConfigPlainPathWhenTunDisabled(t *testing.T) {
	t.Parallel()

	c := newTestClient(t, false)

	called := false
	c.sys.dialBound = func(_ *Client, ctx context.Context, network, addr string) (net.Conn, error) {
		called = true
		return nil, errors.New("must not be used when TUN is disabled")
	}

	// 普通路径使用真实 socket：被拒绝的回环拨号既快又确定。
	_, err := c.dialWithConfig(context.Background(), "tcp", "127.0.0.1:1")
	require.Error(t, err, "expected connection refused")
	require.False(t, called, "bound dial must not be used when TUN is disabled")
}

func TestRefreshDirectDialerIgnoresTunDevice(t *testing.T) {
	t.Parallel()

	c := newTestClient(t, true)
	c.sys.detectIface = func() (*net.Interface, error) {
		// TUN 激活期间，Windows/Linux 的路由探测会解析到 TUN 设备本身。
		// 绑定到它会让每次拨号都回环进 TUN 设备。
		return &net.Interface{Index: 10, Name: config.DefaultTunDeviceName, Flags: net.FlagUp}, nil
	}

	require.False(t, c.refreshDirectDialer(), "expected no refresh when the probe resolves to the TUN device")
	got, _ := c.bound.Load().(boundIface)
	require.False(t, got.name != "en0" || got.index != 4, "bound = %+v, want previous en0/index 4 kept", got)
}

func TestRefreshDirectDialerIgnoresCustomTunDeviceName(t *testing.T) {
	t.Parallel()

	c := newTestClient(t, true)
	c.cfg.Local.TunConfig = json.RawMessage(`{"device":"my-tun9"}`)

	t.Run("custom tun device name is rejected", func(t *testing.T) {
		c.sys.detectIface = func() (*net.Interface, error) {
			return &net.Interface{Index: 21, Name: "my-tun9", Flags: net.FlagUp}, nil
		}
		require.False(t, c.refreshDirectDialer(), "expected no refresh for the custom-named TUN device")
		got, _ := c.bound.Load().(boundIface)
		require.Equal(t, "en0", got.name, "bound = %+v, want previous en0 kept", got)
	})

	t.Run("unrelated interface still refreshes", func(t *testing.T) {
		c.sys.detectIface = func() (*net.Interface, error) {
			return &net.Interface{Index: 22, Name: "en7", Flags: net.FlagUp}, nil
		}
		require.True(t, c.refreshDirectDialer(), "expected refresh for a physical interface change")
		got, _ := c.bound.Load().(boundIface)
		require.False(t, got.name != "en7" || got.index != 22, "bound = %+v, want en7/index 22", got)
	})
}

func TestDialWithConfigNoRetryWhenRefreshDetectsTun(t *testing.T) {
	t.Parallel()

	c := newTestClient(t, true)

	// 拨号因接口过期错误失败，但探测解析到 TUN 设备（TUN 已激活）：刷新必须保留旧的绑定
	// 且不重试，因为经由 TUN 设备重试会形成回环。
	c.sys.detectIface = func() (*net.Interface, error) {
		return &net.Interface{Index: 10, Name: config.DefaultTunDeviceName, Flags: net.FlagUp}, nil
	}

	calls := 0
	c.sys.dialBound = func(_ *Client, ctx context.Context, network, addr string) (net.Conn, error) {
		calls++
		return nil, syscall.ENETDOWN
	}

	conn, err := c.dialWithConfig(context.Background(), "tcp", "1.2.3.4:80")
	require.ErrorIs(t, err, syscall.ENETDOWN, "err = %v, want ENETDOWN from the first dial", err)
	require.Nil(t, conn, "expected nil connection")
	require.Equal(t, 1, calls, "bound dial calls = %d, want 1 (no retry through the TUN device)", calls)
	got, _ := c.bound.Load().(boundIface)
	require.Equal(t, "en0", got.name, "bound = %+v, want previous en0 kept", got)
}

func TestStartupDialIface(t *testing.T) {
	t.Parallel()

	tunIface := &net.Interface{Index: 10, Name: config.DefaultTunDeviceName, Flags: net.FlagUp}

	t.Run("probe returns physical interface", func(t *testing.T) {
		c := newTestClient(t, true)
		c.sys.detectIface = func() (*net.Interface, error) {
			return &net.Interface{Index: 4, Name: "en0", Flags: net.FlagUp}, nil
		}

		iface := c.startupDialIface()
		require.False(t, iface == nil || iface.Name != "en0", "startupDialIface = %v, want en0", iface)
	})

	t.Run("probe returns TUN device, falls back to physical interface", func(t *testing.T) {
		c := newTestClient(t, true)
		c.sys.detectIface = func() (*net.Interface, error) { return tunIface, nil }
		c.sys.listInterfaces = func() ([]net.Interface, error) {
			return []net.Interface{
				{Index: 10, Name: config.DefaultTunDeviceName, Flags: net.FlagUp},
				{Index: 7, Name: "en0", Flags: net.FlagUp},
			}, nil
		}
		c.sys.ifaceAddrs = func(iface *net.Interface) ([]net.Addr, error) {
			if iface.Name != "en0" {
				return nil, errors.New("no addrs")
			}
			return []net.Addr{&net.IPNet{IP: net.IPv4(192, 168, 1, 5), Mask: net.CIDRMask(24, 32)}}, nil
		}

		iface := c.startupDialIface()
		require.False(t, iface == nil || iface.Name != "en0" || iface.Index != 7, "startupDialIface = %v, want fallback en0/index 7", iface)
	})

	t.Run("probe fails and no usable interface, returns nil", func(t *testing.T) {
		c := newTestClient(t, true)
		c.sys.detectIface = func() (*net.Interface, error) { return nil, errors.New("no route") }
		c.sys.listInterfaces = func() ([]net.Interface, error) {
			return []net.Interface{{Index: 10, Name: config.DefaultTunDeviceName, Flags: net.FlagUp}}, nil
		}

		{
			iface := c.startupDialIface()
			require.Nil(t, iface, "startupDialIface = %v, want nil (unbound fallback)", iface)
		}
	})
}

func TestInitDirectDialerUnsupportedPlatform(t *testing.T) {
	t.Parallel()

	c := &Client{}
	c.sys.bindUnsupported = func() bool { return true }

	c.bound.Store(boundIface{name: "en0", index: 4})

	{
		name := c.initDirectDialer()
		require.Empty(t, name, "initDirectDialer = %q, want unbound", name)
	}
	require.NotNil(t, c.dialer.Load(), "dialer should not be nil on the unbound path")
	got, _ := c.bound.Load().(boundIface)
	require.False(t, got.name != "en0" || got.index != 4, "bound = %+v, want previous en0/index 4 kept", got)
}

func TestInitDirectDialerBindsWhenSupported(t *testing.T) {
	t.Parallel()

	c := &Client{}
	c.sys.bindUnsupported = func() bool { return false }
	c.sys.detectIface = func() (*net.Interface, error) {
		return &net.Interface{Index: 7, Name: "en0", Flags: net.FlagUp}, nil
	}

	{
		name := c.initDirectDialer()
		require.Equal(t, "en0", name, "initDirectDialer = %q, want en0", name)
	}
	got, _ := c.bound.Load().(boundIface)
	require.False(t, got.name != "en0" || got.index != 7, "bound = %+v, want en0/index 7", got)
}

func TestInitDirectDialerUnboundOnDetectionFailure(t *testing.T) {
	t.Parallel()

	c := &Client{}
	c.sys.bindUnsupported = func() bool { return false }
	c.sys.detectIface = func() (*net.Interface, error) { return nil, errors.New("no route") }
	c.sys.listInterfaces = func() ([]net.Interface, error) { return nil, nil }

	{
		name := c.initDirectDialer()
		require.Empty(t, name, "initDirectDialer = %q, want unbound", name)
	}
	require.NotNil(t, c.dialer.Load(), "dialer should not be nil on the unbound path")
	{
		_, ok := c.bound.Load().(boundIface)
		require.False(t, ok, "expected no binding recorded")
	}
}

func TestRefreshDirectDialerSkipsOnUnsupportedPlatform(t *testing.T) {
	t.Parallel()

	c := &Client{}
	c.sys.bindUnsupported = func() bool { return true }

	c.bound.Store(boundIface{name: "en0", index: 4})
	c.dialer.Store(dialer.New())

	require.False(t, c.refreshDirectDialer(), "expected no refresh on an unsupported platform")
	got, _ := c.bound.Load().(boundIface)
	require.False(t, got.name != "en0" || got.index != 4, "bound = %+v, want previous en0/index 4 kept", got)
}
