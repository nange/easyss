//go:build (darwin || linux) && !headless

package app

import (
	"testing"
	"time"

	clientconfig "github.com/nange/easyss/v3/client/config"
	"github.com/stretchr/testify/require"
)

// TestHelperTunConfigUDPTimeoutFollowsTimeout 固定 fd 路径与本地路径使用同一个 UDPTimeout
// 派生：只改本地路径会让非 root 的 Unix TUN 仍按 tun.New 的 5 分钟默认值。
func TestHelperTunConfigUDPTimeoutFollowsTimeout(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		timeout int
		want    time.Duration
	}{
		{name: "未配置", timeout: 0, want: 60 * time.Second},
		{name: "下限 15 秒", timeout: 15, want: 30 * time.Second},
		{name: "默认 30 秒", timeout: 30, want: 60 * time.Second},
		{name: "上限 60 秒", timeout: 60, want: 120 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := helperTunConfig(&clientconfig.ClientConfig{Timeout: tt.timeout}, 7)
			require.Equal(t, tt.want, got.UDPTimeout, "helperTunConfig().UDPTimeout = %v, want %v", got.UDPTimeout, tt.want)
			require.Equal(t, 7, got.DeviceFD, "helperTunConfig().DeviceFD = %d, want 7", got.DeviceFD)
		})
	}
}
