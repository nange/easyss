package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// h3 的流预算决定单连接能装多少代理会话，客户端 crowd 阈值决定第二条连接何时拨：两者
// 一起钉住，避免只改一个就让"第二条连接永不出现"或"单连接过早打满"。
func TestH3StreamBudget(t *testing.T) {
	require.Equal(t, 512, HTTP3ServerMaxConcurrentStreams, "max_incoming_streams = %d, want 512: 1024 会把每流的连接窗口额度压到 15KB 以内", HTTP3ServerMaxConcurrentStreams)
	{
		want := HTTP3ServerMaxConcurrentStreams / 4
		assert.Equal(t, want, HTTP3PerConnStreamBaseline, "crowd threshold = %d, want a quarter of the stream budget (%d)", HTTP3PerConnStreamBaseline, want)
	}
	assert.Equal(t, 768<<20, HTTP3ConnMaxBytes, "byte rotation budget = %d, want 768 MiB: h3 rotates fewer connections than h2 per byte", HTTP3ConnMaxBytes)
	assert.Greater(t, HTTP3ConnMaxBytes, DefaultConnMaxBytes, "h3 byte budget %d must exceed the h2 default %d", HTTP3ConnMaxBytes, DefaultConnMaxBytes)
	// 库的自动调窗只增长到上限；上限留在默认 15MB 时，高 BDP 链路会被这个上限卡住。
	assert.Greater(t, HTTP3ServerMaxConnRecvWindow, 15<<20, "max connection window %d must exceed the library default (15MB)", HTTP3ServerMaxConnRecvWindow)
	// 客户端的下载窗口同理：ChromeParrot 只钉初始值（6MB/15MB），自动调窗的上限才是单流
	// 吞吐天花板，落在默认值上就等于没有任何调窗余量。
	assert.Greater(t, HTTP3ClientMaxStreamRecvWindow, 6<<20, "client max stream window %d must exceed the ChromeParrot initial value (6MB)", HTTP3ClientMaxStreamRecvWindow)
	assert.Greater(t, HTTP3ClientMaxConnRecvWindow, 15<<20, "client max connection window %d must exceed the ChromeParrot initial value (15MB)", HTTP3ClientMaxConnRecvWindow)
}

// upgraded 复核间隔与修复型 RTT 下限是流量与升级倾向的取舍旋钮，显式钉住避免误改。
func TestH3UpgradeReviewAndRepairThresholds(t *testing.T) {
	require.Equal(t, 2*time.Hour, H3UpgradeReviewInterval, "upgraded review interval = %v, want 2h", H3UpgradeReviewInterval)
	require.Equal(t, 600*time.Millisecond, H3UpgradeRepairRTTFloor, "repair RTT floor = %v, want 600ms", H3UpgradeRepairRTTFloor)
}

// 手机换网后的恢复探测必须有上限：h2 恢复、h3 救援冷却和双路径存活探测都不能停在
// 数分钟级别的间隔上等待一个已经恢复的网络。
func TestH3RecoveryBackoffBounds(t *testing.T) {
	{
		got := H3ProbeBackoff[len(H3ProbeBackoff)-1]
		require.LessOrEqual(t, got, time.Minute, "h2 recovery backoff cap = %v, want <= 1m", got)
	}
	{
		got := H3PathHealBackoff[len(H3PathHealBackoff)-1]
		require.LessOrEqual(t, got, 2*time.Minute, "path heal backoff cap = %v, want <= 2m", got)
	}
	require.Less(t, HTTP3RescueCooldownBase, HTTP3RescueCooldownMax, "rescue cooldown base = %v, want below cap %v", HTTP3RescueCooldownBase, HTTP3RescueCooldownMax)
	require.LessOrEqual(t, HTTP3RescueCooldownMax, 10*time.Second, "rescue cooldown cap = %v, want <= 10s", HTTP3RescueCooldownMax)
	require.LessOrEqual(t, HTTP3RescueCooldownMax, HTTP3RescueCooldown, "rescue cooldown cap = %v, want <= quality probe pause %v", HTTP3RescueCooldownMax, HTTP3RescueCooldown)
}
