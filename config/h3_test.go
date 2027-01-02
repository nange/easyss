package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// h3 的流预算决定单连接能装多少代理会话，客户端 crowd 阈值决定第二条连接何时拨：两者
// 一起钉住，避免只改一个就让"第二条连接永不出现"、"单连接过早打满"或总容量意外缩水。
func TestH3StreamBudget(t *testing.T) {
	// initial_max_streams_bidi 是唯一有意偏离 Caddy 默认 100 的传输参数：两代连接下需要
	// 512 才能守住原有 1024 流总容量，避免把同源 QUIC 连接数放大一个量级。
	require.Equal(t, 512, HTTP3ServerMaxConcurrentStreams, "max_incoming_streams = %d, want 512 to keep 1024 total h3 capacity with two generations", HTTP3ServerMaxConcurrentStreams)
	require.Equal(t, 2, HTTP3MaxGenerations, "max h3 generations = %d, want 2", HTTP3MaxGenerations)
	require.Equal(t, 1024, HTTP3TotalConcurrentStreams, "total h3 stream capacity = %d, want 1024", HTTP3TotalConcurrentStreams)
	require.Equal(t, HTTP3ServerMaxConcurrentStreams*HTTP3MaxGenerations, HTTP3TotalConcurrentStreams, "total h3 capacity must equal per-connection limit x generations")
	require.Equal(t, 100, HTTP3ServerMaxIncomingUniStreams, "max_incoming_uni_streams = %d, want 100 (Caddy/quic-go default)", HTTP3ServerMaxIncomingUniStreams)
	require.Equal(t, 30*time.Second, HTTP3ServerMaxIdleTimeout, "idle timeout = %v, want 30s (Caddy/quic-go default)", HTTP3ServerMaxIdleTimeout)
	require.Equal(t, 128, HTTP3PerConnStreamBaseline, "crowd threshold = %d, want 128: leave 384 streams of headroom under the 512-stream server limit and keep most workloads on a single h3 connection", HTTP3PerConnStreamBaseline)
	assert.Equal(t, 768<<20, HTTP3ConnMaxBytes, "byte rotation budget = %d, want 768 MiB: h3 rotates fewer connections than h2 per byte", HTTP3ConnMaxBytes)
	assert.Greater(t, HTTP3ConnMaxBytes, DefaultConnMaxBytes, "h3 byte budget %d must exceed the h2 default %d", HTTP3ConnMaxBytes, DefaultConnMaxBytes)
	// 库的自动调窗只增长到上限；上限留在默认 15MB 时，高 BDP 链路会被这个上限卡住。
	assert.Equal(t, 32<<20, HTTP3ServerMaxConnRecvWindow, "max connection window = %d, want 32MiB auto-tuning cap", HTTP3ServerMaxConnRecvWindow)
	// 客户端的下载窗口同理：ChromeParrot 只钉初始值（6MB/15MB），自动调窗的上限才是单流
	// 吞吐天花板，落在默认值上就等于没有任何调窗余量。
	assert.Greater(t, HTTP3ClientMaxStreamRecvWindow, 6<<20, "client max stream window %d must exceed the ChromeParrot initial value (6MB)", HTTP3ClientMaxStreamRecvWindow)
	assert.Greater(t, HTTP3ClientMaxConnRecvWindow, 15<<20, "client max connection window %d must exceed the ChromeParrot initial value (15MB)", HTTP3ClientMaxConnRecvWindow)
}

// 服务端 QUIC 初始窗口与 HTTP/3 字段上限对齐 Caddy：本仓 quic-go 的零值默认更大，
// 漏传不会报错，只会让握手里的传输参数和 SETTINGS 与 Caddy 不一致。
func TestH3ServerCaddyDefaults(t *testing.T) {
	require.Equal(t, 512<<10, HTTP3ServerInitialStreamRecvWindow, "initial stream receive window = %d, want 512KiB (Caddy/quic-go default)", HTTP3ServerInitialStreamRecvWindow)
	require.Equal(t, 768<<10, HTTP3ServerInitialConnRecvWindow, "initial connection receive window = %d, want 768KiB (Caddy/quic-go default)", HTTP3ServerInitialConnRecvWindow)
	require.Equal(t, 1200, HTTP3ServerInitialPacketSize, "initial packet size = %d, want 1200 (Caddy/quic-go initial size)", HTTP3ServerInitialPacketSize)
	require.Equal(t, 16<<10, HTTP3ServerMaxHeaderBytes, "HTTP/3 max field section size = %d, want 16KiB (Caddy default)", HTTP3ServerMaxHeaderBytes)
	require.Equal(t, 16<<10, ServerMaxHeaderBytes, "H1/H2 max header bytes = %d, want 16KiB (Caddy default)", ServerMaxHeaderBytes)
}

// H3UpgradeProbeInterval 是 off 相位 h2 常态测速节奏：1 小时的取舍是探测流量的上限；
// 限流退避上限随它派生（2 倍），改节奏时两者必须一起看。
func TestH3UpgradePeriodicProbeCadence(t *testing.T) {
	require.Equal(t, time.Hour, H3UpgradeProbeInterval, "off phase h2 probe interval = %v, want 1h", H3UpgradeProbeInterval)
	require.Equal(t, 2*time.Hour, H3UpgradeProbeMaxBackoff, "rate limit probe backoff cap = %v, want 2h", H3UpgradeProbeMaxBackoff)
}

// h2 慢疑似通道的门槛与 auto 的 h3 条件探测线一致、连续 2 个采样周期上报；
// genpool degraded 封存仍是 80KiB/s、3 个被动周期的怀疑门槛，两套语义互不影响。
func TestH2SlowSuspectThresholds(t *testing.T) {
	require.Equal(t, H3UpgradeH2SlowThreshold, H2SlowSuspectThreshold, "slow suspect threshold must match the h3 conditional probe threshold")
	require.Equal(t, 2, H2SlowSuspectPersistCycles, "slow suspect needs 2 consecutive samples")
	require.Equal(t, 3, DegradedPersistCycles, "degraded sealing persistence stays unchanged")
	require.Equal(t, 80<<10, DegradedThroughputThreshold, "degraded sealing threshold stays unchanged")
	require.Equal(t, 180<<10, H2SlowConfirmFloorBPS, "h2 borderline confirmation floor = 180KiB/s")
	require.Less(t, H2SlowConfirmFloorBPS, H3UpgradeH2SlowThreshold, "confirmation band must sit below the 256KiB/s threshold")
	require.Equal(t, 5*time.Minute, H3UpgradeSlowEvidenceCooldown, "slow evidence cooldown = %v, want 5m", H3UpgradeSlowEvidenceCooldown)
	require.Greater(t, H3UpgradeSlowEvidenceCooldown, H3UpgradeStreamProbeMinInterval,
		"slow evidence cooldown must stay independent of the 30s failure-probe interval")
}

// 单次质量探针预算必须覆盖 512KiB 在 degraded 门槛 80KiB/s 下的 6.4s 传输时间并留余量：
// 12s 给出约 1.9× 余量，缩到 6s 会把 80KiB/s 附近的慢路径误判为超时失败。
func TestH3UpgradeProbeTimeoutCoversDegradedThroughput(t *testing.T) {
	need := time.Duration(ProbePayloadSize*H3UpgradeProbeMultiplier) * time.Second / time.Duration(DegradedThroughputThreshold)
	require.Equal(t, 6400*time.Millisecond, need, "512KiB at 80KiB/s needs 6.4s")
	require.Equal(t, 12*time.Second, H3UpgradeProbeTimeout, "H3UpgradeProbeTimeout = %v, want 12s", H3UpgradeProbeTimeout)
	require.Greater(t, H3UpgradeProbeTimeout, need, "single request timeout must exceed the 80KiB/s transfer time")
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
