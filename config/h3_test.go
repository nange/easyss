package config

import (
	"testing"
	"time"
)

// h3 的流预算决定单连接能装多少代理会话，客户端 crowd 阈值决定第二条连接何时拨：两者
// 一起钉住，避免只改一个就让"第二条连接永不出现"或"单连接过早打满"。
func TestH3StreamBudget(t *testing.T) {
	if HTTP3ServerMaxConcurrentStreams != 512 {
		t.Fatalf("max_incoming_streams = %d, want 512: 1024 会把每流的连接窗口额度压到 15KB 以内",
			HTTP3ServerMaxConcurrentStreams)
	}
	if want := HTTP3ServerMaxConcurrentStreams / 4; HTTP3PerConnStreamBaseline != want {
		t.Errorf("crowd threshold = %d, want a quarter of the stream budget (%d)",
			HTTP3PerConnStreamBaseline, want)
	}
	if HTTP3ConnMaxBytes != 768<<20 {
		t.Errorf("byte rotation budget = %d, want 768 MiB: h3 rotates fewer connections than h2 per byte", HTTP3ConnMaxBytes)
	}
	if HTTP3ConnMaxBytes <= DefaultConnMaxBytes {
		t.Errorf("h3 byte budget %d must exceed the h2 default %d", HTTP3ConnMaxBytes, DefaultConnMaxBytes)
	}
	// 库的自动调窗只增长到上限；上限留在默认 15MB 时，高 BDP 链路会被这个上限卡住。
	if HTTP3ServerMaxConnRecvWindow <= 15<<20 {
		t.Errorf("max connection window %d must exceed the library default (15MB)", HTTP3ServerMaxConnRecvWindow)
	}
	// 客户端的下载窗口同理：ChromeParrot 只钉初始值（6MB/15MB），自动调窗的上限才是单流
	// 吞吐天花板，落在默认值上就等于没有任何调窗余量。
	if HTTP3ClientMaxStreamRecvWindow <= 6<<20 {
		t.Errorf("client max stream window %d must exceed the ChromeParrot initial value (6MB)",
			HTTP3ClientMaxStreamRecvWindow)
	}
	if HTTP3ClientMaxConnRecvWindow <= 15<<20 {
		t.Errorf("client max connection window %d must exceed the ChromeParrot initial value (15MB)",
			HTTP3ClientMaxConnRecvWindow)
	}
}

// upgraded 复核间隔与修复型 RTT 下限是流量与升级倾向的取舍旋钮，显式钉住避免误改。
func TestH3UpgradeReviewAndRepairThresholds(t *testing.T) {
	if H3UpgradeReviewInterval != 2*time.Hour {
		t.Fatalf("upgraded review interval = %v, want 2h", H3UpgradeReviewInterval)
	}
	if H3UpgradeRepairRTTFloor != 600*time.Millisecond {
		t.Fatalf("repair RTT floor = %v, want 600ms", H3UpgradeRepairRTTFloor)
	}
}

// 手机换网后的恢复探测必须有上限：h2 恢复、h3 救援冷却和双路径存活探测都不能停在
// 数分钟级别的间隔上等待一个已经恢复的网络。
func TestH3RecoveryBackoffBounds(t *testing.T) {
	if got := H3ProbeBackoff[len(H3ProbeBackoff)-1]; got > time.Minute {
		t.Fatalf("h2 recovery backoff cap = %v, want <= 1m", got)
	}
	if got := H3PathHealBackoff[len(H3PathHealBackoff)-1]; got > 2*time.Minute {
		t.Fatalf("path heal backoff cap = %v, want <= 2m", got)
	}
	if HTTP3RescueCooldownBase >= HTTP3RescueCooldown {
		t.Fatalf("rescue cooldown base = %v, want below cap %v",
			HTTP3RescueCooldownBase, HTTP3RescueCooldown)
	}
}
