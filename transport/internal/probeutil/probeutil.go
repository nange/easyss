package probeutil

import (
	"mime"
	"time"

	"github.com/nange/easyss/v3/config"
)

const (
	MinBodySize = config.H3UpgradeProbeMinBody
	MaxBodySize = config.H3UpgradeProbeMaxBody
	// MaxGoodput 是单次探测回报速度的上限：首块与流结束几乎同时时，微秒级 elapsed 会算出荒谬的大数。
	MaxGoodput = 1 << 30 // 1GB/s
)

// IsPayloadContentType 判定响应是否为 /v3/probe 的二进制载荷；媒体类型匹配即可，允许参数。
func IsPayloadContentType(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	return err == nil && mediaType == "application/octet-stream"
}

// Goodput 只用首块之后到达的字节折算速率：首块在计时起点之前就已到达，留在分子里会高估；
// 载荷被一次读完时没有可计时的窗口，退回总量估计。
func Goodput(total, first int64, elapsed time.Duration) float64 {
	if total <= 0 {
		return 0
	}
	if elapsed <= 0 {
		return MaxGoodput
	}
	measured := total - first
	if measured <= 0 {
		measured = total
	}
	return min(float64(measured)/elapsed.Seconds(), float64(MaxGoodput))
}
