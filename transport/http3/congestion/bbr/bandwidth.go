// Ported from github.com/apernet/hysteria core/internal/congestion/bbr (MIT, Copyright 2023 Toby)
// See LICENSE in this directory for the full license text.

package bbr

import (
	"math"
	"math/bits"
	"time"

	"github.com/apernet/quic-go/congestion"
)

const (
	infBandwidth = Bandwidth(math.MaxUint64)
)

// Bandwidth of a connection
type Bandwidth uint64

const (
	// BitsPerSecond is 1 bit per second
	BitsPerSecond Bandwidth = 1
	// BytesPerSecond is 1 byte per second
	BytesPerSecond = 8 * BitsPerSecond
)

// maxSafeBytes 是换算结果的饱和上限：远高于任何真实 BDP 或 ACK 聚合量，又给后续
// 窗口增益与加和留出 int64 余量，避免 float64→ByteCount 越界转换。
const maxSafeBytes = congestion.ByteCount(math.MaxInt64 / 8)

// bytesFromBandwidthAndDelta 把 bit/s × duration 换算成 bytes：中间乘积用 128 位计算，
// 结果超过 maxSafeBytes 时饱和，避免 int64 回绕把巨大数值变成负数。
func bytesFromBandwidthAndDelta(bandwidth Bandwidth, delta time.Duration) congestion.ByteCount {
	if bandwidth == 0 || delta <= 0 {
		return 0
	}
	const denom = uint64(time.Second) * 8
	hi, lo := bits.Mul64(uint64(bandwidth), uint64(delta))
	if hi >= denom {
		return maxSafeBytes
	}
	q, _ := bits.Div64(hi, lo, denom)
	if q > uint64(maxSafeBytes) {
		return maxSafeBytes
	}
	return congestion.ByteCount(q)
}

// BandwidthFromDelta calculates the bandwidth from a number of bytes and a time delta
func BandwidthFromDelta(bytes congestion.ByteCount, delta time.Duration) Bandwidth {
	if bytes <= 0 || delta <= 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(bytes), uint64(time.Second))
	if hi >= uint64(delta) {
		return Bandwidth(math.MaxUint64)
	}
	q, _ := bits.Div64(hi, lo, uint64(delta))
	if q > math.MaxUint64/8 {
		return Bandwidth(math.MaxUint64)
	}
	return Bandwidth(q * 8)
}
