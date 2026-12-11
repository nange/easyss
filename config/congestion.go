package config

import (
	"fmt"
	"strings"
)

// h3 拥塞控制模式。auto 在 BBR 与 Brutal 之间按丢包/RTT 信号切换；bbr 是"只要 BBR"
// 的显式回退；brutal 是显式固定速率。cubic 已移除，h3 不再回落到 quic-go 的默认算法。
const (
	H3CongestionAuto   = "auto"
	H3CongestionBBR    = "bbr"
	H3CongestionBrutal = "brutal"

	DefaultH3Congestion = H3CongestionAuto
	// 未配置 h3_max_tx_mbps/h3_max_rx_mbps 时按角色取默认值：客户端常见 30M 上行/50M 下行，
	// 服务端按下行优先的 50M/50M。Brutal 依赖这两个值，0 会让 auto 永远升不上去。
	DefaultClientH3MaxTxMbps = 30
	DefaultClientH3MaxRxMbps = 50
	DefaultServerH3MaxTxMbps = 50
	DefaultServerH3MaxRxMbps = 50

	MinH3BandwidthMbps = 1
	MaxH3BandwidthMbps = 10000
)

// NormalizeH3Congestion 把配置值归一化成 auto/bbr/brutal。空值按默认 auto；未知值报错，
// 避免拼错时静默回落到 auto 或旧行为。
func NormalizeH3Congestion(mode string) (string, error) {
	switch normalized := strings.ToLower(strings.TrimSpace(mode)); normalized {
	case "", H3CongestionAuto:
		return H3CongestionAuto, nil
	case H3CongestionBBR:
		return H3CongestionBBR, nil
	case H3CongestionBrutal:
		return H3CongestionBrutal, nil
	default:
		return "", fmt.Errorf("unsupported h3 congestion %q: valid values are auto, bbr, brutal", mode)
	}
}

// NormalizeH3BandwidthMbps 把带宽夹到 [1, 10000] Mbps；0 表示未配置，保留 0。
func NormalizeH3BandwidthMbps(mbps uint64) uint64 {
	if mbps == 0 {
		return 0
	}
	return min(max(mbps, MinH3BandwidthMbps), MaxH3BandwidthMbps)
}

// DefaultClientH3BandwidthBPS / DefaultServerH3BandwidthBPS 返回按角色补齐后的默认带宽
// （bytes/sec），供 transport 构造层在本端未配置时使用。
func DefaultClientH3BandwidthBPS() (uint64, uint64) {
	return MbpsToBPS(DefaultClientH3MaxTxMbps), MbpsToBPS(DefaultClientH3MaxRxMbps)
}

func DefaultServerH3BandwidthBPS() (uint64, uint64) {
	return MbpsToBPS(DefaultServerH3MaxTxMbps), MbpsToBPS(DefaultServerH3MaxRxMbps)
}

// ResolveClientH3BandwidthBPS / ResolveServerH3BandwidthBPS 在对应值为 0 时填入角色默认值，
// 让 http3.New / server.Start 不必各自维护一份默认口径。
func ResolveClientH3BandwidthBPS(tx, rx uint64) (uint64, uint64) {
	return resolveH3BandwidthBPS(tx, rx, DefaultClientH3BandwidthBPS)
}

func ResolveServerH3BandwidthBPS(tx, rx uint64) (uint64, uint64) {
	return resolveH3BandwidthBPS(tx, rx, DefaultServerH3BandwidthBPS)
}

func resolveH3BandwidthBPS(tx, rx uint64, defaults func() (uint64, uint64)) (uint64, uint64) {
	if tx != 0 && rx != 0 {
		return tx, rx
	}
	defTx, defRx := defaults()
	if tx == 0 {
		tx = defTx
	}
	if rx == 0 {
		rx = defRx
	}
	return tx, rx
}

// NormalizeClientH3Bandwidth 在未配置时填入客户端默认带宽（30/50 Mbps），并夹取配置值。
func NormalizeClientH3Bandwidth(tx, rx uint64) (uint64, uint64) {
	return normalizeH3Bandwidth(tx, DefaultClientH3MaxTxMbps), normalizeH3Bandwidth(rx, DefaultClientH3MaxRxMbps)
}

// NormalizeServerH3Bandwidth 在未配置时填入服务端默认带宽（50/50 Mbps），并夹取配置值。
func NormalizeServerH3Bandwidth(tx, rx uint64) (uint64, uint64) {
	return normalizeH3Bandwidth(tx, DefaultServerH3MaxTxMbps), normalizeH3Bandwidth(rx, DefaultServerH3MaxRxMbps)
}

func normalizeH3Bandwidth(value, defaultValue uint64) uint64 {
	if value == 0 {
		value = defaultValue
	}
	return NormalizeH3BandwidthMbps(value)
}

// MbpsToBPS 把 Mbps 换算成 bytes/sec。1 Mbps = 1_000_000 bits/s = 125_000 B/s。
func MbpsToBPS(mbps uint64) uint64 {
	return mbps * 125_000
}

// BPSToMbps 把 bytes/sec 换算成 Mbps，供日志展示；配置值均为 125000 B/s 的整数倍。
func BPSToMbps(bps uint64) uint64 {
	return bps / 125_000
}
