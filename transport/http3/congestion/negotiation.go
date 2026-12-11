package congestion

import (
	"context"
	"net/http"
	"strconv"
	"strings"
)

const (
	// HeaderRX 由客户端在 h3 请求上声明自己的接收上限（bytes/sec）；服务端据此限制发送。
	HeaderRX = "x-es-rx"
	// HeaderTX 由服务端在 h3 响应上声明自己的接收上限（bytes/sec）；客户端据此限制发送。
	HeaderTX = "x-es-tx"

	// MinPeerBPS/MaxPeerBPS 是对端声明值的夹取范围（100 kbps .. 10 Gbps）。恶意或损坏的
	// 对端不能让本端发送目标变成 0 或无限大。
	MinPeerBPS uint64 = 12_500
	MaxPeerBPS uint64 = 1_250_000_000
)

// Negotiator 是连接级的可变带宽句柄，由 server 的 ConnContext/handler 与 client 的
// RoundTrip 共用。实现方是 *Conn。
type Negotiator interface {
	SetPeerBPS(bps uint64)
	AdvertiseBPS() uint64
}

type negotiatorKey struct{}

func WithNegotiator(ctx context.Context, n Negotiator) context.Context {
	return context.WithValue(ctx, negotiatorKey{}, n)
}

func NegotiatorFromContext(ctx context.Context) (Negotiator, bool) {
	if ctx == nil {
		return nil, false
	}
	n, ok := ctx.Value(negotiatorKey{}).(Negotiator)
	return n, ok
}

// ApplyPeerRX 在服务端认证成功后调用：读取请求里的 x-es-rx 并更新本连接的发送目标。
// 缺失/非法/0 都静默忽略，保证旧客户端不受影响。
func ApplyPeerRX(ctx context.Context, header http.Header) {
	n, ok := NegotiatorFromContext(ctx)
	if !ok {
		return
	}
	bps, ok := ParseBPS(header.Get(HeaderRX))
	if !ok {
		return
	}
	n.SetPeerBPS(bps)
}

// SetAdvertiseHeader 在服务端写响应头之前调用：声明本连接的本端接收目标（未配置则不加头）。
// 仅 h3 请求的 context 里有 Negotiator，h2 响应因此保持原样。
func SetAdvertiseHeader(ctx context.Context, header http.Header) {
	n, ok := NegotiatorFromContext(ctx)
	if !ok {
		return
	}
	bps := n.AdvertiseBPS()
	if bps == 0 {
		return
	}
	header.Set(HeaderTX, strconv.FormatUint(clampPeerBPS(bps), 10))
}

// ParseBPS 解析十进制 bytes/sec 并夹取到安全区间；空值/非法值/0 返回 false。
func ParseBPS(value string) (uint64, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	bps, err := strconv.ParseUint(value, 10, 64)
	if err != nil || bps == 0 {
		return 0, false
	}
	return clampPeerBPS(bps), true
}

func clampPeerBPS(bps uint64) uint64 {
	return min(max(bps, MinPeerBPS), MaxPeerBPS)
}
