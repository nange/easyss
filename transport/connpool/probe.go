package connpool

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/internal/probeutil"
)

// probeVerdict 归类单次探测的结果。
type probeVerdict int

const (
	// probeInconclusive：首个响应体字节前失败（RoundTrip 错误或非 200），或载荷长度不可测；
	// 不产生结论，只退避重试。
	probeInconclusive probeVerdict = iota
	// probeFast：载荷以不低于降级吞吐量阈值的速度送达。
	probeFast
	// probeSlow：探测超时内没有字节到达、服务端提前截断载荷，或响应体吞吐量低于降级阈值。
	probeSlow
	// probeUnsupported：服务端返回 200 但不是探测载荷类型，即不提供 /v3/probe。
	probeUnsupported
)

// slotProber 下载服务端预生成的随机载荷测量吞吐量。MaxConnsPerHost=1 把池固定在那一条
// 连接上，因此探测字节恰好经过被测连接。
type slotProber struct {
	serverURL string
	token     string
	userAgent string
	// slowRTT 是所属传输层的慢路径 RTT 日志限流器，nil 表示不限流。
	slowRTT *slowRTTLogLimiter
}

// alive 在指定那一代连接上发起 HEAD /v3/probe，用一个 RTT 回答这条连接还能不能往返。
// 拿到响应且探测前后身份一致才算活着；RoundTrip 真报错才算判死。探测自身的预算到期
// （ctx 已结束）或同代身份被顶替/无法归属时返回 ok=false：既不能证活，也不能判死。
func (p *slotProber) alive(ctx context.Context, gen *slotTransport) (alive, ok bool) {
	if gen == nil || gen.pool == nil || gen.slot == nil || !gen.slot.acquireGenerationLease(gen) {
		return false, false
	}
	defer gen.slot.releaseLease(gen)
	// 没有登记连接身份时，退化为池粒度的活连接信号。
	conn := gen.conn.Load()
	if conn == nil && !gen.pool.ConnAlive() {
		return false, false
	}

	req, err := probeutil.HTTPRequest(ctx, http.MethodHead, p.serverURL, config.EndpointProbe, p.token, p.userAgent)
	if err != nil {
		return false, false
	}

	stats.RecordSlotProbeHead()
	resp, err := gen.pool.RoundTrip(req)
	if err != nil {
		if errors.Is(err, transport.ErrPoolRetired) || errors.Is(err, transport.ErrDialRetired) {
			// 这一代已被换代退役，HEAD 没有发出：不能据此断定连接已死。
			return false, false
		}
		if ctx.Err() != nil {
			// 探测自身预算到期带来的错误不是连接失效的证据。
			return false, false
		}
		return false, true
	}
	_ = resp.Body.Close()
	// 这一代的连接已不可用时，net/http 会在同一张池里再拨一条（ErrNoCachedConn 路径，
	// MaxConnsPerHost=1 挡不住）：身份在探测前后变化就不能把响应归到原连接上。响应
	// 来自身份已变的另一条连接既不能证明原连接活着，也不能证明它已死。
	if gen.conn.Load() != conn {
		return false, false
	}
	return true, true
}

// probe 下载探测载荷并报告响应体吞吐量（不含 TTFB），结论按绝对降级阈值给出。
func (p *slotProber) probe(ctx context.Context, slot *transportSlot) (float64, probeVerdict) {
	probeCtx, cancel := probeutil.WithPayloadTimeout(ctx, 1)
	defer cancel()

	req, err := probeutil.HTTPRequest(probeCtx, http.MethodGet, p.serverURL, config.EndpointProbe, p.token, p.userAgent)
	if err != nil {
		return 0, probeInconclusive
	}

	// 租约覆盖 RoundTrip 与响应体读取；探测期间这一代即使被软退役，也要等探测结束才回收。
	gen := slot.acquireGeneration()
	if gen == nil {
		return 0, probeInconclusive
	}
	defer slot.releaseLease(gen)
	if gen.pool == nil {
		return 0, probeInconclusive
	}
	// 这一代已无连接时不得白拨一条——那会得出关于另一条连接的吞吐结论，连接还会滞留在
	// 无人引用的池里。探测期间身份变了，结论由 probeSlot 丢弃。
	if gen.conn.Load() == nil && !gen.pool.ConnAlive() {
		return 0, probeInconclusive
	}

	// 必须在发起请求之前打点：客户端读循环与 RoundTrip 是并发的，连接上还有别的流时载荷
	// 可能已被缓冲进管道，把基准放在 RoundTrip 之后只会量到微秒级的取块时间。
	ttfbStart := time.Now()
	resp, err := gen.pool.RoundTrip(req)
	if err != nil {
		return 0, probeInconclusive
	}
	defer func() { _ = resp.Body.Close() }()

	switch probeutil.ClassifyResponse(resp) {
	case probeutil.ResponseUnsupported:
		// 200 但不是探测载荷类型（例如回落到 fallback HTML 页面）：端点不存在。
		return 0, probeUnsupported
	case probeutil.ResponseInconclusive:
		return 0, probeInconclusive
	}
	want := resp.ContentLength
	// 首块计时与 RTT 采样仍由槽位探针负责：服务端在拨号源端之前就已提交响应，
	// 因此首块到达前的耗时是纯路径 RTT。越界样本标上与请求不同的来源。
	payload := probeutil.ReadPayload(probeCtx, resp.Body, func(_ int64, at time.Time) {
		d := at.Sub(ttfbStart)
		stats.RecordRTT(d)
		p.slowRTT.log(d, slowRTTSample{
			source:   slowRTTSourceProbe,
			endpoint: config.EndpointProbe,
			slot:     slot,
		})
	})

	if payload.Total < want && probeCtx.Err() == nil {
		// 服务端提前结束这条流（截断/RST）：按已到达字节算出的吞吐不可比，一律记慢。
		return 0, probeSlow
	}
	if !payload.Timed {
		// 超时前一个字节都没到：没有可测的速率。
		return 0, probeSlow
	}

	speed := payload.Goodput(time.Now())
	if speed < float64(config.DegradedThroughputThreshold) {
		return speed, probeSlow
	}
	return speed, probeFast
}
