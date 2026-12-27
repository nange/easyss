package failover

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/internal/probeutil"
)

type probeStatus = probeutil.Outcome

const (
	probeOK           = probeutil.OutcomeOK
	probeUnsupported  = probeutil.OutcomeUnsupported
	probeRateLimited  = probeutil.OutcomeRateLimited
	probeInconclusive = probeutil.OutcomeInconclusive
	probeFailed       = probeutil.OutcomeFailed
)

// probeOutcome 是单条传输一次 /v3/probe 的结果：rtt 是 Open→响应头的等待时间，bps 是
// 首个读取块之后载荷的到达速率。失败与端点不支持必须区分，后者不能当成路径劣化。
type probeOutcome struct {
	status probeStatus
	rtt    time.Duration
	bps    float64
}

// probeTransport 用 /v3/probe 的质量测量载荷（H3UpgradeProbeMultiplier）测量一条传输的 TTFB
// 与 goodput（首块不计时，放大载荷降低首块占比）。它走传输层 Open：h2/h3 共用同一路径与
// 同一请求形态，OpenRequest.Probe 标记使探针流量不进入 heavy/degraded、代字节与业务统计，
// 也不在已有活跃代之间触发扩容。
func probeTransport(ctx context.Context, tr transport.Transport, endpoint, token string) probeOutcome {
	return probeTransportMultiplier(ctx, tr, endpoint, token, config.H3UpgradeProbeMultiplier)
}

// probePeriodicTransport 先做一次不采信的基础载荷预热请求，再复用已建立的连接做正式测量，
// 避免把建连/握手和慢启动算进周期探针；正式测量与 trial 确认使用同一个放大载荷。
func probePeriodicTransport(ctx context.Context, tr transport.Transport, endpoint, token string) probeOutcome {
	if out := probeTransportMultiplier(ctx, tr, endpoint, token, config.H3UpgradeProbeWarmupMultiplier); out.status != probeOK {
		return out
	}
	return probeTransport(ctx, tr, endpoint, token)
}

func probeTransportMultiplier(ctx context.Context, tr transport.Transport, endpoint, token string, mult int) probeOutcome {
	if tr == nil || endpoint == "" || token == "" {
		return probeOutcome{status: probeFailed}
	}
	// 预热请求（mult=1）承担建连/握手与首 RTT，不能按载荷倍率缩到 ProbeTimeout；与正式
	// 测量一样至少给 H3UpgradeProbeTimeout，更大载荷再按倍率同比例放大。
	ctx, cancel := context.WithTimeout(ctx, max(probeutil.PayloadTimeout(mult), config.H3UpgradeProbeTimeout))
	defer cancel()

	start := time.Now()
	stream, err := tr.Open(ctx, probeutil.OpenRequest(endpoint, token, mult))
	if err != nil {
		return classifyProbeError(err)
	}
	defer stream.Close() //nolint:errcheck

	if err := stream.AwaitResponse(ctx); err != nil {
		return classifyProbeError(err)
	}
	rtt := time.Since(start)
	if rtt <= 0 {
		rtt = time.Microsecond
	}

	payload := probeutil.ReadPayload(ctx, stream, nil)
	if payload.Err != nil && !errors.Is(payload.Err, io.EOF) {
		return classifyProbeError(payload.Err)
	}
	if !probeutil.PayloadSizeOK(payload.Total) {
		return probeOutcome{status: probeInconclusive}
	}
	bps := payload.Goodput(time.Now())
	if bps <= 0 {
		return probeOutcome{status: probeInconclusive}
	}
	return probeOutcome{status: probeOK, rtt: rtt, bps: bps}
}

func classifyProbeError(err error) probeOutcome {
	return probeOutcome{status: probeutil.ClassifyError(err)}
}
