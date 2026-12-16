package failover

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

type probeStatus int

const (
	probeOK probeStatus = iota
	probeUnsupported
	probeRateLimited
	probeInconclusive
	probeFailed
)

// probeOutcome 是单条传输一次 /v3/probe 的结果：rtt 是 Open→响应头的等待时间，bps 是
// 首个读取块之后载荷的到达速率。失败与端点不支持必须区分，后者不能当成路径劣化。
type probeOutcome struct {
	status probeStatus
	rtt    time.Duration
	bps    float64
}

// probeTransport 用 /v3/probe 的放大载荷（H3UpgradeProbeMultiplier）测量一条传输的 TTFB
// 与 goodput（首块不计时，放大载荷降低首块占比）。它走传输层 Open 而不是 slotProber：h2/h3
// 共用同一路径与同一请求形态，OpenRequest.Probe 标记使探针流量不进入槽位统计。
func probeTransport(ctx context.Context, tr transport.Transport, endpoint, token string) probeOutcome {
	return probeTransportMultiplier(ctx, tr, endpoint, token, config.H3UpgradeProbeMultiplier)
}

// probePeriodicTransport 先做一次不采信的预热请求，再复用已建立的连接测量，避免把建连/握手和
// 慢启动算进周期探针；周期探针只用基础载荷以限制常驻流量。
func probePeriodicTransport(ctx context.Context, tr transport.Transport, endpoint, token string) probeOutcome {
	mult := config.H3UpgradeProbePeriodicMultiplier
	if out := probeTransportMultiplier(ctx, tr, endpoint, token, mult); out.status != probeOK {
		return out
	}
	return probeTransportMultiplier(ctx, tr, endpoint, token, mult)
}

func probeTransportMultiplier(ctx context.Context, tr transport.Transport, endpoint, token string, mult int) probeOutcome {
	if tr == nil || endpoint == "" || token == "" {
		return probeOutcome{status: probeFailed}
	}
	ctx, cancel := context.WithTimeout(ctx, config.H3UpgradeProbeTimeout)
	defer cancel()

	start := time.Now()
	stream, err := tr.Open(ctx, transport.OpenRequest{
		Endpoint:     probeEndpointWithMultiplier(endpoint, mult),
		Salt:         token,
		HighPriority: true,
		Probe:        true,
		Target:       "probe",
	})
	if err != nil {
		return classifyProbeError(err)
	}
	defer stream.Close() //nolint:errcheck

	if awaiter, ok := stream.(transport.ResponseAwaiter); ok {
		if err := awaiter.AwaitResponse(ctx); err != nil {
			return classifyProbeError(err)
		}
	}
	rtt := time.Since(start)
	if rtt <= 0 {
		rtt = time.Microsecond
	}

	buf := make([]byte, 32*1024)
	var total, first int64
	var bodyStart time.Time
	for {
		n, readErr := stream.Read(buf)
		if n > 0 {
			if first == 0 {
				first = int64(n)
				bodyStart = time.Now()
			}
			total += int64(n)
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return classifyProbeError(readErr)
		}
		if ctx.Err() != nil {
			return classifyProbeError(ctx.Err())
		}
	}
	if total < config.H3UpgradeProbeMinBody || total > config.H3UpgradeProbeMaxBody {
		return probeOutcome{status: probeInconclusive}
	}
	bps := probeBodyGoodput(total, first, time.Since(bodyStart))
	if bps <= 0 {
		return probeOutcome{status: probeInconclusive}
	}
	return probeOutcome{status: probeOK, rtt: rtt, bps: bps}
}

func classifyProbeError(err error) probeOutcome {
	switch {
	case err == nil:
		return probeOutcome{status: probeOK}
	case transport.IsServerAnsweredWithPage(err), transport.IsProbeContentTypeMismatch(err):
		return probeOutcome{status: probeUnsupported}
	case errors.Is(err, context.Canceled):
		return probeOutcome{status: probeInconclusive}
	case transport.IsHandshakeRejected(err):
		var rejected *transport.HandshakeRejectedError
		if errors.As(err, &rejected) && rejected.StatusCode == http.StatusTooManyRequests {
			return probeOutcome{status: probeRateLimited}
		}
		return probeOutcome{status: probeFailed}
	default:
		return probeOutcome{status: probeFailed}
	}
}

// probeEndpointWithMultiplier 保留已有查询参数并附加探针的载荷倍率。
func probeEndpointWithMultiplier(endpoint string, mult int) string {
	sep := "?"
	if strings.Contains(endpoint, "?") {
		sep = "&"
	}
	return endpoint + sep + config.ProbeMultiplierQueryParam + "=" + strconv.Itoa(mult)
}

const maxProbeGoodput = 1 << 30

// probeBodyGoodput 与 connpool 的 probeSpeed 同口径：首块在计时起点前已到达，只按后续
// 字节折算速率；载荷被一次读完时退回总量估计。
func probeBodyGoodput(total, first int64, elapsed time.Duration) float64 {
	if total <= 0 {
		return 0
	}
	if elapsed <= 0 {
		return float64(maxProbeGoodput)
	}
	measured := total - first
	if measured <= 0 {
		measured = total
	}
	return min(float64(measured)/elapsed.Seconds(), float64(maxProbeGoodput))
}
