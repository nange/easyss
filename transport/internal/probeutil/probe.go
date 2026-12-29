package probeutil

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

// PayloadTimeout 返回带载荷倍率的单次探测超时：载荷越大，允许的传输时间同比例放大。
func PayloadTimeout(multiplier int) time.Duration {
	multiplier = min(max(multiplier, 1), config.ProbeMaxMultiplier)
	return config.ProbeTimeout * time.Duration(multiplier)
}

// WithPayloadTimeout 给一次完整探针请求套上按载荷倍率放大的超时预算。
func WithPayloadTimeout(ctx context.Context, multiplier int) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, PayloadTimeout(multiplier))
}

// EndpointWithMultiplier 保留已有查询参数并附加服务端识别的载荷倍率。
func EndpointWithMultiplier(endpoint string, multiplier int) string {
	sep := "?"
	if strings.Contains(endpoint, "?") {
		sep = "&"
	}
	return endpoint + sep + config.ProbeMultiplierQueryParam + "=" + strconv.Itoa(multiplier)
}

// HTTPRequest 构造槽位探针的 HTTP 请求，集中维护认证头、缓存与 UA 约定。
func HTTPRequest(ctx context.Context, method, serverURL, endpoint, token, userAgent string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, serverURL+endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(config.HeaderXES, token)
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("User-Agent", userAgent)
	return req, nil
}

// OpenRequest 构造 failover 质量探针的流请求；Probe 标记让它不进入业务统计与调度计数。
func OpenRequest(endpoint, token string, multiplier int) transport.OpenRequest {
	return transport.OpenRequest{
		Endpoint:     EndpointWithMultiplier(endpoint, multiplier),
		Salt:         token,
		HighPriority: true,
		Probe:        true,
		Target:       "probe",
	}
}

// Outcome 是质量探针的错误/结果分类；槽位探针也据此区分不支持、限流与不确定。
type Outcome int

const (
	OutcomeOK Outcome = iota
	OutcomeUnsupported
	OutcomeRateLimited
	OutcomeInconclusive
	OutcomeFailed
)

// ClassifyError 映射质量探针失败为统一分类：端点不存在、限流与不确定都不能计作路径劣化。
func ClassifyError(err error) Outcome {
	switch {
	case err == nil:
		return OutcomeOK
	case transport.IsServerAnsweredWithPage(err), transport.IsProbeContentTypeMismatch(err):
		return OutcomeUnsupported
	case errors.Is(err, transport.ErrPoolRetired), errors.Is(err, transport.ErrDialRetired):
		// 连接池换代拒绝未发出的请求，不是路径质量信号。
		return OutcomeInconclusive
	case errors.Is(err, context.Canceled):
		return OutcomeInconclusive
	case transport.IsHandshakeRejected(err):
		if rejected, ok := errors.AsType[*transport.HandshakeRejectedError](err); ok {
			switch rejected.StatusCode {
			case http.StatusNotFound, http.StatusMethodNotAllowed:
				return OutcomeUnsupported
			case http.StatusTooManyRequests:
				return OutcomeRateLimited
			}
		}
		return OutcomeFailed
	default:
		return OutcomeFailed
	}
}

// ResponseClass 是探测载荷响应的校验结论。
type ResponseClass int

const (
	ResponseOK ResponseClass = iota
	ResponseUnsupported
	ResponseInconclusive
)

// ClassifyResponse 校验状态码、载荷类型与 Content-Length 护栏。404/405 说明探针端点不可用；
// 其他非 200、长度不可知或越界只说明这次拿不到可测载荷，不足以断定端点不存在。
func ClassifyResponse(resp *http.Response) ResponseClass {
	if resp == nil {
		return ResponseInconclusive
	}
	switch resp.StatusCode {
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return ResponseUnsupported
	case http.StatusOK:
	default:
		return ResponseInconclusive
	}
	if !IsPayloadContentType(resp.Header.Get("Content-Type")) {
		return ResponseUnsupported
	}
	if resp.ContentLength < MinBodySize || resp.ContentLength > MaxBodySize {
		return ResponseInconclusive
	}
	return ResponseOK
}

// PayloadSizeOK 报告完整读到的载荷长度是否落在可测范围。
func PayloadSizeOK(total int64) bool {
	return total >= MinBodySize && total <= MaxBodySize
}

// PayloadRead 是一次载荷读取的测量结果；FirstAt 是首块到达后的计时起点（不含首块）。
type PayloadRead struct {
	Total   int64
	First   int64
	FirstAt time.Time
	Timed   bool
	Err     error
}

// ReadPayload 以统一块大小读完探测载荷并在首块到达时回调。它不解释错误：读取错误与超时
// 交给调用方按各自语义归类；ctx 在读取之间到期时也作为 Err 返回，避免无界继续读。
func ReadPayload(ctx context.Context, r io.Reader, onFirst func(first int64, at time.Time)) PayloadRead {
	buf := make([]byte, 32*1024)
	var out PayloadRead
	for {
		n, err := r.Read(buf)
		if n > 0 {
			out.Total += int64(n)
			if !out.Timed {
				out.Timed = true
				out.First = int64(n)
				out.FirstAt = time.Now()
				if onFirst != nil {
					onFirst(out.First, out.FirstAt)
				}
			}
		}
		if err != nil {
			out.Err = err
			return out
		}
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				out.Err = err
				return out
			}
		}
	}
}

// Goodput 只用首块之后到达的字节折算速率；没有可计时窗口时返回 0。
func (p PayloadRead) Goodput(now time.Time) float64 {
	if !p.Timed {
		return 0
	}
	return Goodput(p.Total, p.First, now.Sub(p.FirstAt))
}
