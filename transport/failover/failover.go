package failover

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport"
)

// Mode 是出站协议选择：auto 先走 h2，h2 传输层失败才启用 h3 救援；h2/h3 为严格单协议。
type Mode string

const (
	ModeAuto Mode = "auto"
	ModeH2   Mode = "h2"
	ModeH3   Mode = "h3"
)

type Config struct {
	Mode Mode
	// Primary 是 h2 传输，除 h3 严格模式外总是存在。
	Primary transport.Transport
	// BuildSecondary 惰性创建 h3 传输：auto 的常规路径不占 UDP socket，严格 h3 模式第一次
	// Open 时才建。
	BuildSecondary func() (transport.Transport, error)
	// ProbeEndpoint/ProbeToken 用于 h2 恢复探测（HEAD 走 /v3/probe）；token 为空时放弃恢复，
	// h2 保持判死直到进程重启。
	ProbeEndpoint string
	ProbeToken    string
	// RescueTimeout 是等待首个响应头的上限：QUIC 握手失败是同步错误，用它与"服务端慢"区分开。
	RescueTimeout time.Duration
}

// Transport 组合两条传输，并把 auto 的降级/恢复状态机放在唯一一处。
type Transport struct {
	cfg Config

	mu           sync.Mutex
	secondary    transport.Transport
	secondaryErr error

	h2Down        atomic.Bool
	h3Unsupported atomic.Bool
	recovering    atomic.Bool
	warnedH3      atomic.Bool
}

func New(cfg Config) *Transport {
	return &Transport{cfg: cfg}
}

func (t *Transport) Open(ctx context.Context, req transport.OpenRequest) (transport.Stream, error) {
	switch t.cfg.Mode {
	case ModeH3:
		return t.openSecondary(ctx, req)
	case ModeH2:
		return t.cfg.Primary.Open(ctx, req)
	}

	// auto：h2 已判死时直接走救援路径，不再让每个请求白等一次 h2 超时。
	if t.h2Down.Load() {
		stream, err := t.openSecondary(ctx, req)
		if err != nil {
			return nil, err
		}
		return stream, nil
	}

	stream, err := t.cfg.Primary.Open(ctx, req)
	if err != nil {
		// 开流阶段的错误同样是传输层失败（拨号失败、传输已关闭），与响应超时同等对待。
		if ctx.Err() != nil {
			return nil, err
		}
		t.markH2Down(err)
		if rescued, rescueErr := t.openSecondary(ctx, req); rescueErr == nil {
			stats.RecordH3RescueOK()
			log.Info("[TRANSPORT] h2 blocked, rescued via h3", "reason", err.Error())
			return rescued, nil
		}
		return nil, err
	}
	waitErr := t.await(ctx, stream)
	if waitErr == nil {
		return stream, nil
	}
	if ctx.Err() != nil {
		_ = stream.Close()
		return nil, ctx.Err()
	}
	// 服务端明确拒绝（口令/端点错）是配置问题：切协议只会把诊断信息弄丢。
	if transport.IsHandshakeRejected(waitErr) || transport.IsServerAnsweredWithPage(waitErr) {
		_ = stream.Close()
		return nil, waitErr
	}
	_ = stream.Close()
	t.markH2Down(waitErr)

	rescued, rescueErr := t.openSecondary(ctx, req)
	if rescueErr != nil {
		return nil, waitErr
	}
	stats.RecordH3RescueOK()
	log.Info("[TRANSPORT] h2 blocked, rescued via h3", "reason", waitErr.Error())
	return rescued, nil
}

func (t *Transport) openSecondary(ctx context.Context, req transport.OpenRequest) (transport.Stream, error) {
	if t.h3Unsupported.Load() {
		return nil, errH3Unavailable
	}
	secondary, err := t.secondaryTransport()
	if err != nil {
		t.markH3Unsupported(err)
		return nil, err
	}
	stats.RecordH3Rescue()
	stream, err := secondary.Open(ctx, req)
	if err != nil {
		if ctx.Err() == nil {
			t.markH3Unsupported(err)
		}
		return nil, err
	}
	if waitErr := t.await(ctx, stream); waitErr != nil {
		_ = stream.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if transport.IsHandshakeRejected(waitErr) || transport.IsServerAnsweredWithPage(waitErr) {
			return nil, waitErr
		}
		t.markH3Unsupported(waitErr)
		return nil, waitErr
	}
	if t.cfg.Mode == ModeH3 && t.warnedH3.CompareAndSwap(false, true) {
		log.Warn("[TRANSPORT] h3 is an experimental transport: it has no h2 fallback in this mode")
	}
	return stream, nil
}

func (t *Transport) secondaryTransport() (transport.Transport, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.secondary != nil {
		return t.secondary, nil
	}
	if t.secondaryErr != nil {
		return nil, t.secondaryErr
	}
	if t.cfg.BuildSecondary == nil {
		t.secondaryErr = errH3Unavailable
		return nil, t.secondaryErr
	}
	secondary, err := t.cfg.BuildSecondary()
	if err != nil {
		t.secondaryErr = err
		return nil, err
	}
	t.secondary = secondary
	return secondary, nil
}

// await 等首个响应头：QUIC 握手失败会在这里立刻返回，因此 auto 的判定延迟约等于
// min(握手超时, RescueTimeout)。
func (t *Transport) await(ctx context.Context, stream transport.Stream) error {
	awaiter, ok := stream.(transport.ResponseAwaiter)
	if !ok {
		return nil
	}
	timeout := t.cfg.RescueTimeout
	if timeout <= 0 {
		timeout = config.HTTP3RescueTimeout
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return awaiter.AwaitResponse(waitCtx)
}

func (t *Transport) markH2Down(cause error) {
	if !t.h2Down.CompareAndSwap(false, true) {
		return
	}
	stats.RecordH2Down()
	log.Warn("[TRANSPORT] h2 transport failed, falling back to h3", "err", cause.Error())
	t.startRecovery()
}

func (t *Transport) markH3Unsupported(cause error) {
	if !t.h3Unsupported.CompareAndSwap(false, true) {
		return
	}
	stats.RecordH3Unsupported()
	log.Warn("[TRANSPORT] h3 transport unavailable on this server, not retrying", "err", cause.Error())
}

// startRecovery 在 h2 判死期间按退避序列探测它是否恢复；序列用完后停在最后一项。
func (t *Transport) startRecovery() {
	if t.cfg.ProbeToken == "" || t.cfg.ProbeEndpoint == "" {
		// 没有探测令牌就只能等进程重启：盲试会让每个请求都多付一次握手超时。
		return
	}
	if !t.recovering.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer t.recovering.Store(false)
		for i := 0; t.h2Down.Load(); i++ {
			delay := config.H3ProbeBackoff[len(config.H3ProbeBackoff)-1]
			if i < len(config.H3ProbeBackoff) {
				delay = config.H3ProbeBackoff[i]
			}
			time.Sleep(delay)
			if !t.h2Down.Load() {
				return
			}
			if t.probePrimary() {
				t.h2Down.Store(false)
				stats.RecordH2Recovered()
				log.Info("[TRANSPORT] h2 transport recovered, switching back")
				return
			}
		}
	}()
}

func (t *Transport) probePrimary() bool {
	ctx, cancel := context.WithTimeout(context.Background(), config.HTTP3RescueTimeout)
	defer cancel()
	stream, err := t.cfg.Primary.Open(ctx, transport.OpenRequest{
		Endpoint: t.cfg.ProbeEndpoint,
		Salt:     t.cfg.ProbeToken,
	})
	if err != nil {
		return false
	}
	defer stream.Close() //nolint:errcheck
	return t.await(ctx, stream) == nil
}

func (t *Transport) CloseIdle() {
	t.cfg.Primary.CloseIdle()
	if secondary := t.loadSecondary(); secondary != nil {
		secondary.CloseIdle()
	}
}

func (t *Transport) Close() error {
	err := t.cfg.Primary.Close()
	if secondary := t.loadSecondary(); secondary != nil {
		if cerr := secondary.Close(); err == nil {
			err = cerr
		}
	}
	return err
}

func (t *Transport) loadSecondary() transport.Transport {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.secondary
}

func (t *Transport) Stats() transport.TransportStats {
	ts := t.cfg.Primary.Stats()
	secondary := t.loadSecondary()
	if secondary == nil {
		if t.cfg.Mode == ModeH3 {
			ts.H3State = "off"
		}
		return ts
	}
	h3 := secondary.Stats()
	ts.H3Conns = h3.Conns
	ts.H3ActiveStreams = h3.ActiveStreams
	switch {
	case t.h3Unsupported.Load():
		ts.H3State = "unsupported"
	case t.h2Down.Load():
		ts.H3State = "down"
	default:
		ts.H3State = "up"
	}
	return ts
}
