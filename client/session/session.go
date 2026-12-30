package session

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/nange/easyss/v3/crypto"
	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/protocol"
	"github.com/nange/easyss/v3/shaper"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/tunnel"
)

// 自愈参数：测试可通过 Opener 字段把窗口缩到毫秒级；liveness 探测区分"连接已死"与
// "服务端还在解析域名"。
const (
	bootstrapMaxAttempts     = 3
	bootstrapResponseTimeout = 4 * time.Second
	bootstrapLivenessTimeout = 2 * time.Second
	bootstrapWriteTimeout    = 16 * time.Second // 覆盖 15s 最大拨号超时，避免把慢建连误判为满载
	bootstrapSettleTimeout   = 100 * time.Millisecond
)

// Session 是一次已建立的逻辑会话：加密记录、整形和中继所需的关闭能力都收在 Stream 内。
type Session struct {
	Stream *tunnel.ClientStream

	attempt transport.Attempt
}

// Draining 报告承载本会话的槽位是否即将被驱逐，供中继提前排空空闲流。
func (s *Session) Draining() bool {
	return s.attempt.Draining()
}

// Opener 建立逻辑会话：生成 salt、构造并冲刷 bootstrap 记录、按送达结论重试或治理连接。
// 发送资源瞬断的退避跨会话共享，与协议无关。
type Opener struct {
	tr        transport.Transport
	masterKey []byte
	shaperCfg shaper.Config
	sendFault *sendFaultBreaker

	maxAttempts     int
	faultRetries    int
	writeTimeout    time.Duration
	responseTimeout time.Duration
	livenessTimeout time.Duration
	settleTimeout   time.Duration
}

func NewOpener(tr transport.Transport, masterKey []byte, shaperCfg shaper.Config) *Opener {
	return &Opener{
		tr:              tr,
		masterKey:       masterKey,
		shaperCfg:       shaperCfg,
		sendFault:       newSendFaultBreaker(),
		maxAttempts:     bootstrapMaxAttempts,
		faultRetries:    sendFaultRetries,
		writeTimeout:    bootstrapWriteTimeout,
		responseTimeout: bootstrapResponseTimeout,
		livenessTimeout: bootstrapLivenessTimeout,
		settleTimeout:   bootstrapSettleTimeout,
	}
}

func (o *Opener) TransportStats() transport.TransportStats {
	return o.tr.Stats()
}

func (o *Opener) ServerAddr() string {
	if d, ok := o.tr.(transport.ServerAddrDescriber); ok {
		return d.ServerAddr()
	}
	return ""
}

// 手工拼装不经过整形器的预冲刷边界，必须自己校验额外帧的线上总长，保证明文能被 WriteRecord 接受。
func buildBootstrapPlaintext(req Request) ([]byte, error) {
	hsFrame := protocol.NewFrameHANDSHAKE(protocol.Handshake{
		Version: protocol.Version3,
		Proto:   req.Proto,
		Method:  req.Method,
		Target:  req.Target,
	})
	frames := append([]protocol.Frame{hsFrame}, req.Frames...)

	// 先校验填充之前的长度：额外帧放不进一条记录时填充退避也救不回来。
	if size := encodedLen(frames); size > protocol.MaxWriteRecordPlaintext {
		return nil, fmt.Errorf("bootstrap record plaintext %d exceeds max %d bytes (target %q, %d extra frames)",
			size, protocol.MaxWriteRecordPlaintext, req.Target, len(req.Frames))
	}

	// 随机填充掩盖目标主机名长度：否则首条记录的密文长度会直接与 len(target) 相关。
	if padFrame, ok := shaper.BuildPaddingFrame(encodedLen(frames), protocol.MaxWriteRecordPlaintext); ok {
		frames = append(frames, padFrame)
	}

	return protocol.EncodeFrames(frames), nil
}

func encodedLen(frames []protocol.Frame) int {
	total := 0
	for _, f := range frames {
		total += f.EncodedLen()
	}
	return total
}

// BootstrapMaxPayload 返回能合并进引导记录的最大首个载荷：明文上限减去 target 与帧头
// 9 字节（3+3+3）。
func BootstrapMaxPayload(target string) int {
	return protocol.MaxWriteRecordPlaintext - len(target) - 9
}

func isInteractivePort(target string) bool {
	_, port, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	switch port {
	case "22", "80", "443", "8080", "8443":
		return true
	}
	return false
}

// Open 建立一次逻辑会话。只有传输层证明未送达（DeliveryNotSent）的请求才会在任意阶段
// 换新 attempt 重试；bootstrap 记录写成功之后其余失败一律不重放载荷。
func (o *Opener) Open(ctx context.Context, req Request) (*Session, error) {
	plaintext, err := buildBootstrapPlaintext(req)
	if err != nil {
		return nil, err
	}
	endpoint := req.Endpoint()

	var lastErr error
	faultRetries := 0
	for attempt := 1; attempt <= o.maxAttempts; attempt++ {
		// 本地首记录是否已写成功：写成功后只有传输层证明未送达（DeliveryNotSent）才能换新 attempt。
		bootstrapWritten := false
		// 上一次撞上的是本机发送资源枯竭：先等熔断窗结束再拨。同一次抖动里几十条流各自立刻
		// 重拨，只会把系统恢复前的这段时间全部换成新 socket。
		if err := o.sendFault.wait(ctx); err != nil {
			return nil, err
		}
		salt, err := crypto.GenerateSalt()
		if err != nil {
			return nil, fmt.Errorf("generate salt: %w", err)
		}
		saltB64 := base64.RawURLEncoding.EncodeToString(salt)

		att, err := o.tr.Open(ctx, transport.OpenRequest{
			Endpoint:     endpoint,
			Salt:         saltB64,
			HighPriority: isInteractivePort(req.Target),
			Target:       req.Target,
		})
		if err != nil {
			return nil, fmt.Errorf("transport open: %w", err)
		}

		sk, err := crypto.NewStreamKeys(o.masterKey, salt, endpoint)
		if err != nil {
			_ = att.Close()
			return nil, fmt.Errorf("stream keys: %w", err)
		}

		bootstrapWriter, err := sk.BootstrapWriter(att)
		if err != nil {
			_ = att.Close()
			return nil, fmt.Errorf("bootstrap writer: %w", err)
		}

		if err := o.writeBootstrap(ctx, bootstrapWriter, plaintext, att); err != nil {
			_ = att.Close()
			lastErr = fmt.Errorf("write handshake: %w", err)
			// 调用方已结束：任意阶段的取消/超时都只关闭本流，不治理连接，也不换 attempt 重试。
			if ctx.Err() != nil {
				return nil, lastErr
			}
			outcome := transport.ClassifyDelivery(err, false)
			switch outcome {
			case transport.DeliveryRejected:
				// 服务端在请求体写完前就明确拒绝（非 200，或 200 但回落网页）：错误里可能同时
				// 带 io.ErrClosedPipe，但这是配置类拒绝，连接可达，既不是路径故障也不该换连接
				// 重试；直接返回，保留给首读/上层分类。
				return nil, lastErr
			case transport.DeliveryNotSent:
				// 传输层在请求进入服务端之前就退役了池/拨号入口：写失败由这次退役造成，请求
				// 没有被送达，可以直接换新流重试；这不是路径故障，不得退役或判死连接。
				if attempt < o.maxAttempts {
					log.Debug("[STREAM] bootstrap write failed because the pool was retired, retrying on a new connection",
						"attempt", attempt, "target", req.Target, "err", err)
					continue
				}
				return nil, lastErr
			}
			// 写失败没有同连接判活结论，其余情况都是 DeliverySentUnknown；记录尚未写成功，
			// 下面沿用既有本机发送错误的重试策略，只软退役本代，不硬关仍承载其他在飞流的旧连接。

			// 本机发不出去（10055/ENOBUFS）只是流级写失败，不是连接已死的证据：只退役本流
			// 所在的连接代让重试换新连接，旧连接上其他在飞流继续；整池 CloseIdle 会把同一
			// 次抖动里其他还活着的空闲槽位一起换掉，而每次重拨都要再造一个 UDP socket。
			if IsLocalSendResourceError(err) {
				if ctx.Err() != nil {
					return nil, lastErr
				}
				// 没有实际治理到连接时只能退回全局回收，否则这次重拨会拿回同一条死连接。
				if !att.Abort(transport.AbortUnresponsive) {
					settleDeadStream(att, o.settleTimeout)
					o.tr.CloseIdle()
				}
				if ctx.Err() != nil {
					return nil, lastErr
				}
				if o.sendFault.arm() {
					log.Warn("[STREAM] local send buffer exhausted, holding new opens",
						"target", req.Target, "err", err)
				}
				faultRetries++
				if faultRetries > o.faultRetries {
					return nil, lastErr
				}
				continue
			}
			// 管道被关闭说明连接在写入阶段就坏了，只有这一种写入错误值得换连接重试。上层已取消
			// 时同样不重试：取消不是判死，也不该顺手丢弃连接池。
			if attempt < o.maxAttempts && errors.Is(err, io.ErrClosedPipe) && ctx.Err() == nil {
				log.Debug("[STREAM] bootstrap write failed, retrying on a new connection",
					"attempt", attempt, "target", req.Target, "err", err)
				// 写失败不能断言连接坏了（也可能是流级 RST）：优先只退役本流所在的连接代，
				// 让重试落到新连接，旧连接上其他在飞流不受影响。没有治理到连接时才在 RoundTrip
				// 收敛后靠全局回收丢掉这条旧连接，否则重试会再拿到它。
				if !att.Abort(transport.AbortUnresponsive) {
					settleDeadStream(att, o.settleTimeout)
					o.tr.CloseIdle()
				}
				continue
			}
			return nil, lastErr
		}
		bootstrapWriter.Flush()
		bootstrapWritten = true
		// 写成功说明本机又能发了：复位退避并放行还在等窗口的流。
		o.sendFault.clear()

		// 服务端在拨号源站之前就应答，传输层据此记录纯 client<->server 路径的 RTT。
		att.MarkBootstrapSent()

		err, connDead := o.awaitBootstrapResponse(ctx, att)
		if err == nil {
			if attempt > 1 {
				log.Info("[STREAM] bootstrap recovered on a new connection",
					"target", req.Target, "attempts", attempt)
			}
			shaperCfg := o.shaperCfg
			if req.BatchWindowMS > 0 {
				shaperCfg.BatchWindowMS = req.BatchWindowMS
			}
			stream, err := tunnel.NewClient(att, sk, tunnel.Config{
				Method: req.Method,
				Proto:  req.Proto,
				Shaper: shaperCfg,
			})
			if err != nil {
				_ = att.Close()
				return nil, fmt.Errorf("tunnel client: %w", err)
			}
			return &Session{Stream: stream, attempt: att}, nil
		}
		lastErr = err
		outcome := transport.ClassifyDelivery(err, connDead)

		// 服务端以 200 返回网页而非隧道流（非 408 的非 200 已在 AwaitResponse 就绪、
		// 留给首读分类；408 已在传输层封存当前代）：重试不会改变结论，直接返回。
		if outcome == transport.DeliveryRejected {
			_ = att.Close()
			return nil, err
		}

		// 上层取消：只关闭本流，不得失效连接——取消不是判死，这条连接可能健康且被同槽位
		// 的其他在飞流共享。
		if ctx.Err() != nil {
			_ = att.Close()
			return nil, ctx.Err()
		}

		// 传输层在请求进入服务端之前就退役了连接池/拨号入口：请求没有送达，可以换新流
		// 重试；这不是路径故障，failover 已被告知忽略，池的退役流程也已换好新一代。
		if outcome == transport.DeliveryNotSent {
			_ = att.Close()
			if attempt < o.maxAttempts {
				log.Debug("[STREAM] bootstrap was not delivered, retrying on a new connection",
					"attempt", attempt, "target", req.Target, "err", lastErr)
				continue
			}
			return nil, lastErr
		}

		// bootstrap 记录已写成功，请求可能已被服务端接收并处理（首个用户载荷与握手合并
		// 在同一条记录里）。其余失败一律只结束本流，不自动重放载荷；连接仍按送达结论
		// 治理：确证死才硬关，其余软退役让后续新流换连接，不关闭仍承载其他在飞流的旧连接。
		disposition := transport.AbortUnresponsive
		if outcome == transport.DeliveryConfirmedDead {
			disposition = transport.AbortDead
		}
		handled := att.Abort(disposition)
		_ = att.Close()
		// 返回 false 表示没有实际治理连接：按 Attempt.Abort 契约等 RoundTrip 收敛后全局
		// CloseIdle，否则可疑连接会被后续流复用。
		if !handled {
			settleDeadStream(att, o.settleTimeout)
			o.tr.CloseIdle()
		}
		if bootstrapWritten && attempt < o.maxAttempts {
			log.Debug("[STREAM] bootstrap failed after its record was written, not retrying to avoid replay",
				"attempt", attempt, "target", req.Target, "err", lastErr)
		}
		return nil, lastErr
	}

	return nil, lastErr
}

// writeBootstrap 限住首记录的同步写入：H3 建流额度耗尽时 http3.RoundTrip 会先卡在
// OpenStreamSync、尚未读取请求体，调用方会停在 io.Pipe 写而不是进入 AwaitResponse 超时。
// 超时只关闭本流，不治理连接，避免把满载但健康的连接代误退役。
func (o *Opener) writeBootstrap(ctx context.Context, w *crypto.RecordWriter, plaintext []byte, att transport.Attempt) error {
	timeout := o.writeTimeout
	if timeout <= 0 {
		timeout = bootstrapWriteTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	done := make(chan error, 1)
	go func() { done <- w.WriteRecord(plaintext) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		// 已经返回的写错误优先于取消，保留上层对本地发送失败/管道关闭的分类；
		// 写仍阻塞时才关闭流解阻，短暂等待后返回取消。
		select {
		case err := <-done:
			return err
		case <-time.After(100 * time.Millisecond):
			_ = att.Close()
			return ctx.Err()
		}
	case <-timer.C:
		_ = att.Close()
		return fmt.Errorf("bootstrap write timeout after %v: %w", timeout, context.DeadlineExceeded)
	}
}

// 窗口到点时用一次同连接探测区分"连接已死"与"服务端还没答复"。confirmedDead 只有在
// 同连接判活明确给出 alive=false 且 known=true 时才为真：超时、判活无结论或探测预算
// 到期都只是没有证据，调用方只能软退役本代，不能硬关连接。
func (o *Opener) awaitBootstrapResponse(ctx context.Context, att transport.Attempt) (err error, confirmedDead bool) {
	waitCtx, cancel := context.WithTimeout(ctx, o.responseTimeout)
	err = att.AwaitResponse(waitCtx)
	cancel()

	if err == nil {
		// 响应已就绪：成功，或非 408 的非 200 拒绝（由后续首读给出 HandshakeRejectedError）。
		return nil, false
	}
	if ctx.Err() != nil {
		return ctx.Err(), false
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		return err, false
	}

	// 先问这条连接还能不能往返：服务端在解析目标域名之后才提交响应头，迟到不等于已死。
	liveCtx, cancelLive := context.WithTimeout(ctx, o.livenessTimeout)
	alive, known := att.ConnAlive(liveCtx)
	cancelLive()
	if known && alive {
		log.Debug("[STREAM] bootstrap response late but connection is alive, keep waiting",
			"response_timeout", o.responseTimeout)
		return nil, false
	}
	return err, known && !alive
}

// 等已关闭的流的 RoundTrip 收敛：没有实际治理到连接时，只有这时 CloseIdle 才能丢掉
// 这条旧连接。
func settleDeadStream(att transport.Attempt, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_ = att.AwaitResponse(ctx)
}
