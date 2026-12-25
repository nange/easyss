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
)

// 自愈参数：测试可通过 Opener 字段把窗口缩到毫秒级；liveness 探测区分"连接已死"与
// "服务端还在解析域名"。
const (
	bootstrapMaxAttempts     = 3
	bootstrapResponseTimeout = 4 * time.Second
	bootstrapLivenessTimeout = 2 * time.Second
	bootstrapSettleTimeout   = 100 * time.Millisecond
)

// Session 是一次已建立的逻辑会话：调用方拿到数据面流和本会话密钥，后续加密读写、整形与
// 中继由调用方完成。连接身份留在会话层内部，调用方只能问它是否即将被排空。
type Session struct {
	Stream transport.Stream
	Keys   *crypto.StreamKeys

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
	sendFault *sendFaultBreaker

	maxAttempts     int
	faultRetries    int
	responseTimeout time.Duration
	livenessTimeout time.Duration
	settleTimeout   time.Duration
}

func NewOpener(tr transport.Transport, masterKey []byte) *Opener {
	return &Opener{
		tr:              tr,
		masterKey:       masterKey,
		sendFault:       newSendFaultBreaker(),
		maxAttempts:     bootstrapMaxAttempts,
		faultRetries:    sendFaultRetries,
		responseTimeout: bootstrapResponseTimeout,
		livenessTimeout: bootstrapLivenessTimeout,
		settleTimeout:   bootstrapSettleTimeout,
	}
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

// zeroRecordProgress 报告 err 是否携带记录层的确定零字节进度证明。缺少该证明的错误
// （例如第三方 WriteRecord 直接返回的错误）按进度未知处理，绝不据此重试。
func zeroRecordProgress(err error) bool {
	var writeErr *crypto.RecordWriteError
	return errors.As(err, &writeErr) && writeErr.ConfirmedZero()
}

// Open 建立一次逻辑会话。只有传输层证明未送达（DeliveryNotSent）的请求才会在任意阶段
// 换新 attempt 重试；写阶段重试还必须由记录层证明本次确定 0 字节写出。bootstrap 记录写成功
// 之后其余失败一律不重放载荷。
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

		if err := bootstrapWriter.WriteRecord(plaintext); err != nil {
			_ = att.Close()
			lastErr = fmt.Errorf("write handshake: %w", err)
			// 调用方已结束：任意阶段的取消/超时都只关闭本流，不治理连接，也不换 attempt 重试。
			if ctx.Err() != nil {
				return nil, lastErr
			}
			// 只有记录层明确报告底层 writer 以 n==0 加错误失败时，才证明本次一个记录字节都
			// 没写出；进度未知、部分写出或 Writer 契约违规都不得当作可安全重试。
			zeroWritten := zeroRecordProgress(err)
			outcome := transport.ClassifyDelivery(err, false)
			switch outcome {
			case transport.DeliveryRejected:
				// 服务端在请求体写完前就明确拒绝（非 200，或 200 但回落网页）：错误里可能同时
				// 带 io.ErrClosedPipe，但这是配置类拒绝，连接可达，既不是路径故障也不该换连接
				// 重试；直接返回，保留给首读/上层分类。
				return nil, lastErr
			case transport.DeliveryNotSent:
				// 传输层在请求进入服务端之前就退役了池/拨号入口：这不是路径故障，不得退役
				// 或判死连接；但只有记录层确认 0 字节写出时才换新流重试，绝不重放部分记录。
				if zeroWritten && attempt < o.maxAttempts {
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
				// 本机发送资源枯竭同样只在确认 0 字节写出时才换连接重试；已部分写出或进度
				// 不可信时不重放，治理已在此前完成。
				if !zeroWritten {
					return nil, lastErr
				}
				faultRetries++
				if faultRetries > o.faultRetries {
					return nil, lastErr
				}
				continue
			}
			// 只有记录层证明本次 0 字节写出且错误带安全重试标记时才换连接重试。底层原始错误
			// 链可能自带 io.ErrClosedPipe；n>0 或进度不可信时它在链中也绝不重试。
			if attempt < o.maxAttempts && zeroWritten && errors.Is(err, io.ErrClosedPipe) && ctx.Err() == nil {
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
			// 不再重试的非中性首写失败同样治理本流所用的连接：软退役让后续新流换连接，
			// 但绝不因此重放可能已部分写出或已送达的 bootstrap 记录。
			if ctx.Err() != nil {
				return nil, lastErr
			}
			log.Debug("[STREAM] bootstrap write failed without a safe retry, retiring the connection",
				"attempt", attempt, "target", req.Target, "err", err)
			if !att.Abort(transport.AbortUnresponsive) {
				settleDeadStream(att, o.settleTimeout)
				o.tr.CloseIdle()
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
			return &Session{Stream: att, Keys: sk, attempt: att}, nil
		}
		lastErr = err
		outcome := transport.ClassifyDelivery(err, connDead)

		// 服务端以 200 返回网页而非隧道流（非 200 已在 AwaitResponse 就绪、留给首读分类）：
		// 换连接与重试都不会改变结论，还会把健康连接判死；直接返回，不治理连接。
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

// 窗口到点时用一次同连接探测区分"连接已死"与"服务端还没答复"。confirmedDead 只有在
// 同连接判活明确给出 alive=false 且 known=true 时才为真：超时、判活无结论或探测预算
// 到期都只是没有证据，调用方只能软退役本代，不能硬关连接。
func (o *Opener) awaitBootstrapResponse(ctx context.Context, att transport.Attempt) (err error, confirmedDead bool) {
	waitCtx, cancel := context.WithTimeout(ctx, o.responseTimeout)
	err = att.AwaitResponse(waitCtx)
	cancel()

	if err == nil {
		// 响应已就绪：成功，或非 200 拒绝（由后续首读给出 HandshakeRejectedError）。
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
