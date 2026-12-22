package proxy

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/crypto"
	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/protocol"
	"github.com/nange/easyss/v3/relay"
	"github.com/nange/easyss/v3/shaper"
	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/util/bytespool"
	"github.com/nange/easyss/v3/util/netbuf"
)

var ErrStreamIdleTimeout = errors.New("stream idle timeout")

var ErrStreamReset = errors.New("stream reset by peer")

// 服务端以非加密载荷应答引导（通常是 fallback 页），多半是 master key 不匹配。
var ErrServerRejectedHandshake = errors.New("handshake rejected by server")

var errLocalConnClosed = errors.New("local connection closed")

// 没有 Close：transport 由 client.Client 持有并拆除，单条流/交换的资源由各自所有者释放。
type StreamHandler struct {
	transport         transport.Transport
	masterKey         []byte
	shaperCfg         shaper.Config
	streamIdleTimeout time.Duration
	// drainIdle 限制一条流在即将被驱逐的 slot 上可保持空闲的时长，0 用默认值。
	drainIdle time.Duration
	// rejector 把配置类握手失败折叠成限频日志，并在首次失败/恢复时通知观察者。
	rejector handshakeRejector
	// sendFault 让本机发送资源瞬断的流共用一次退避。跨 h2/h3 共享是有意的：资源枯竭与协议
	// 无关，h2 的新拨也该让路。nil 表示不启用（测试里裸构造的 handler）。
	sendFault *sendFaultBreaker
}

func NewStreamHandler(tr transport.Transport, masterKey []byte, shaperCfg shaper.Config, timeouts config.Timeouts) *StreamHandler {
	return &StreamHandler{
		transport:         tr,
		masterKey:         masterKey,
		shaperCfg:         shaperCfg,
		streamIdleTimeout: timeouts.Normalize().StreamIdle,
		sendFault:         newSendFaultBreaker(),
	}
}

func (h *StreamHandler) Transport() transport.Transport {
	return h.transport
}

// streamRequest 是一条流的不可变请求。endpoint 由 proto 唯一派生（见 newStreamRequest），
// 调用方无法传入不匹配的组合；frames 是合并进引导记录的首批帧（TCP 首批数据 /
// ICMP echo / UDP 首个数据报）。
type streamRequest struct {
	endpoint      string
	proto         protocol.Proto
	target        string
	method        protocol.Method
	frames        []protocol.Frame
	batchWindowMS int
}

func tcpStreamRequest(target string, method protocol.Method) streamRequest {
	return newStreamRequest(protocol.ProtoTCP, target, method)
}

func udpStreamRequest(target string, method protocol.Method) streamRequest {
	return newStreamRequest(protocol.ProtoUDP, target, method)
}

func icmpStreamRequest(target string, method protocol.Method) streamRequest {
	return newStreamRequest(protocol.ProtoICMP, target, method)
}

// endpoint 由 proto 唯一派生：配对只在这里存在，调用方无法再传入不匹配的组合。
func newStreamRequest(proto protocol.Proto, target string, method protocol.Method) streamRequest {
	req := streamRequest{proto: proto, target: target, method: method}
	switch proto {
	case protocol.ProtoTCP:
		req.endpoint = config.EndpointTCP
	case protocol.ProtoUDP:
		req.endpoint = config.EndpointUDP
	case protocol.ProtoICMP:
		req.endpoint = config.EndpointICMP
	}
	return req
}

func (r streamRequest) withFrames(frames ...protocol.Frame) streamRequest {
	r.frames = frames
	return r
}

func (r streamRequest) withBatchWindow(ms int) streamRequest {
	r.batchWindowMS = ms
	return r
}

func (r streamRequest) firstPayloadBytes() int {
	if len(r.frames) == 0 {
		return 0
	}
	return len(r.frames[0].Payload)
}

func (h *StreamHandler) OpenTCPStream(ctx context.Context, target string, method protocol.Method, localConn net.Conn) error {
	stats.RecordTCPConnection()
	return h.openStream(ctx, tcpStreamRequest(target, method), localConn)
}

func (h *StreamHandler) OpenICMPStream(ctx context.Context, target string, echoPayload []byte, method protocol.Method) ([]byte, error) {
	req := icmpStreamRequest(target, method).withFrames(protocol.NewFrameDATA(echoPayload))
	return h.icmpStream(ctx, req)
}

type bootstrapSession struct {
	stream transport.Stream
	sk     *crypto.StreamKeys
	salt   []byte
}

// 自愈参数：超时窗口刻意是变量而非常量，测试能缩到毫秒级；liveness 探测区分"连接已死"与"服务端还在解析域名"。
const bootstrapMaxAttempts = 3

var (
	bootstrapResponseTimeout = 4 * time.Second
	bootstrapLivenessTimeout = 2 * time.Second
	bootstrapSettleTimeout   = 100 * time.Millisecond
)

// 手工拼装不经过整形器的预冲刷边界，必须自己校验额外帧的线上总长，保证明文能被 WriteRecord 接受。
func buildBootstrapPlaintext(req streamRequest) ([]byte, error) {
	hsFrame := protocol.NewFrameHANDSHAKE(protocol.Handshake{
		Version: protocol.Version3,
		Proto:   req.proto,
		Method:  req.method,
		Target:  req.target,
	})
	frames := append([]protocol.Frame{hsFrame}, req.frames...)

	// 先校验填充之前的长度：额外帧放不进一条记录时填充退避也救不回来。
	if size := encodedLen(frames); size > protocol.MaxWriteRecordPlaintext {
		return nil, fmt.Errorf("bootstrap record plaintext %d exceeds max %d bytes (target %q, %d extra frames)",
			size, protocol.MaxWriteRecordPlaintext, req.target, len(req.frames))
	}

	// 随机填充掩盖目标主机名长度：否则首条记录的密文长度会直接与 len(target) 相关。
	if padFrame, ok := shaper.BuildPaddingFrame(encodedLen(frames), protocol.MaxWriteRecordPlaintext); ok {
		frames = append(frames, padFrame)
	}

	return protocol.EncodeFrames(frames), nil
}

func (h *StreamHandler) openAndBootstrap(ctx context.Context, req streamRequest) (*bootstrapSession, error) {
	plaintext, err := buildBootstrapPlaintext(req)
	if err != nil {
		return nil, err
	}

	var lastErr error
	faultRetries := 0
	for attempt := 1; attempt <= bootstrapMaxAttempts; attempt++ {
		// 上一次撞上的是本机发送资源枯竭：先等熔断窗结束再拨。同一次抖动里几十条流各自立刻
		// 重拨，只会把系统恢复前的这段时间全部换成新 socket。
		if err := h.sendFault.wait(ctx); err != nil {
			return nil, err
		}
		salt, err := crypto.GenerateSalt()
		if err != nil {
			return nil, fmt.Errorf("generate salt: %w", err)
		}
		saltB64 := base64.RawURLEncoding.EncodeToString(salt)

		stream, err := h.transport.Open(ctx, transport.OpenRequest{
			Endpoint:     req.endpoint,
			Salt:         saltB64,
			HighPriority: isInteractivePort(req.target),
			Target:       req.target,
		})
		if err != nil {
			return nil, fmt.Errorf("transport open: %w", err)
		}

		sk, err := crypto.NewStreamKeys(h.masterKey, salt, req.endpoint)
		if err != nil {
			stream.Close() //nolint:errcheck
			return nil, fmt.Errorf("stream keys: %w", err)
		}

		bootstrapWriter, err := sk.BootstrapWriter(stream)
		if err != nil {
			stream.Close() //nolint:errcheck
			return nil, fmt.Errorf("bootstrap writer: %w", err)
		}

		if err := bootstrapWriter.WriteRecord(plaintext); err != nil {
			stream.Close() //nolint:errcheck
			lastErr = fmt.Errorf("write handshake: %w", err)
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
				if attempt < bootstrapMaxAttempts {
					log.Debug("[STREAM] bootstrap write failed because the pool was retired, retrying on a new connection",
						"attempt", attempt, "target", req.target, "err", err)
					continue
				}
				return nil, lastErr
			}
			// 写失败没有同连接判活结论，其余情况都是 DeliverySentUnknown；记录尚未写成功，
			// 下面沿用既有本机发送错误的重试策略，只软退役本代，不硬关仍承载其他在飞流的旧连接。

			// 本机发不出去（10055/ENOBUFS）只是流级写失败，不是连接已死的证据：只退役本流
			// 所在的连接代让重试换新连接，旧连接上其他在飞流继续；整池 CloseIdle 会把同一
			// 次抖动里其他还活着的空闲槽位一起换掉，而每次重拨都要再造一个 UDP socket。
			if isLocalSendResourceError(err) {
				// 不支持按代退役的传输只能退回全局回收，否则这次重拨会拿回同一条死连接。
				if !retireStreamForRetry(stream) {
					settleDeadStream(stream)
					h.transport.CloseIdle()
				}
				if ctx.Err() != nil {
					return nil, lastErr
				}
				if h.sendFault.arm() {
					log.Warn("[STREAM] local send buffer exhausted, holding new opens",
						"target", req.target, "err", err)
				}
				faultRetries++
				if faultRetries > sendFaultRetries {
					return nil, lastErr
				}
				continue
			}
			// 管道被关闭说明连接在写入阶段就坏了，只有这一种写入错误值得换连接重试。上层已取消
			// 时同样不重试：取消不是判死，也不该顺手丢弃连接池。
			if attempt < bootstrapMaxAttempts && errors.Is(err, io.ErrClosedPipe) && ctx.Err() == nil {
				log.Debug("[STREAM] bootstrap write failed, retrying on a new connection",
					"attempt", attempt, "target", req.target, "err", err)
				// 写失败不能断言连接坏了（也可能是流级 RST）：优先只退役本流所在的连接代，
				// 让重试落到新连接，旧连接上其他在飞流不受影响。没有该能力时才在 RoundTrip
				// 收敛后靠全局回收丢掉这条旧连接，否则重试会再拿到它。
				if !retireStreamForRetry(stream) {
					settleDeadStream(stream)
					h.transport.CloseIdle()
				}
				continue
			}
			return nil, lastErr
		}
		bootstrapWriter.Flush()
		// 写成功说明本机又能发了：复位退避并放行还在等窗口的流。
		h.sendFault.clear()

		// 服务端在拨号源站之前就应答，传输层据此记录纯 client<->server 路径的 RTT。
		stream.MarkBootstrapSent()

		err, connDead := h.awaitBootstrapResponse(ctx, stream)
		if err == nil {
			if attempt > 1 {
				log.Info("[STREAM] bootstrap recovered on a new connection",
					"target", req.target, "attempts", attempt)
			}
			return &bootstrapSession{stream: stream, sk: sk, salt: salt}, nil
		}
		lastErr = err
		outcome := transport.ClassifyDelivery(err, connDead)

		// 服务端以 200 返回网页而非隧道流（非 200 已在 AwaitResponse 就绪、留给首读分类）：
		// 换连接与重试都不会改变结论，还会把健康连接判死；直接返回，不退役连接。
		if outcome == transport.DeliveryRejected {
			_ = stream.Close()
			return nil, err
		}

		// 上层取消：只关闭本流，不得失效连接——取消不是判死，这条连接可能健康且被同槽位
		// 的其他在飞流共享。
		if ctx.Err() != nil {
			_ = stream.Close()
			return nil, ctx.Err()
		}

		// 传输层在请求进入服务端之前就退役了连接池/拨号入口：请求没有送达，可以换新流
		// 重试；这不是路径故障，failover 已被告知忽略，池的退役流程也已换好新一代。
		if outcome == transport.DeliveryNotSent {
			_ = stream.Close()
			if attempt < bootstrapMaxAttempts {
				log.Debug("[STREAM] bootstrap was not delivered, retrying on a new connection",
					"attempt", attempt, "target", req.target, "err", lastErr)
				continue
			}
			return nil, lastErr
		}

		// bootstrap 记录已写成功，请求可能已被服务端接收并处理（首个用户载荷与握手合并
		// 在同一条记录里）。其余失败一律只结束本流，不自动重放载荷；连接仍按送达结论
		// 治理：确证死才硬关，其余软退役让后续新流换连接，不关闭仍承载其他在飞流的旧连接。
		var handled bool
		if outcome == transport.DeliveryConfirmedDead {
			handled = invalidateDeadStream(stream)
		} else {
			handled = retireStreamForRetry(stream)
		}
		_ = stream.Close()
		// 能力方法返回 false 表示没有实际治理连接：按 StreamCapabilities 契约等 RoundTrip
		// 收敛后全局 CloseIdle，否则可疑连接会被后续流复用。
		if !handled {
			settleDeadStream(stream)
			h.transport.CloseIdle()
		}
		if attempt < bootstrapMaxAttempts {
			log.Debug("[STREAM] bootstrap failed after its record was written, not retrying to avoid replay",
				"attempt", attempt, "target", req.target, "err", lastErr)
		}
		return nil, lastErr
	}

	return nil, lastErr
}

// 窗口到点时用一次同连接探测区分"连接已死"与"服务端还没答复"。confirmedDead 只有在
// 同连接判活明确给出 alive=false 且 known=true 时才为真：超时、判活无结论或探测预算
// 到期都只是没有证据，调用方只能软退役本代，不能硬关连接。
func (h *StreamHandler) awaitBootstrapResponse(ctx context.Context, stream transport.Stream) (err error, confirmedDead bool) {
	waitCtx, cancel := context.WithTimeout(ctx, bootstrapResponseTimeout)
	err = stream.AwaitResponse(waitCtx)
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
	liveCtx, cancelLive := context.WithTimeout(ctx, bootstrapLivenessTimeout)
	alive, known := stream.ConnAlive(liveCtx)
	cancelLive()
	if known && alive {
		log.Debug("[STREAM] bootstrap response late but connection is alive, keep waiting",
			"response_timeout", bootstrapResponseTimeout)
		return nil, false
	}
	return err, known && !alive
}

// 判死重试必须换连接，而 CloseIdleConnections 关不掉承载活跃流的连接。底层失效成功后才
// 显式上报 PathDead；返回 false 表示传输层不支持按代失效，调用方只能退回全局 CloseIdle。
func invalidateDeadStream(stream transport.Stream) bool {
	if !stream.InvalidateConn() {
		return false
	}
	stream.ReportPathEvent(transport.PathDead)
	return true
}

// 无法确证连接已死时只软退役本流所在的连接代：新流会换连接，旧连接仍承载其他在飞流。
// 底层退役成功后才显式上报 PathUnresponsive；返回 false 表示不支持按代退役，调用方只能
// 退回全局 CloseIdle。
func retireStreamForRetry(stream transport.Stream) bool {
	if !stream.RetireConn() {
		return false
	}
	stream.ReportPathEvent(transport.PathUnresponsive)
	return true
}

// 等已关闭的流的 RoundTrip 收敛：没有按代退役/失效能力时，只有这时 CloseIdle 才能丢掉
// 这条旧连接。
func settleDeadStream(stream transport.Stream) {
	ctx, cancel := context.WithTimeout(context.Background(), bootstrapSettleTimeout)
	defer cancel()
	_ = stream.AwaitResponse(ctx)
}

// 只分类第一次读取：流中途的失败意味着真正的流损坏，不是握手被拒。
func classifyFirstReadError(err error) error {
	if err == nil || errors.Is(err, ErrServerRejectedHandshake) {
		return err
	}
	if transport.IsHandshakeRejected(err) || transport.IsServerAnsweredWithPage(err) {
		return err
	}
	msg := err.Error()
	for _, pat := range []string{"crypto: ciphertext exceeds max", "crypto: zero-length ciphertext", "crypto: decrypt record"} {
		if strings.Contains(msg, pat) {
			return fmt.Errorf("%w: server returned a non-encrypted payload (check master_key or server config)", ErrServerRejectedHandshake)
		}
	}
	return err
}

func (h *StreamHandler) icmpStream(ctx context.Context, req streamRequest) ([]byte, error) {
	log.Debug("[STREAM] icmp open", "endpoint", req.endpoint, "target", req.target)

	s, err := h.newSession(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("icmp bootstrap: %w", err)
	}
	log.Debug("[STREAM] merged ICMP echo payload into bootstrap record", "bytes", req.firstPayloadBytes())
	defer s.stream.Close() //nolint:errcheck
	// 此路径只接收，但 tx 仍持有池化的记录缓冲区与 cover 注入器，必须关闭。声明在 stream 的
	// defer 之后，因此先执行（LIFO），避免向已关闭的流做冲刷。
	defer s.tx.Close() //nolint:errcheck

	frame, err := s.rx.ReadFrame()
	err = h.rejector.classify(req.target, h.serverAddr(), err)
	if err != nil {
		return nil, fmt.Errorf("read first reply frame: %w", err)
	}

	if frame.Type == protocol.FrameRST {
		return nil, fmt.Errorf("icmp rejected by server")
	}

	if frame.Type != protocol.FrameDATA {
		return nil, fmt.Errorf("expected DATA frame, got %d", frame.Type)
	}

	return frame.Payload, nil
}

type session struct {
	stream transport.Stream
	tx     shaper.Shaper
	rx     *crypto.DecryptedReader
}

func (h *StreamHandler) newSession(ctx context.Context, req streamRequest) (*session, error) {
	bs, err := h.openAndBootstrap(ctx, req)
	if err != nil {
		// 引导阶段就能确定的配置类拒绝（200 返回网页）在这里留痕；非 200 拒绝在
		// 首读分类时上报。网络错误不会被归类，也就不会误报。
		h.rejector.report(req.target, h.serverAddr(), err)
		return nil, err
	}
	stream := bs.stream

	txWriter, err := bs.sk.NewWriter(stream, crypto.DirC2S, req.method)
	if err != nil {
		stream.Close() //nolint:errcheck
		return nil, fmt.Errorf("c2s session writer: %w", err)
	}

	shaperCfg := h.shaperCfg
	if req.batchWindowMS > 0 {
		shaperCfg.BatchWindowMS = req.batchWindowMS
	}
	tx := shaper.New(txWriter, shaperCfg)

	rx, err := bs.sk.NewReader(stream, crypto.DirS2C, req.method)
	if err != nil {
		_ = tx.Close()
		stream.Close() //nolint:errcheck
		return nil, fmt.Errorf("s2c session reader: %w", err)
	}

	return &session{stream: stream, tx: tx, rx: rx}, nil
}

func (h *StreamHandler) openStream(ctx context.Context, req streamRequest, localConn net.Conn) error {
	log.Debug("[STREAM] opening", "endpoint", req.endpoint, "target", req.target)

	if localConn != nil {
		_ = localConn.SetReadDeadline(time.Now().Add(8 * time.Millisecond))
		// 这一读只取连接建立时已到达的首批数据，因此用最小档位起步。NewFrameDATA 会复制载荷，
		// 缓冲可以拼帧后立即归还。
		buf := bytespool.Get(protocol.MinRecordBufferSize)
		n, rErr := localConn.Read(buf)
		_ = localConn.SetReadDeadline(time.Time{})
		if n > 0 {
			req = req.withFrames(protocol.NewFrameDATA(buf[:n]))
			log.Debug("[STREAM] merged first DATA into bootstrap record", "bytes", n, "read_err", rErr)
		}
		bytespool.MustPut(buf)
	}

	s, err := h.newSession(ctx, req)
	if err != nil {
		return fmt.Errorf("tcp bootstrap: %w", err)
	}
	defer s.tx.Close() //nolint:errcheck
	log.Debug("[STREAM] handshake sent", "target", req.target)

	err = h.relay(req.target, localConn, s.tx, s.rx, s.stream)
	log.Debug("[STREAM] relay finished", "endpoint", req.endpoint, "target", req.target, "err", err)
	return err
}

func (h *StreamHandler) relay(target string, localConn net.Conn, tx shaper.Shaper, rx *crypto.DecryptedReader, stream transport.Stream) error {
	m := stats.NewStreamMeter("client", target)
	defer m.Close()

	closeAll := relay.CloseBoth(stream, localConn)

	// 提前关闭即将被驱逐的 slot 上的空闲流：它们就是残留的 keep-alive 或半关闭连接，关掉能
	// 让 slot 的轮换不必等完整的空闲超时。
	drainWhen := stream.SlotDraining
	drainIdle := h.drainIdle
	if drainIdle <= 0 {
		drainIdle = config.ExpiringStreamDrainIdle
	}

	result := relay.BidirectionalWithDrain(h.streamIdleTimeout, drainWhen, drainIdle, closeAll,
		func(signal func()) error { return h.copyLocalToRemote(localConn, tx, signal) },
		func(signal func()) error { return h.copyRemoteToLocal(target, rx, localConn, signal, m) },
	)

	if result.Drained {
		stats.RecordStreamDrained()
		log.Debug("[STREAM] drained idle stream on slot due for eviction", "target", target)
		return fmt.Errorf("%w: drained (slot due for eviction)", ErrStreamIdleTimeout)
	}

	if result.TimedOut {
		log.Debug("[STREAM] idle timeout", "timeout", h.streamIdleTimeout)
		return fmt.Errorf("%w after %v", ErrStreamIdleTimeout, h.streamIdleTimeout)
	}

	if result.Err != nil && !errors.Is(result.Err, errLocalConnClosed) && !errors.Is(result.Err, io.ErrClosedPipe) {
		log.Debug("[STREAM] relay copy error", "err", result.Err)
		return result.Err
	}
	return nil
}

// 读缓冲按需增长；TCP 上缩短缓冲只会多几次 Read，不会丢数据。
func (h *StreamHandler) copyLocalToRemote(src net.Conn, tx shaper.Shaper, signalActivity func()) error {
	r := netbuf.NewReader(protocol.MinRecordBufferSize, config.TCPStreamBufferSize)
	defer r.Release()
	for {
		buf := r.Buf()
		n, err := src.Read(buf)
		if n > 0 {
			signalActivity()
			stats.RecordRawBytesSent(n)
			if pErr := tx.PushData(buf[:n]); pErr != nil {
				_ = tx.Flush()
				// 整形器已进入关闭流程时 Push 返回 ErrClosed，与写端关闭一样属于收尾常态。
				if errors.Is(pErr, io.ErrClosedPipe) || errors.Is(pErr, shaper.ErrClosed) {
					return nil
				}
				return pErr
			}
			// 交出数据之后才换档：Grow 会把 buf 归还池。
			if n == len(buf) {
				r.Grow()
			}
		}
		if err != nil {
			finFrame := protocol.NewFrameFIN()
			_ = tx.PushFrame(finFrame)
			_ = tx.Flush()
			signalActivity()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if isLocalConnClosedError(err) {
				log.Debug("[STREAM] local connection closed", "err", err)
				return errLocalConnClosed
			}
			log.Debug("[STREAM] local read error", "err", err)
			return err
		}
	}
}

// 下行预读必须与本地写解耦：h2 连接级窗口只在应用读 body 时归还，本地写一阻塞就会把本流的
// 接收窗口钉死，进而拖住同一连接上的其他流。队列满即恢复背压，深度决定单流最多预读多少帧
// （约 1–2MB 明文）。
const remotePrefetchFrames = 64

func (h *StreamHandler) copyRemoteToLocal(target string, rx *crypto.DecryptedReader, dst net.Conn, signalActivity func(), m *stats.StreamMeter) error {
	// err 非空表示读端已终止；终态与数据走同一条队列，不再需要第二组完成信号。
	type prefetchedFrame struct {
		data []byte
		fin  bool
		rst  bool
		err  error
	}

	frames := make(chan prefetchedFrame, remotePrefetchFrames)
	done := make(chan struct{})
	defer close(done)

	go func() {
		defer close(frames)
		first := true
		for {
			// 消费者已返回时不再解密下一帧：send 上的 select 在两边都就绪时会随机选中队列。
			select {
			case <-done:
				return
			default:
			}

			frame, err := rx.ReadFrame()
			if first {
				first = false
				err = h.rejector.classify(target, h.serverAddr(), err)
			}
			if err != nil {
				if !errors.Is(err, io.EOF) {
					log.Debug("[STREAM] remote read error", "err", err)
					select {
					case frames <- prefetchedFrame{err: err}:
					case <-done:
					}
				}
				return
			}

			switch frame.Type {
			case protocol.FrameDATA:
				signalActivity()
				if len(frame.Payload) == 0 {
					continue
				}
				select {
				case frames <- prefetchedFrame{data: frame.Payload}:
				case <-done:
					return
				}
			case protocol.FrameFIN:
				signalActivity()
				select {
				case frames <- prefetchedFrame{fin: true}:
				case <-done:
				}
				return
			case protocol.FrameRST:
				select {
				case frames <- prefetchedFrame{rst: true}:
				case <-done:
				}
				return
			case protocol.FramePADDING, protocol.FrameCOVER:
			}
		}
	}()

	for item := range frames {
		if item.err != nil {
			return item.err
		}
		if item.rst {
			return fmt.Errorf("%w", ErrStreamReset)
		}
		if item.fin {
			return nil
		}
		m.SetState("write_local")
		if _, wErr := dst.Write(item.data); wErr != nil {
			if isLocalConnClosedError(wErr) {
				log.Debug("[STREAM] local connection closed", "err", wErr)
				return errLocalConnClosed
			}
			return wErr
		}
		stats.RecordRawBytesRecv(len(item.data))
		m.Add(len(item.data), "read_remote")
	}
	return nil
}

// 瞬时或预期的流失败（空闲超时、对端重置、握手被拒、连接断开等）记 Debug：
// 连接判死时它们会同时命中许多流。
func isTransientStreamError(err error) bool {
	if errors.Is(err, ErrStreamIdleTimeout) || errors.Is(err, ErrStreamReset) {
		return true
	}
	if errors.Is(err, ErrServerRejectedHandshake) || transport.IsHandshakeRejected(err) ||
		transport.IsServerAnsweredWithPage(err) {
		return true
	}
	if errors.Is(err, transport.ErrConnRetired) ||
		transport.ClassifyDelivery(err, false) == transport.DeliveryNotSent ||
		isLocalSendResourceError(err) {
		return true
	}
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "client connection lost") ||
		strings.Contains(msg, "force closed via clientconn.close") ||
		strings.Contains(msg, "http2: stream closed") ||
		strings.Contains(msg, "connection reset by peer") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "connection was aborted")
}

// 刻意不归类"connection reset by peer"：那是流级别失败，由 isTransientStreamError 负责。
func isLocalConnClosedError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "use of closed network connection") ||
		strings.Contains(msg, "forcibly closed by the remote host") ||
		strings.Contains(msg, "software caused connection abort") ||
		strings.Contains(msg, "connection was aborted") ||
		strings.Contains(msg, "broken pipe")
}

func encodedLen(frames []protocol.Frame) int {
	total := 0
	for _, f := range frames {
		total += f.EncodedLen()
	}
	return total
}

type UDPExchange struct {
	stream transport.Stream
	tx     shaper.Shaper
	reader *crypto.DecryptedReader
	target string
	// rejector 与 StreamHandler 共用同一个实例：UDP 首读失败也必须走同一套限频告警。
	// nil（测试直接构造交换）时跳过报告。
	rejector  *handshakeRejector
	server    string
	lastSeen  atomic.Int64 // UnixNano，由 Send/Receive 写入，由 LastSeen 读取
	firstRead atomic.Bool  // 在首次 ReadFrame 时置位，启用拒绝分类
	closed    atomic.Bool  // 在 Close 开始时置位，使并发的 Send 快速失败
	mu        sync.Mutex
	closeOnce sync.Once
}

// udpCloseGrace 是 UDP 交换优雅收尾的预算：FIN/Flush/tx.Close 可能排在该流 shaper 的
// 写锁后面，而 shaper 的写最终排进同一条 HTTP/2 连接的唯一写循环。预算耗尽后直接发起
// 关流（取消请求），阻塞的写随即失败；连接级停写由 WriteByteTimeout 兜底，因此 FIN
// 只是尽力而为，服务端在客户端关流时同样会立即回收关联。
const udpCloseGrace = time.Second

// 手工拼装不经过整形器的预冲刷边界，可用载荷必须自己算：明文上限减去 target 与帧头
// 9 字节（3+3+3）。
func bootstrapMaxPayload(target string) int {
	return protocol.MaxWriteRecordPlaintext - len(target) - 9
}

func (h *StreamHandler) OpenUDPExchange(ctx context.Context, target string, method protocol.Method, firstPayload []byte) (*UDPExchange, error) {
	stats.RecordUDPAssociation()
	log.Debug("[UDP_EXCHANGE] opening", "target", target)

	// 只有合并后的明文保证能被加密层接受时才合并首个数据报（见 bootstrapMaxPayload）。过大
	// 的首个数据报改为在握手之后立即发送，而不是让整个交换失败。
	req := udpStreamRequest(target, method)
	mergeFirst := false
	if len(firstPayload) > 0 {
		if len(firstPayload) <= bootstrapMaxPayload(target) {
			mergeFirst = true
			req = req.withFrames(protocol.NewFrameDATAGRAM(firstPayload))
			// 合并进引导记录的数据报不走 Send，上行记账只能在这里补，放在创建点而不是各调用方。
			stats.RecordRawBytesSent(len(firstPayload))
			log.Debug("[UDP_EXCHANGE] merged first DATAGRAM into bootstrap record", "bytes", len(firstPayload))
		} else {
			log.Debug("[UDP_EXCHANGE] first DATAGRAM too large for bootstrap, sending after handshake", "bytes", len(firstPayload))
		}
	}

	// UDP 用较短的 1ms 批处理窗口而非每个数据报强制冲刷：突发合并进单条记录，空闲触发的
	// 定时器把稀疏流量的延迟限制在约 1ms。
	s, err := h.newSession(ctx, req.withBatchWindow(1))
	if err != nil {
		return nil, fmt.Errorf("udp bootstrap: %w", err)
	}

	log.Debug("[UDP_EXCHANGE] opened", "target", target)
	ue := &UDPExchange{
		stream:   s.stream,
		tx:       s.tx,
		reader:   s.rx,
		target:   target,
		rejector: &h.rejector,
		server:   h.serverAddr(),
	}
	ue.lastSeen.Store(time.Now().UnixNano())

	if len(firstPayload) > 0 && !mergeFirst {
		if err := ue.Send(firstPayload); err != nil {
			ue.Close() //nolint:errcheck
			return nil, fmt.Errorf("send first datagram: %w", err)
		}
	}
	return ue, nil
}

// 上行记账在这里、下行在 Receive：UDP 交换不经过 relay.Bidirectional，
// 这两个方法是 UDP 流量进入「原始字节」计数器的唯一位置。
func (ue *UDPExchange) Send(data []byte) error {
	ue.mu.Lock()
	defer ue.mu.Unlock()
	// 检查必须在锁内：Close 先置位再抢同一把锁，已进入的 Send 仍排在 FIN 之前。
	if ue.closed.Load() {
		return shaper.ErrClosed
	}
	ue.lastSeen.Store(time.Now().UnixNano())
	// 用 NewFrameWithPayload 而非 NewFrameDATAGRAM：后者会复制一份载荷，而整形器在 PushFrame
	// 内就会拷贝。载荷所有权不变（putPayload 为 false）。
	frame := protocol.NewFrameWithPayload(protocol.FrameDATAGRAM, data)
	stats.RecordRawBytesSent(len(data))
	return ue.tx.PushFrame(frame)
}

func (ue *UDPExchange) Receive() ([]byte, error) {
	for {
		frame, err := ue.reader.ReadFrame()
		if ue.firstRead.CompareAndSwap(false, true) {
			err = ue.rejector.classify(ue.target, ue.server, err)
		}
		if err != nil {
			return nil, err
		}
		ue.lastSeen.Store(time.Now().UnixNano())
		switch frame.Type {
		case protocol.FrameDATAGRAM:
			// 下行记账与 Send 配对：只有真正交给客户端的 DATAGRAM 才算流量。
			stats.RecordRawBytesRecv(len(frame.Payload))
			return frame.Payload, nil
		case protocol.FrameFIN:
			return nil, io.EOF
		case protocol.FrameRST:
			return nil, fmt.Errorf("udp stream reset")
		case protocol.FramePADDING, protocol.FrameCOVER:
			continue
		default:
			return nil, fmt.Errorf("unexpected frame type: %d", frame.Type)
		}
	}
}

// FIN 必须在 tx.Close 之前推入：shaper 一旦开始关闭，PushFrame 就会丢弃帧。收尾放在
// 后台并在 udpCloseGrace 后直接发起关流：Send 可能正卡在网络写上并持有 ue.mu，同步等锁
// 会让关闭被传输层背压拖到没有上界。关流本身也可能阻塞在连接写锁上，所以超时后不再等它。
func (ue *UDPExchange) Close() error {
	ue.closeOnce.Do(func() {
		ue.closed.Store(true)
		done := make(chan struct{})
		go func() {
			defer close(done)
			ue.mu.Lock()
			if ue.tx != nil {
				_ = ue.tx.PushFrame(protocol.NewFrameFIN())
				_ = ue.tx.Flush()
				_ = ue.tx.Close()
			}
			ue.mu.Unlock()
			_ = ue.stream.Close()
		}()

		timer := time.NewTimer(udpCloseGrace)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			// 关闭带未读响应体的 HTTP/2 流要拿连接写锁（标准库自己也标注这里可能
			// 无限等待），不能让它把 Close 拖出预算；连接级停写由 WriteByteTimeout
			// 兜底，这里只发起关闭。
			go func() { _ = ue.stream.Close() }()
		}
	})
	return nil
}

func (ue *UDPExchange) LastSeen() time.Time {
	return time.Unix(0, ue.lastSeen.Load())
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
