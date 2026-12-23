package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nange/easyss/v3/client/session"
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
	shaperCfg         shaper.Config
	streamIdleTimeout time.Duration
	// drainIdle 限制一条流在即将被驱逐的 slot 上可保持空闲的时长，0 用默认值。
	drainIdle time.Duration
	// rejector 把配置类握手失败折叠成限频日志，并在首次失败/恢复时通知观察者。
	rejector handshakeRejector
	// opener 建立逻辑会话（bootstrap、重试与连接治理）；本类型只负责接入与中继。
	opener *session.Opener
}

func NewStreamHandler(tr transport.Transport, masterKey []byte, shaperCfg shaper.Config, timeouts config.Timeouts) *StreamHandler {
	return &StreamHandler{
		transport:         tr,
		shaperCfg:         shaperCfg,
		streamIdleTimeout: timeouts.Normalize().StreamIdle,
		opener:            session.NewOpener(tr, masterKey),
	}
}

func (h *StreamHandler) Transport() transport.Transport {
	return h.transport
}

func (h *StreamHandler) OpenTCPStream(ctx context.Context, target string, method protocol.Method, localConn net.Conn) error {
	stats.RecordTCPConnection()
	return h.openStream(ctx, session.NewRequest(protocol.ProtoTCP, target, method), localConn)
}

func (h *StreamHandler) OpenICMPStream(ctx context.Context, target string, echoPayload []byte, method protocol.Method) ([]byte, error) {
	req := session.NewRequest(protocol.ProtoICMP, target, method).WithFrames(protocol.NewFrameDATA(echoPayload))
	return h.icmpStream(ctx, req)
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

func (h *StreamHandler) icmpStream(ctx context.Context, req session.Request) ([]byte, error) {
	log.Debug("[STREAM] icmp open", "endpoint", req.Endpoint(), "target", req.Target)

	s, err := h.newSession(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("icmp bootstrap: %w", err)
	}
	log.Debug("[STREAM] merged ICMP echo payload into bootstrap record", "bytes", req.FirstPayloadBytes())
	defer s.stream.Close() //nolint:errcheck
	// 此路径只接收，但 tx 仍持有池化的记录缓冲区与 cover 注入器，必须关闭。声明在 stream 的
	// defer 之后，因此先执行（LIFO），避免向已关闭的流做冲刷。
	defer s.tx.Close() //nolint:errcheck

	frame, err := s.rx.ReadFrame()
	err = h.rejector.classify(req.Target, h.serverAddr(), err)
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

// streamSession 是代理侧的一次逻辑会话：数据面流、本会话的整形器/解密器，以及交给中继
// 的排空信号。连接身份只留在 session 层。
type streamSession struct {
	stream   transport.Stream
	tx       shaper.Shaper
	rx       *crypto.DecryptedReader
	draining func() bool
}

func (h *StreamHandler) newSession(ctx context.Context, req session.Request) (*streamSession, error) {
	bs, err := h.opener.Open(ctx, req)
	if err != nil {
		// 引导阶段就能确定的配置类拒绝（200 返回网页）在这里留痕；非 200 拒绝在
		// 首读分类时上报。网络错误不会被归类，也就不会误报。
		h.rejector.report(req.Target, h.serverAddr(), err)
		return nil, err
	}
	stream := bs.Stream

	txWriter, err := bs.Keys.NewWriter(stream, crypto.DirC2S, req.Method)
	if err != nil {
		stream.Close() //nolint:errcheck
		return nil, fmt.Errorf("c2s session writer: %w", err)
	}

	shaperCfg := h.shaperCfg
	if req.BatchWindowMS > 0 {
		shaperCfg.BatchWindowMS = req.BatchWindowMS
	}
	tx := shaper.New(txWriter, shaperCfg)

	rx, err := bs.Keys.NewReader(stream, crypto.DirS2C, req.Method)
	if err != nil {
		_ = tx.Close()
		stream.Close() //nolint:errcheck
		return nil, fmt.Errorf("s2c session reader: %w", err)
	}

	return &streamSession{stream: stream, tx: tx, rx: rx, draining: bs.Draining}, nil
}

func (h *StreamHandler) openStream(ctx context.Context, req session.Request, localConn net.Conn) error {
	log.Debug("[STREAM] opening", "endpoint", req.Endpoint(), "target", req.Target)

	if localConn != nil {
		_ = localConn.SetReadDeadline(time.Now().Add(8 * time.Millisecond))
		// 这一读只取连接建立时已到达的首批数据，因此用最小档位起步。NewFrameDATA 会复制载荷，
		// 缓冲可以拼帧后立即归还。
		buf := bytespool.Get(protocol.MinRecordBufferSize)
		n, rErr := localConn.Read(buf)
		_ = localConn.SetReadDeadline(time.Time{})
		if n > 0 {
			req = req.WithFrames(protocol.NewFrameDATA(buf[:n]))
			log.Debug("[STREAM] merged first DATA into bootstrap record", "bytes", n, "read_err", rErr)
		}
		bytespool.MustPut(buf)
	}

	s, err := h.newSession(ctx, req)
	if err != nil {
		return fmt.Errorf("tcp bootstrap: %w", err)
	}
	defer s.tx.Close() //nolint:errcheck
	log.Debug("[STREAM] handshake sent", "target", req.Target)

	err = h.relay(req.Target, localConn, s.tx, s.rx, s.stream, s.draining)
	log.Debug("[STREAM] relay finished", "endpoint", req.Endpoint(), "target", req.Target, "err", err)
	return err
}

func (h *StreamHandler) relay(target string, localConn net.Conn, tx shaper.Shaper, rx *crypto.DecryptedReader, stream transport.Stream, drainWhen func() bool) error {
	m := stats.NewStreamMeter("client", target)
	defer m.Close()

	closeAll := relay.CloseBoth(stream, localConn)

	// 提前关闭即将被驱逐的 slot 上的空闲流：它们就是残留的 keep-alive 或半关闭连接，关掉能
	// 让 slot 的轮换不必等完整的空闲超时。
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
		session.IsLocalSendResourceError(err) {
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

func (h *StreamHandler) OpenUDPExchange(ctx context.Context, target string, method protocol.Method, firstPayload []byte) (*UDPExchange, error) {
	stats.RecordUDPAssociation()
	log.Debug("[UDP_EXCHANGE] opening", "target", target)

	// 只有合并后的明文保证能被加密层接受时才合并首个数据报（见 session.BootstrapMaxPayload）。
	// 过大的首个数据报改为在握手之后立即发送，而不是让整个交换失败。
	req := session.NewRequest(protocol.ProtoUDP, target, method)
	mergeFirst := false
	if len(firstPayload) > 0 {
		if len(firstPayload) <= session.BootstrapMaxPayload(target) {
			mergeFirst = true
			req = req.WithFrames(protocol.NewFrameDATAGRAM(firstPayload))
			// 合并进引导记录的数据报不走 Send，上行记账只能在这里补，放在创建点而不是各调用方。
			stats.RecordRawBytesSent(len(firstPayload))
			log.Debug("[UDP_EXCHANGE] merged first DATAGRAM into bootstrap record", "bytes", len(firstPayload))
		} else {
			log.Debug("[UDP_EXCHANGE] first DATAGRAM too large for bootstrap, sending after handshake", "bytes", len(firstPayload))
		}
	}

	// UDP 用较短的 1ms 批处理窗口而非每个数据报强制冲刷：突发合并进单条记录，空闲触发的
	// 定时器把稀疏流量的延迟限制在约 1ms。
	s, err := h.newSession(ctx, req.WithBatchWindow(1))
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
