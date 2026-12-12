package connpool

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport"
)

const maxGrowEvents = 16

// poolTransport 是协议无关的多路复用传输：分层调度若干连接池，每条代理流占用一条
// HTTP 请求。具体协议（net/http 或 http3）由 Factory 注入。
type poolTransport struct {
	sched     *slotScheduler
	lifecycle *slotLifecycle

	serverURL string
	userAgent string
	protocol  string

	// onResponse 观察每个响应头，调用方据此发现服务端能力（如 Alt-Svc 宣告 h3）。
	onResponse func(*http.Response)

	// liveness 在指定那一代连接上做存活探测（HEAD /v3/probe），供代理层区分连接已死与
	// 服务端仍在解析目标域名。必须探测流自己那一代；未配置探测令牌时为 nil。
	liveness func(ctx context.Context, gen *slotTransport) (alive, ok bool)

	slowRTT *slowRTTLogLimiter

	// 增长事件的有界环形缓冲，最旧在前，由 growMu 保护。
	growEvents []transport.GrowEvent
	growMu     sync.Mutex

	ctx    context.Context
	cancel context.CancelFunc
}

// 只有明确的网页类型才判定为"200 但不是隧道流"：Easyss 的伪装首页固定 text/html。
// 其余类型（包括缺失头与 text/plain）保持原路径——旧版本或中间设备可能不转发该头，
// 误杀正常连接的代价远高于少一条提示。
func isWebPageResponse(ct string) bool {
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	switch mediaType {
	case "text/html", "application/xhtml+xml":
		return true
	}
	return false
}

// Config 是引擎的全部输入：调度参数、超时与协议适配工厂。
type Config struct {
	Factory Factory
	// ServerURL 是端点前缀（https://host:port），端点路径由请求携带。
	ServerURL         string
	MaxSlotCount      int
	StreamThreshold   int
	PrioritySlotRatio float64
	// PrioritySlots 显式指定 priority 池的槽位数；0 表示按 PrioritySlotRatio 推导。
	PrioritySlots int
	// InitialSlots 是池从空激活时一次起的槽位数；0 按 2。h3 传 1：首条流只建一条连接。
	InitialSlots int
	// MaxStreamThreshold 覆盖每连接并发基准的上限；0 表示 config.MaxStreamThreshold。
	MaxStreamThreshold int
	// Timeouts 由调用方派生：Base 派生空闲与心跳，Dial 是单次拨号上限，
	// IdleConn 是空闲连接阈值，ConnLifetime 是轮换前的最大存活时长。
	// 零值只由 config.Timeouts.Normalize 填充。
	Timeouts     config.Timeouts
	ConnMaxBytes int64 // 轮换前连接在任一方向承载的最大字节数（0 表示默认值）
	// ProbeToken 是 /v3/probe 的能力令牌（由主密钥派生）；为空则禁用主动探测。
	ProbeToken string
	// UserAgent 由适配器提供（Chrome UA），握手请求必须与真实浏览器一致。
	UserAgent string
	// OnResponse 观察每个响应头；nil 表示不观察。
	OnResponse func(*http.Response)
	// Protocol 是适配器的协议标签（h2/h3）：Stats 据此把连接数填进对应的字段。
	Protocol string
}

// New 构建传输层。Factory 为 nil 会让换代时拿到空池，直接拒绝。
func New(cfg Config) (transport.Transport, error) {
	if cfg.Factory == nil {
		return nil, errors.New("connpool: Factory is required")
	}

	maxSlots := cfg.MaxSlotCount
	if maxSlots < 1 {
		maxSlots = 6
	}
	if maxSlots > config.MaxConnCountMax {
		maxSlots = config.MaxConnCountMax
	}
	threshold := int32(cfg.StreamThreshold)
	if threshold < 1 {
		threshold = 8
	}
	maxThreshold := cfg.MaxStreamThreshold
	if maxThreshold <= 0 {
		maxThreshold = config.MaxStreamThreshold
	}
	if int(threshold) > maxThreshold {
		threshold = int32(maxThreshold)
	}

	prioritySlots := cfg.PrioritySlots
	if prioritySlots <= 0 {
		ratio := cfg.PrioritySlotRatio
		if ratio <= 0 || ratio > 1 {
			ratio = config.DefaultPrioritySlotRatio
		}
		prioritySlots = int(float64(maxSlots) * ratio)
	}
	prioritySlots = min(max(prioritySlots, 1), maxSlots)

	initialSlots := cfg.InitialSlots
	if initialSlots <= 0 {
		initialSlots = 2
	}
	initialSlots = min(initialSlots, maxSlots)

	timeouts := cfg.Timeouts.Normalize()

	connMaxBytes := cfg.ConnMaxBytes
	if connMaxBytes <= 0 {
		connMaxBytes = config.DefaultConnMaxBytes
	}

	ctx, cancel := context.WithCancel(context.Background())

	slots := make([]*transportSlot, maxSlots)
	for i := range slots {
		slots[i] = newSlot(cfg.Factory, timeouts)
	}

	sched := newScheduler(maxSlots, slots, threshold, prioritySlots, initialSlots)
	// 生效值必须落日志：启动行打的是配置原值，h3 还要过槽位上限与基准缩放。
	log.Info("[TRANSPORT] pool configured",
		"protocol", cfg.Protocol,
		"slots", maxSlots,
		"priority_slots", sched.priority.maxSlots,
		"bulk_slots", sched.bulk.maxSlots,
		"stream_threshold", threshold,
		"initial_slots", initialSlots)

	slowRTT := newSlowRTTLogLimiter()

	lc := &slotLifecycle{
		sched:        sched,
		connLifetime: timeouts.ConnLifetime,
		connMaxBytes: connMaxBytes,
		idleTimeout:  timeouts.IdleConn,
		slowRTT:      slowRTT,
	}
	userAgent := cfg.UserAgent
	var liveness func(ctx context.Context, gen *slotTransport) (alive, ok bool)
	if cfg.ProbeToken != "" {
		prober := &slotProber{
			serverURL: cfg.ServerURL,
			token:     cfg.ProbeToken,
			userAgent: userAgent,
			slowRTT:   slowRTT,
		}
		lc.probeFunc = prober.probe
		// 同一端点也用于判活：HEAD 只花一个 RTT。
		liveness = prober.alive
	}

	tr := &poolTransport{
		sched:      sched,
		lifecycle:  lc,
		serverURL:  cfg.ServerURL,
		userAgent:  userAgent,
		protocol:   cfg.Protocol,
		onResponse: cfg.OnResponse,
		liveness:   liveness,
		slowRTT:    slowRTT,
		ctx:        ctx,
		cancel:     cancel,
	}
	go tr.lifecycle.run(ctx)
	return tr, nil
}

func newSlot(factory Factory, timeouts config.Timeouts) *transportSlot {
	slot := &transportSlot{}
	// 工厂使判死与回收能换上配置相同的空池。
	slot.newGen = func() *slotTransport {
		gen := &slotTransport{slot: slot, connLifetime: timeouts.ConnLifetime}
		gen.pool = factory.NewPool(gen)
		return gen
	}
	slot.gen.Store(slot.newGen())
	return slot
}

func (t *poolTransport) Open(ctx context.Context, req transport.OpenRequest) (transport.Stream, error) {
	if t.ctx.Err() != nil {
		return nil, t.ctx.Err()
	}

	// 待机回来的第一个请求常在醒来后立刻到达，早于第一个健康周期，因此发现挂起不能
	// 只靠定时器。采样器与健康循环共享，谁先看到都只算一次。
	t.lifecycle.observeSuspend(time.Now())

	stats.RecordStreamOpened()

	if pool, live := t.sched.grow(req.HighPriority); pool != nil {
		poolName := "bulk"
		if pool == t.sched.priority {
			poolName = "priority"
			stats.RecordSlotGrownPriority()
		} else {
			stats.RecordSlotGrownBulk()
		}
		log.Info("[TRANSPORT] slot grown",
			"pool", poolName,
			"live", live,
			"endpoint", req.Endpoint,
			"proto", protoOfEndpoint(req.Endpoint),
			"target", req.Target,
			"priority", req.HighPriority)
		t.recordGrowEvent(poolName, live, req)
	}

	t.sched.mu.RLock()
	slot := t.sched.pick(req.HighPriority)
	slot.acquireStream()
	if req.HighPriority {
		stats.RecordStreamOpenedPriority()
	} else {
		stats.RecordStreamOpenedBulk()
	}
	t.sched.mu.RUnlock()

	// 复核放在槽位计数 +1 之后：复核期间该槽位算"在用"，不会被回收或退役摘掉。
	if slot.reverify.Load() {
		t.reverifySlot(ctx, slot)
	}

	parentCtx := ctx
	ctx, cancel := context.WithCancel(parentCtx)

	// AfterFunc 只注册回调，不像每流一个 goroutine 那样常驻；流的 done 会 stop 它们。
	stopTransportCancel := context.AfterFunc(t.ctx, cancel)
	stopParentCancel := context.AfterFunc(parentCtx, cancel)

	pr, pw := io.Pipe()

	var stream *poolStream
	doneOnce := sync.OnceFunc(func() {
		stopTransportCancel()
		stopParentCancel()
		stream.releaseHeavy()
		slot.releaseStream()
		stats.RecordStreamClosed()
		cancel()
	})

	stream = &poolStream{
		w:          pw,
		respReady:  make(chan struct{}),
		cancel:     cancel,
		done:       doneOnce,
		slot:       slot,
		liveness:   t.liveness,
		onResponse: t.onResponse,
		slowRTT:    t.slowRTT,
		startTime:  time.Now(),
		// 请求身份只用于日志归因，不参与调度或协议决策。
		endpoint: req.Endpoint,
		target:   req.Target,
	}
	// 身份由适配器在写出请求前经 GotConn 回报；没有它，失效只能按"这一代的当前连接"猜，
	// 同代重拨出的新连接会被连带关掉。
	stream.trace.GotConn = stream.noteConn

	url := t.serverURL + req.Endpoint
	httpReq, err := http.NewRequestWithContext(
		httptrace.WithClientTrace(ctx, &stream.trace), "POST", url, pr)
	if err != nil {
		stopTransportCancel()
		stopParentCancel()
		pw.Close() //nolint:errcheck
		cancel()
		slot.releaseStream()
		stats.RecordStreamClosed()
		return nil, err
	}
	httpReq.Header.Set("User-Agent", t.userAgent)
	httpReq.Header.Set("Content-Type", "application/octet-stream")
	httpReq.Header.Set("Cache-Control", "no-store")
	if req.Salt != "" {
		httpReq.Header.Set("x-es", req.Salt)
	}

	go func() {
		// 池在提交这一刻取用；这条流落在哪条连接上由 trace 的 GotConn 单独记录。
		gen := slot.generation()
		stream.gen.Store(gen)
		if gen == nil {
			err := errors.New("connpool: generation is not ready")
			stream.deliver(roundTripResult{err: err})
			_ = pw.CloseWithError(err)
			return
		}
		resp, err := gen.pool.RoundTrip(httpReq)
		// 拒绝的响应体是 fallback/错误页面而非加密记录，必须立即失败，否则记录
		// 读取器会把页面误解析为加密数据。
		if err == nil && resp.StatusCode != http.StatusOK {
			rejectErr := &transport.HandshakeRejectedError{StatusCode: resp.StatusCode, Status: resp.Status}
			_ = resp.Body.Close()
			resp = nil
			err = rejectErr
		}
		// 200 也不一定是隧道流：首记录解不开时服务端回落的正是伪装首页。按响应头
		// 提前判定，错误里才能带上"收到的是网页"这一事实。
		if err == nil && isWebPageResponse(resp.Header.Get("Content-Type")) {
			pageErr := &transport.ServerAnsweredWithPageError{ContentType: resp.Header.Get("Content-Type")}
			_ = resp.Body.Close()
			resp = nil
			err = pageErr
		}
		// 结果必须先落定再关管道：io.Pipe 的写方被 CloseWithError 唤醒时只会拿到
		// ErrClosedPipe（只有读方带错误关闭时才回传那个错误），它要靠 rtErr 才能认出
		// "这是服务端拒绝"。否则退回裸 ErrClosedPipe，被 failover 判成连接死亡。
		stream.deliver(roundTripResult{resp: resp, err: err})
		if err != nil {
			_ = pw.CloseWithError(err)
		}
	}()

	return stream, nil
}

// reverifySlot 用一次 HEAD /v3/probe 复核带挂起嫌疑的槽位：时钟离差只产生嫌疑，判死
// 必须由真实往返给出，假阳性只花一个 RTT。探测跑在 context.WithoutCancel 上。
func (t *poolTransport) reverifySlot(ctx context.Context, slot *transportSlot) {
	slot.reverifyMu.Lock()
	defer slot.reverifyMu.Unlock()
	if !slot.reverify.Load() {
		return
	}

	gen := slot.generation()
	if gen == nil || t.liveness == nil {
		// 无对象可复核或没有判活手段：清掉标记，避免后续开流反复进入这里。
		slot.reverify.Store(false)
		return
	}
	// 按开始复核时的身份 CAS 失效；HEAD 未必跑在它上面（同代可能已有两条连接，见 probe.alive）。
	probed := gen.conn.Load()
	if probed == nil && !gen.pool.ConnAlive() {
		slot.reverify.Store(false)
		return
	}
	if ctx.Err() != nil {
		// 调用方已取消不代表连接已死，保留嫌疑交给下一次开流。
		return
	}

	verifyCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), config.SuspendReverifyTimeout)
	defer cancel()
	defer slot.reverify.Store(false)

	alive, known := t.liveness(verifyCtx, gen)
	if !known {
		return
	}
	if alive {
		stats.RecordSuspendReverifyAlive()
		log.Debug("[TRANSPORT] suspend reverify: connection still usable",
			"slot", slot.idx,
			"active_streams", slot.active.Load())
		return
	}
	if probed != nil && slot.invalidateConnIf(gen, probed, "suspend reverify failed") {
		stats.RecordSuspendReverifyReplaced()
		return
	}
	if probed == nil && slot.invalidatePool(gen, "suspend reverify failed") {
		stats.RecordSuspendReverifyReplaced()
		return
	}
	// 失效落空说明这一代已经不持有被探测的连接：池里拿不到能再预约一条流的连接时就会
	// 重拨（流数到限、tooIdle、GOAWAY 后 MarkDead 都算，旧连接未必已死），新连接顶替了
	// 身份并应答了这次 HEAD，槽位已经自愈，换代只会把这条好连接关掉。
	if cur := gen.conn.Load(); cur != nil && cur != probed {
		log.Info("[TRANSPORT] suspend reverify: connection replaced during the probe",
			"slot", slot.idx,
			"active_streams", slot.active.Load())
	}
}

func protoOfEndpoint(endpoint string) string {
	switch endpoint {
	case config.EndpointTCP:
		return "tcp"
	case config.EndpointUDP:
		return "udp"
	case config.EndpointICMP:
		return "icmp"
	case config.EndpointProbe:
		return "probe"
	}
	return endpoint
}

func (t *poolTransport) recordGrowEvent(pool string, live int32, req transport.OpenRequest) {
	ev := transport.GrowEvent{
		Time:     time.Now(),
		Pool:     pool,
		Live:     int(live),
		Endpoint: req.Endpoint,
		Target:   req.Target,
	}
	t.growMu.Lock()
	defer t.growMu.Unlock()
	t.growEvents = append(t.growEvents, ev)
	if len(t.growEvents) > maxGrowEvents {
		t.growEvents = append([]transport.GrowEvent(nil), t.growEvents[len(t.growEvents)-maxGrowEvents:]...)
	}
}

func (t *poolTransport) CloseIdle() {
	// 槽位数组由 shrink/retire 在写锁下交换修改，必须持读锁遍历。
	t.sched.mu.RLock()
	for _, pool := range []*slotPool{t.sched.priority, t.sched.bulk} {
		for _, s := range pool.slots {
			// 空闲回收只处理 active == 0 的槽位：h3 只认响应头是否回来就判空闲，会把
			// 承载流式响应体的连接整条关掉。开流窗口由这里守，响应体生命周期由适配器
			// 自己守（判死/退役路径不经过这里，直接对旧代下发）。
			if s.active.Load() != 0 {
				continue
			}
			if p := s.pool(); p != nil {
				p.CloseIdleConnections()
			}
		}
	}
	t.sched.mu.RUnlock()

	t.sched.mu.Lock()
	retired := t.sched.shrinkIdleLocked()
	t.sched.mu.Unlock()
	// 关闭必须在调度锁外：Pool.Close 会等 socket 关闭，占着锁会阻塞所有开流。
	for _, gen := range retired {
		if err := gen.pool.Close(); err != nil {
			log.Debug("[TRANSPORT] pool close failed", "err", err)
		}
	}
}

func (t *poolTransport) Stats() transport.TransportStats {
	// 读锁保证快照一致：不加锁会渲染出多于 Conns 的条目。
	t.sched.mu.RLock()
	defer t.sched.mu.RUnlock()

	pLive := int(t.sched.priority.liveCount.Load())
	bLive := int(t.sched.bulk.liveCount.Load())
	ts := transport.TransportStats{
		Conns:         pLive + bLive,
		PriorityConns: pLive,
		BulkConns:     bLive,
	}

	for _, pool := range []*slotPool{t.sched.priority, t.sched.bulk} {
		live := int(pool.liveCount.Load())
		for i := range live {
			a := int(pool.slots[i].active.Load())
			ts.ActiveStreams += a
			if pool == t.sched.priority {
				ts.PriorityActiveStreams += a
			} else {
				ts.BulkActiveStreams += a
			}
		}
	}
	ts.PriorityConnsStatus = slotStatusString(t.sched.priority, pLive)
	ts.BulkConnsStatus = slotStatusString(t.sched.bulk, bLive)
	if t.protocol == config.ProtocolH3 {
		// h3 的连接与流单独计数：运维看到 H3Conns 才知道流量真的在 QUIC 上。
		ts.H3Conns = ts.Conns
		ts.H3ActiveStreams = ts.ActiveStreams
		ts.H3State = "active"
	}

	t.growMu.Lock()
	for _, v := range slices.Backward(t.growEvents) {
		ts.GrowEvents = append(ts.GrowEvents, v)
	}
	t.growMu.Unlock()
	return ts
}

func slotStatus(s *transportSlot, active int) string {
	var parts []string
	if s.heavy.Load() > 0 {
		parts = append(parts, "heavy")
	}
	if s.degraded.Load() {
		parts = append(parts, "degraded")
	}
	if s.expiring.Load() {
		parts = append(parts, "expiring")
	}
	if len(parts) == 0 {
		if active == 0 {
			return "idle"
		}
		return "active"
	}
	return strings.Join(parts, "+")
}

// slotStatusString 渲染 "[0:3:degraded, 1:2:expiring]"；live 必须是调度器锁下快照的
// liveCount，条目数才与 Conns 一致。
func slotStatusString(pool *slotPool, live int) string {
	if live > pool.maxSlots {
		live = pool.maxSlots
	}
	type entry struct {
		idx    int
		active int
		status string
	}
	entries := make([]entry, 0, live)
	for i := 0; i < live; i++ {
		s := pool.slots[i]
		a := int(s.active.Load())
		entries = append(entries, entry{
			idx:    s.idx,
			active: a,
			status: slotStatus(s, a),
		})
	}
	if len(entries) == 0 {
		return "[]"
	}
	// retire 的交换删除会打乱活跃顺序，按稳定索引排序后重新编号。
	slices.SortFunc(entries, func(a, b entry) int { return a.idx - b.idx })

	var b strings.Builder
	b.WriteByte('[')
	for i, e := range entries {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(strconv.Itoa(i))
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(e.active))
		b.WriteByte(':')
		b.WriteString(e.status)
	}
	b.WriteByte(']')
	return b.String()
}

func (t *poolTransport) Close() error {
	t.cancel()
	// 必须遍历全部槽位而不是活跃区间：shrink/退役把槽位移出活跃区间后仍持有这一代的池。
	// h3 的池带着 UDP socket 与 quic.Transport 的 goroutine，只有 Pool.Close 能回收它们
	// （CloseIdleConnections 只关空闲连接）。
	t.sched.mu.RLock()
	defer t.sched.mu.RUnlock()
	var err error
	for _, pool := range []*slotPool{t.sched.priority, t.sched.bulk} {
		for _, s := range pool.slots {
			if p := s.pool(); p != nil {
				if cerr := p.Close(); cerr != nil && err == nil {
					err = cerr
				}
			}
		}
	}
	return err
}

var _ transport.Transport = (*poolTransport)(nil)

// ServerAddr 实现 transport.ServerAddrDescriber：握手失败日志据此归因到具体服务器。
func (t *poolTransport) ServerAddr() string { return t.serverURL }
