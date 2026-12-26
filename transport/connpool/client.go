package connpool

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/http/httptrace"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/diag"
	"github.com/nange/easyss/v3/transport/internal/probeutil"
)

// poolTransport 是协议无关的多路复用传输：分层调度若干连接池，每条代理流占用一条
// HTTP 请求。具体协议（net/http 或 http3）由 Factory 注入。
type poolTransport struct {
	sched scheduler
	// suspend 由健康循环与开流路径共享：一次挂起只记账一次由采样器的 CAS 保证。
	suspend suspendSampler
	// closing 在 Close 一开始就置位：已通过入口检查的 Open 在提交请求前必须再看它，
	// 不得在 Close 封存槽位后再拨号。
	closing   atomic.Bool
	closeOnce sync.Once
	closeErr  error

	serverURL string
	userAgent string
	protocol  string

	// onResponse 观察每个响应头，调用方据此发现服务端能力（如 Alt-Svc 宣告 h3）。
	onResponse func(*http.Response)

	// liveness 在指定那一代连接上做存活探测（HEAD /v3/probe），供会话层区分连接已死与
	// 服务端仍在解析目标域名。必须探测流自己那一代；未配置探测令牌时为 nil。
	liveness func(ctx context.Context, gen *slotTransport) (alive, ok bool)

	slowRTT *slowRTTLogLimiter

	// 增长事件的有界环形缓冲，最旧在前，由 growMu 保护。
	growEvents []diag.GrowEvent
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

// Config 是引擎的共享输入：超时、轮换预算与协议适配工厂；形状参数在 H2Config 里。
type Config struct {
	Factory Factory
	// ServerURL 是端点前缀（https://host:port），端点路径由请求携带。
	ServerURL string
	// Timeouts 由调用方派生：Base 派生空闲与心跳，Dial 是单次拨号上限，
	// IdleConn 是策略层空闲连接阈值，ConnLifetime 是轮换前的最大存活时长。
	// 零值只由 config.Timeouts.Normalize 填充。
	Timeouts config.Timeouts
	// ConnMaxBytes 是 h2 的字节轮换预算（0 表示默认值）；h3 的字节预算固定取
	// config.HTTP3ConnMaxBytes，不读这个字段。
	ConnMaxBytes int64
	// ProbeToken 是 /v3/probe 的能力令牌（由主密钥派生）；为空则禁用主动探测。
	ProbeToken string
	// UserAgent 由适配器提供（Chrome UA），握手请求必须与真实浏览器一致。
	UserAgent string
	// OnResponse 观察每个响应头；nil 表示不观察。
	OnResponse func(*http.Response)
	// Protocol 是适配器的协议标签（h2/h3）：Stats 据此把连接数填进对应的字段。
	Protocol string
}

// H2Config 是 h2 的形状参数：两池分层调度、按比例分 priority 槽位、懒加载到 MaxSlotCount。
type H2Config struct {
	Config
	MaxSlotCount      int
	StreamThreshold   int
	PrioritySlotRatio float64
}

// NewH2 构建 h2 传输层。Factory 为 nil 会让换代时拿到空池，直接拒绝。
func NewH2(cfg H2Config) (transport.Transport, error) {
	if cfg.Factory == nil {
		return nil, errors.New("connpool: Factory is required")
	}

	maxSlots := cfg.MaxSlotCount
	if maxSlots < 1 {
		maxSlots = 6
	}
	maxSlots = min(maxSlots, config.MaxConnCountMax)

	threshold := int32(cfg.StreamThreshold)
	if threshold < 1 {
		threshold = 8
	}
	threshold = min(threshold, int32(config.MaxStreamThreshold))

	ratio := cfg.PrioritySlotRatio
	if ratio <= 0 || ratio > 1 {
		ratio = config.DefaultPrioritySlotRatio
	}
	prioritySlots := min(max(int(float64(maxSlots)*ratio), 1), maxSlots)

	timeouts, connMaxBytes := normalizeShared(cfg.Config)
	sched := newH2Scheduler(maxSlots, newSlots(cfg.Factory, timeouts, maxSlots), threshold, prioritySlots)
	// 生效值必须落日志：启动行打的是配置原值。
	log.Info("[TRANSPORT] pool configured",
		"protocol", cfg.Protocol,
		"slots", maxSlots,
		"priority_slots", sched.priority.maxSlots,
		"bulk_slots", sched.bulk.maxSlots,
		"stream_threshold", threshold)

	slowRTT := newSlowRTTLogLimiter()
	liveness, probe := newProber(cfg.Config, slowRTT)
	lc := &h2Health{
		sched:        sched,
		connLifetime: timeouts.ConnLifetime,
		connMaxBytes: connMaxBytes,
		idleTimeout:  timeouts.IdleConn,
		slowRTT:      slowRTT,
		probeFunc:    probe,
	}
	sched.health = lc

	tr := newPoolTransport(cfg.Config, sched, liveness, slowRTT)
	go tr.runHealth(tr.ctx)
	return tr, nil
}

// NewH3 构建 h3 传输层：单池、常态一个槽位、至多两个，没有任何槽位旋钮。
func NewH3(cfg Config) (transport.Transport, error) {
	if cfg.Factory == nil {
		return nil, errors.New("connpool: Factory is required")
	}

	// h3 按时间或字节预算轮换：字节预算远大于 h2（连接少、每次轮换都要重握手），时间预算
	// 兜住"长连接但低流量"这一类。
	timeouts, _ := normalizeShared(cfg)
	slowRTT := newSlowRTTLogLimiter()
	// canReverify 与真实判活能力同源：错开推导就会在改探测条件时各自漂移。
	liveness, _ := newProber(cfg, slowRTT)
	sched := newH3Scheduler(
		newSlots(cfg.Factory, timeouts, h3MaxSlots),
		config.HTTP3PerConnStreamBaseline,
		rotator{connLifetime: timeouts.ConnLifetime, connMaxBytes: config.HTTP3ConnMaxBytes},
		liveness != nil)
	log.Info("[TRANSPORT] pool configured",
		"protocol", cfg.Protocol,
		"slots", h3MaxSlots,
		"cold_start_slots", 1,
		"crowd_at", config.HTTP3PerConnStreamBaseline,
		"conn_lifetime", timeouts.ConnLifetime,
		"conn_max_bytes", config.HTTP3ConnMaxBytes)

	tr := newPoolTransport(cfg, sched, liveness, slowRTT)
	go tr.runHealth(tr.ctx)
	return tr, nil
}

func normalizeShared(cfg Config) (config.Timeouts, int64) {
	timeouts := cfg.Timeouts.Normalize()
	connMaxBytes := cfg.ConnMaxBytes
	if connMaxBytes <= 0 {
		connMaxBytes = config.DefaultConnMaxBytes
	}
	return timeouts, connMaxBytes
}

func newSlots(f Factory, timeouts config.Timeouts, n int) []*transportSlot {
	slots := make([]*transportSlot, n)
	for i := range slots {
		slots[i] = newSlot(f, timeouts)
	}
	return slots
}

// newProber 返回判活函数与（可选）载荷探测函数：未配置探测令牌时两者都为 nil。
func newProber(cfg Config, slowRTT *slowRTTLogLimiter) (
	liveness func(ctx context.Context, gen *slotTransport) (alive, ok bool),
	probe func(ctx context.Context, slot *transportSlot) (speedBps float64, verdict probeVerdict),
) {
	if cfg.ProbeToken == "" {
		return nil, nil
	}
	p := &slotProber{
		serverURL: cfg.ServerURL,
		token:     cfg.ProbeToken,
		userAgent: cfg.UserAgent,
		slowRTT:   slowRTT,
	}
	// 同一端点也用于判活：HEAD 只花一个 RTT。
	return p.alive, p.probe
}

func newPoolTransport(cfg Config, sched scheduler, liveness func(context.Context, *slotTransport) (bool, bool), slowRTT *slowRTTLogLimiter) *poolTransport {
	ctx, cancel := context.WithCancel(context.Background())
	return &poolTransport{
		sched:      sched,
		serverURL:  cfg.ServerURL,
		userAgent:  cfg.UserAgent,
		protocol:   cfg.Protocol,
		onResponse: cfg.OnResponse,
		liveness:   liveness,
		slowRTT:    slowRTT,
		ctx:        ctx,
		cancel:     cancel,
	}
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

func (t *poolTransport) Open(ctx context.Context, req transport.OpenRequest) (transport.Attempt, error) {
	if err := t.stopErr(); err != nil {
		return nil, err
	}

	// 待机回来的第一个请求常在醒来后立刻到达，早于第一个健康周期，因此发现挂起不能
	// 只靠定时器。采样器与健康循环共享，谁先看到都只算一次。
	t.observeSuspend(time.Now())
	if err := t.stopErr(); err != nil {
		return nil, err
	}

	if !req.Probe {
		stats.RecordStreamOpened()
	}

	slot, events := t.sched.Acquire(acquireRequest{priority: req.HighPriority, probe: req.Probe})
	t.applySchedEvents(events, req)
	if !req.Probe {
		// 探针只占槽位防回收；业务流按优先级记录开流统计。
		if req.HighPriority {
			stats.RecordStreamOpenedPriority()
		} else {
			stats.RecordStreamOpenedBulk()
		}
	}
	releaseSlot := sync.OnceFunc(func() {
		if req.Probe {
			slot.releaseProbe()
			return
		}
		slot.releaseStream()
	})
	abortOpen := func(err error) error {
		releaseSlot()
		if !req.Probe {
			stats.RecordStreamClosed()
		}
		return err
	}

	// 复核放在槽位计数 +1 之后：复核期间该槽位算"在用"，不会被回收或退役摘掉。
	if slot.reverify.Load() {
		t.reverifySlot(ctx, slot)
	}
	if err := t.stopErr(); err != nil {
		return nil, abortOpen(err)
	}

	parentCtx := ctx
	baseCtx, cancel := context.WithCancel(parentCtx)
	evidence := &streamEvidence{}
	ctx = WithStreamEvidence(baseCtx, evidence)

	pr, pw := io.Pipe()

	var stream *poolStream
	external := &externalWatches{}
	doneOnce := sync.OnceFunc(func() {
		stream.releaseHeavy()
		releaseSlot()
		if !req.Probe {
			stats.RecordStreamClosed()
		}
		stream.cancelForTeardown()
		stream.finish()
		if !stream.retainsVerdictWatch() {
			stream.stopExternalWatches()
		}
	})

	stream = &poolStream{
		w:          pw,
		respReady:  make(chan struct{}),
		cancel:     cancel,
		done:       doneOnce,
		slot:       slot,
		probe:      req.Probe,
		liveness:   t.liveness,
		onResponse: t.onResponse,
		slowRTT:    t.slowRTT,
		startTime:  time.Now(),
		evidence:   evidence,
		external:   external,
		// 请求身份只用于日志归因，不参与调度或协议决策。
		endpoint: req.Endpoint,
		target:   req.Target,
	}
	// 身份由适配器在写出请求前经 GotConn 回报；没有它，失效只能按"这一代的当前连接"猜，
	// 同代重拨出的新连接会被连带关掉。
	stream.trace.GotConn = stream.noteConn

	// AfterFunc 只注册回调，不像每流一个 goroutine 那样常驻；等待所有者结论的流保留
	// 它们来观察父上下文/传输关闭，收尾完成时统一停止。
	stopTransportCancel := context.AfterFunc(t.ctx, stream.cancelFromExternal)
	external.add(stopTransportCancel)
	stopParentCancel := context.AfterFunc(parentCtx, stream.cancelFromExternal)
	external.add(stopParentCancel)

	url := t.serverURL + req.Endpoint
	httpReq, err := http.NewRequestWithContext(
		httptrace.WithClientTrace(ctx, &stream.trace), "POST", url, pr)
	if err != nil {
		external.stopAll()
		pw.Close() //nolint:errcheck
		cancel()
		return nil, abortOpen(err)
	}
	httpReq.Header.Set("User-Agent", t.userAgent)
	httpReq.Header.Set("Content-Type", "application/octet-stream")
	httpReq.Header.Set("Cache-Control", "no-store")
	if req.Salt != "" {
		httpReq.Header.Set(config.HeaderXES, req.Salt)
	}

	go func() {
		var (
			resp *http.Response
			err  error
		)
		for attempt := 0; ; attempt++ {
			// 池在提交这一刻取用；封存后的槽位不再接受新流，已通过入口检查的开流也不能
			// 在 Close 开始后继续拨号。
			gen := slot.acquireGeneration()
			if gen == nil {
				err = t.stopErr()
				if err == nil {
					err = errors.New("connpool: generation is not ready")
				}
				break
			}
			if serr := t.stopErr(); serr != nil {
				slot.releaseLease(gen)
				err = serr
				break
			}
			stream.gen.Store(gen)
			stream.beginAttempt(gen)
			resp, err = gen.pool.RoundTrip(httpReq)
			// 槽位刚被空闲回收/健康循环换代时，请求在池入口即被拒绝，body 尚未被读取；
			// 改投新一代重试，不能让已分配给流的槽位变成一次假的连接故障。
			if err != nil && attempt < maxRetiredGenRetries && errors.Is(err, transport.ErrPoolRetired) && t.stopErr() == nil {
				stream.endAttempt(true)
				continue
			}
			stream.endAttempt(false)
			break
		}
		// 外层重试与 RoundTrip 内部的重试都已结束，此后不会再经 GotConn 绑定替代令牌。
		stream.finishAttempts()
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
		// 质量探针只接受二进制载荷：网关或替代端点返回的 200 非载荷响应不能计为路径 goodput。
		if err == nil && req.Probe && !probeutil.IsPayloadContentType(resp.Header.Get("Content-Type")) {
			probeErr := &transport.ProbeContentTypeError{ContentType: resp.Header.Get("Content-Type")}
			_ = resp.Body.Close()
			resp = nil
			err = probeErr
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

// maxRetiredGenRetries 限制"入口被退役代拒绝后换新一代"的重试次数：每次重试都要求槽位
// 已经换代，正常一次即成功；上限只防病态的连续回收把 goroutine 钉在循环里。
const maxRetiredGenRetries = 3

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
	if verifyCtx.Err() != nil {
		// 探测自身的预算到期不是连接失效的证据：本次没有结论，既不换代也不关连接。
		log.Debug("[TRANSPORT] suspend reverify: probe budget exhausted, keeping connection",
			"slot", slot.idx,
			"active_streams", slot.active.Load())
		return
	}
	if !known {
		return
	}
	if !slot.isCurrentActive(gen) {
		log.Info("[TRANSPORT] suspend reverify: generation retired during the probe",
			"slot", slot.idx,
			"active_streams", slot.active.Load())
		return
	}
	if alive {
		stats.RecordSuspendReverifyAlive()
		log.Debug("[TRANSPORT] suspend reverify: connection still usable",
			"slot", slot.idx,
			"active_streams", slot.active.Load())
		return
	}
	if probed == nil {
		if slot.invalidatePool(gen, "suspend reverify failed") {
			stats.RecordSuspendReverifyReplaced()
		}
		return
	}
	if gen.conn.Load() != probed {
		// 复核期间 net/http 在同一代里重拨了一条并顶替了身份（流数到限、tooIdle、GOAWAY 后
		// MarkDead 都会）：本轮 HEAD 未必跑在开始时的那条连接上，不硬关任何一条旧连接，
		// 只清掉嫌疑，槽位已经由替代连接自愈。
		log.Info("[TRANSPORT] suspend reverify: connection replaced during the probe",
			"slot", slot.idx,
			"active_streams", slot.active.Load())
		return
	}
	if slot.invalidateConnIf(gen, probed, "suspend reverify failed") {
		stats.RecordSuspendReverifyReplaced()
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
	t.appendGrowEvent(diag.GrowEvent{
		Pool:     pool,
		Live:     int(live),
		Endpoint: req.Endpoint,
		Target:   req.Target,
	})
}

// applySchedEvents 在调度器锁外执行策略交出的副作用：增长记账、空闲回收与旧代收尾。
// req 只用于给当前请求触发的 h2 增长事件补充归因字段。
func (t *poolTransport) applySchedEvents(events []schedEvent, req transport.OpenRequest) {
	for _, ev := range events {
		switch ev := ev.(type) {
		case growEvent:
			if ev.attributed {
				if ev.pool == "priority" {
					stats.RecordSlotGrownPriority()
				} else {
					stats.RecordSlotGrownBulk()
				}
				log.Info("[TRANSPORT] slot grown",
					"pool", ev.pool,
					"live", ev.live,
					"endpoint", req.Endpoint,
					"proto", protoOfEndpoint(req.Endpoint),
					"target", req.Target,
					"priority", req.HighPriority)
				t.recordGrowEvent(ev.pool, int32(ev.live), req)
				continue
			}
			stats.RecordSlotGrownH3()
			log.Info("[TRANSPORT] h3 slot grown", "reason", ev.reason, "slot", ev.slotIdx, "live", ev.live)
			t.appendGrowEvent(diag.GrowEvent{Pool: t.protocol, Live: ev.live, Reason: ev.reason})
		case schedLogEvent:
			if ev.level == schedLogInfo {
				log.Info(ev.msg, ev.args...)
			} else {
				log.Debug(ev.msg, ev.args...)
			}
		case schedStatEvent:
			switch ev.kind {
			case statConnRotated:
				stats.RecordConnRotated()
			case statSlotRetiredDegraded:
				stats.RecordSlotRetiredDegraded()
			case statPriorityFallback:
				stats.RecordPriorityFallback()
			case statBulkFallback:
				stats.RecordBulkFallback()
			case statTierExpiring:
				stats.RecordTierExpiring()
			case statTierHeavy:
				stats.RecordTierHeavy()
			case statTierDegraded:
				stats.RecordTierDegraded()
			case statTierRetiringSkipped:
				stats.RecordTierRetiringSkipped()
			}
		case rotateGenEvent:
			ev.slot.rotateIdleGeneration(ev.gen, ev.connSeq, ev.seq)
		case retireGenEvent:
			if ev.rotated {
				stats.RecordConnRotated()
			}
			ev.gen.slot.finalizeRetiredGen(ev.gen)
		case healthProbeEvent:
			ev.health.probeSlot(ev.idx, ev.slot, ev.now)
		}
	}
}

func (t *poolTransport) appendGrowEvent(ev diag.GrowEvent) {
	ev.Time = time.Now()
	t.growMu.Lock()
	defer t.growMu.Unlock()
	t.growEvents = append(t.growEvents, ev)
	if len(t.growEvents) > transport.MaxGrowEvents {
		t.growEvents = append([]diag.GrowEvent(nil), t.growEvents[len(t.growEvents)-transport.MaxGrowEvents:]...)
	}
}

func (t *poolTransport) CloseIdle() {
	t.applySchedEvents(t.sched.CloseIdle(), transport.OpenRequest{})
}

func (t *poolTransport) Cutover() bool {
	if t.stopErr() != nil {
		return false
	}
	t.applySchedEvents(t.sched.Cutover(), transport.OpenRequest{})
	return t.stopErr() == nil
}

func (t *poolTransport) Stats() transport.TransportStats {
	snap := t.sched.Snapshot()
	var ts transport.TransportStats
	if t.protocol == config.ProtocolH3 {
		// 中性池视图只有一个 primary 项，输出边界再映射到旧字段与 JSON 键。
		if len(snap.Pools) > 0 {
			p := snap.Pools[0]
			ts.Conns = p.Conns
			ts.PriorityConns = p.Conns
			ts.ActiveStreams = p.Active
			ts.PriorityActiveStreams = p.Active
			ts.PriorityConnsStatus = p.Status
			ts.H3Conns = p.Conns
			ts.H3ActiveStreams = p.Active
			ts.H3ConnsStatus = p.Status
		}
		// h3 的连接与流单独计数：运维看到 H3Conns 才知道流量真的在 QUIC 上。
		ts.H3State = diag.H3StateActive
		ts.H3Congestion = t.h3CongestionStats()
	} else if len(snap.Pools) >= 2 {
		priority, bulk := snap.Pools[0], snap.Pools[1]
		ts.Conns = priority.Conns + bulk.Conns
		ts.PriorityConns = priority.Conns
		ts.BulkConns = bulk.Conns
		ts.ActiveStreams = priority.Active + bulk.Active
		ts.PriorityActiveStreams = priority.Active
		ts.BulkActiveStreams = bulk.Active
		ts.PriorityConnsStatus = priority.Status
		ts.BulkConnsStatus = bulk.Status
	}

	t.growMu.Lock()
	for _, v := range slices.Backward(t.growEvents) {
		v.Time = v.Time.In(config.ChinaLocation())
		ts.GrowEvents = append(ts.GrowEvents, v)
	}
	t.growMu.Unlock()
	return ts
}

// h3CongestionStats 取第一个报了快照的存活槽位，优先非到期槽位：轮换排空期间到期槽位仍
// 留在数组前部，真正在跑的是尾部的继任者，而老连接上挂一条长流就能把这个窗口拖到分钟级。
func (t *poolTransport) h3CongestionStats() *diag.CongestionStats {
	// 已缩出活跃区间的槽位在 drop 时已换成空的新一代，不会上报旧连接的拥塞快照。
	slots := t.sched.Slots()
	for _, skipExpiring := range []bool{true, false} {
		for _, slot := range slots {
			if skipExpiring && slot.expiring.Load() {
				continue
			}
			pool := slot.pool()
			if pool == nil {
				continue
			}
			reporter, ok := pool.(CongestionReporter)
			if !ok {
				continue
			}
			if cs, ok := reporter.CongestionStats(); ok {
				return &cs
			}
		}
	}
	return nil
}

func (t *poolTransport) Close() error {
	t.closeOnce.Do(func() {
		t.closing.Store(true)
		if t.cancel != nil {
			t.cancel()
		}
		// 必须遍历全部槽位而不是活跃区间：shrink/退役把槽位移出活跃区间后仍持有这一代的池。
		// sealAll 与换代在同一把锁下串行，返回槽位拥有的全部未关闭代；closeGen 统一关闭
		// 并等待并发已开始的关闭完成。
		var err error
		for _, s := range t.sched.Slots() {
			for _, gen := range s.sealAll() {
				if cerr := s.closeGen(gen); cerr != nil && err == nil {
					err = cerr
				}
			}
		}
		t.closeErr = err
	})
	return t.closeErr
}

func (t *poolTransport) stopErr() error {
	if t.ctx != nil {
		if err := t.ctx.Err(); err != nil {
			return err
		}
	}
	if t.closing.Load() {
		return context.Canceled
	}
	return nil
}

var _ transport.Transport = (*poolTransport)(nil)

// ServerAddr 实现 transport.ServerAddrDescriber：握手失败日志据此归因到具体服务器。
func (t *poolTransport) ServerAddr() string { return t.serverURL }
