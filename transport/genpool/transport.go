package genpool

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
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

const closeTimeout = 30 * time.Second

// H2Config configures the two isolated h2 capacity bands.
type H2Config struct {
	Priority   PoolConfig
	Bulk       PoolConfig
	ServerURL  string
	UserAgent  string
	ProbeToken string
	OnResponse func(*http.Response)
}

// Config configures the single h3 capacity band.
type Config struct {
	Pool       PoolConfig
	ServerURL  string
	UserAgent  string
	ProbeToken string
	OnResponse func(*http.Response)
}

type namedPool struct {
	name string
	pool *pool
}

// Transport implements transport.Transport with logical generations. Physical
// connections and socket teardown belong to the generation adapter; one
// generation permits one physical connection.
type Transport struct {
	serverURL  string
	userAgent  string
	probeToken string
	protocol   string
	onResponse func(*http.Response)
	pools      []namedPool
	path       *pathGuard

	growMu     sync.Mutex
	growEvents []diag.GrowEvent

	admitMu   sync.Mutex
	openWG    sync.WaitGroup
	closed    atomic.Bool
	closeOnce sync.Once
	closeDone chan struct{}
	closeErr  error

	slowMu        sync.Mutex
	slowObservers map[*slowObserver]struct{}
}

type slowObserver struct {
	fn func(transport.SlowEvidenceKind)
}

// OnSlowEvidence 注册 h2 慢证据观察者（被动采样疑似或同代探针确认降级）；返回的 stop 幂等。
// fn 可能在数据面读路径或探针 goroutine 中同步调用，必须快速返回，不能等待网络或关闭操作。
func (t *Transport) OnSlowEvidence(fn func(transport.SlowEvidenceKind)) func() {
	if fn == nil {
		return func() {}
	}
	obs := &slowObserver{fn: fn}
	t.slowMu.Lock()
	if t.slowObservers == nil {
		t.slowObservers = make(map[*slowObserver]struct{})
	}
	t.slowObservers[obs] = struct{}{}
	t.slowMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			t.slowMu.Lock()
			delete(t.slowObservers, obs)
			t.slowMu.Unlock()
		})
	}
}

func (t *Transport) notifySlowEvidence(kind transport.SlowEvidenceKind) {
	t.slowMu.Lock()
	observers := make([]*slowObserver, 0, len(t.slowObservers))
	for obs := range t.slowObservers {
		observers = append(observers, obs)
	}
	t.slowMu.Unlock()
	for _, obs := range observers {
		obs.fn(kind)
	}
}

func NewH2(cfg H2Config) (transport.Transport, error) {
	if cfg.Priority.NewGeneration == nil {
		return nil, errors.New("genpool: h2 priority factory is required")
	}
	priority := newPool(cfg.Priority)
	pools := []namedPool{{name: "priority", pool: priority}}
	if cfg.Bulk.NewGeneration != nil {
		pools = append(pools, namedPool{name: "bulk", pool: newPool(cfg.Bulk)})
	}
	t := &Transport{
		serverURL: cfg.ServerURL, userAgent: cfg.UserAgent, probeToken: cfg.ProbeToken,
		protocol: config.ProtocolH2, onResponse: cfg.OnResponse, pools: pools, closeDone: make(chan struct{}),
	}
	t.path = newPathGuard(pathConfig{Clock: cfg.Priority.Clock, Probe: t.pathProbe()})
	for i := range t.pools {
		t.pools[i].pool.degradedProbe = t.probeDegraded
		t.pools[i].pool.onSlowEvidence = t.notifySlowEvidence
	}
	return t, nil
}

func NewH3(cfg Config) (transport.Transport, error) {
	if cfg.Pool.NewGeneration == nil {
		return nil, errors.New("genpool: h3 factory is required")
	}
	t := &Transport{
		serverURL: cfg.ServerURL, userAgent: cfg.UserAgent, probeToken: cfg.ProbeToken,
		protocol: config.ProtocolH3, onResponse: cfg.OnResponse,
		pools:     []namedPool{{name: "primary", pool: newPool(cfg.Pool)}},
		closeDone: make(chan struct{}),
	}
	t.path = newPathGuard(pathConfig{Clock: cfg.Pool.Clock, Probe: t.pathProbe()})
	return t, nil
}

func (t *Transport) pathProbe() func(context.Context) pathProbeOutcome {
	if t.probeToken == "" || len(t.pools) == 0 {
		return nil
	}
	return t.probePath
}

// ConfirmPath 让恢复任务触发或加入路径门的确认探针；路径门由本传输独占。
func (t *Transport) ConfirmPath(ctx context.Context) bool {
	if t.closed.Load() {
		return false
	}
	return t.path.confirm(ctx)
}

func (t *Transport) Open(ctx context.Context, req transport.OpenRequest) (transport.Attempt, error) {
	t.admitMu.Lock()
	if t.closed.Load() {
		t.admitMu.Unlock()
		return nil, context.Canceled
	}
	t.openWG.Add(1)
	t.admitMu.Unlock()
	defer t.openWG.Done()
	if err := t.path.beforeOpen(ctx); err != nil {
		return nil, err
	}

	idx := 0
	if len(t.pools) > 1 && !req.HighPriority {
		idx = 1
	}
	np := t.pools[idx]
	lease, created, err := np.pool.acquire(ctx, req.Probe, req.Target)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	if created && !req.Probe {
		t.recordGrow(np.name, len(np.pool.Snapshot().Generations), req)
	}
	if !req.Probe {
		stats.RecordStreamOpened()
		if req.HighPriority {
			stats.RecordStreamOpenedPriority()
		} else {
			stats.RecordStreamOpenedBulk()
		}
	}
	stream, err := t.newStream(ctx, lease, req)
	if err != nil {
		lease.Release()
		if !req.Probe {
			stats.RecordStreamClosed()
		}
		return nil, err
	}
	return stream, nil
}

func (t *Transport) newStream(ctx context.Context, lease *Lease, req transport.OpenRequest) (*stream, error) {
	streamCtx, cancel := context.WithCancel(ctx)
	pr, pw := io.Pipe()
	url := t.serverURL + req.Endpoint
	httpReq, err := http.NewRequestWithContext(streamCtx, http.MethodPost, url, pr)
	if err != nil {
		cancel()
		_ = pw.Close()
		return nil, err
	}
	httpReq.Header.Set("User-Agent", t.userAgent)
	httpReq.Header.Set("Content-Type", "application/octet-stream")
	httpReq.Header.Set("Cache-Control", "no-store")
	if req.Salt != "" {
		httpReq.Header.Set(config.HeaderXES, req.Salt)
	}
	s := &stream{
		t: t, lease: lease, req: httpReq, pw: pw, cancel: cancel, probe: req.Probe,
		respReady: make(chan struct{}), startedAt: lease.pool.clock.Now(),
	}
	go s.run()
	return s, nil
}

func (t *Transport) CloseIdle() {
	for i := range t.pools {
		t.pools[i].pool.closeIdle()
	}
}

func (t *Transport) Close() error {
	t.closeOnce.Do(func() {
		t.admitMu.Lock()
		t.closed.Store(true)
		t.admitMu.Unlock()
		t.path.close()
		for i := range t.pools {
			t.pools[i].pool.stopAdmission()
		}
		t.openWG.Wait()
		ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
		defer cancel()
		for i := range t.pools {
			if err := t.pools[i].pool.Close(ctx); err != nil && t.closeErr == nil {
				t.closeErr = err
			}
		}
		close(t.closeDone)
	})
	<-t.closeDone
	return t.closeErr
}

func (t *Transport) ServerAddr() string { return t.serverURL }

func (t *Transport) Stats() transport.TransportStats {
	var ts transport.TransportStats
	if t.protocol == config.ProtocolH3 {
		snap := t.pools[0].pool.Snapshot()
		ts.ActiveStreams = snap.Active
		ts.Conns = snap.Conns
		ts.PriorityActiveStreams = snap.Active
		ts.PriorityConns = snap.Conns
		ts.PriorityConnsStatus = formatStatus(snap)
		ts.H3ActiveStreams = snap.Active
		ts.H3Conns = snap.Conns
		ts.H3ConnsStatus = ts.PriorityConnsStatus
		ts.H3ExpiringTargets = formatExpiringTargets(snap)
		ts.H3State = diag.H3StateActive
		ts.H3Congestion = t.h3Congestion()
	} else {
		priority := t.pools[0].pool.Snapshot()
		ts.PriorityActiveStreams = priority.Active
		ts.PriorityConns = priority.Conns
		ts.PriorityConnsStatus = formatStatus(priority)
		var bulk *Snapshot
		if len(t.pools) > 1 {
			snap := t.pools[1].pool.Snapshot()
			bulk = &snap
			ts.BulkActiveStreams = snap.Active
			ts.BulkConns = snap.Conns
			ts.BulkConnsStatus = formatStatus(snap)
		}
		ts.H2ExpiringTargets = formatH2ExpiringTargets(priority, bulk)
		ts.Conns = ts.PriorityConns + ts.BulkConns
		ts.ActiveStreams = ts.PriorityActiveStreams + ts.BulkActiveStreams
	}
	t.growMu.Lock()
	for i := range slices.Backward(t.growEvents) {
		ev := t.growEvents[i]
		ev.Time = ev.Time.In(config.ChinaLocation())
		ts.GrowEvents = append(ts.GrowEvents, ev)
	}
	t.growMu.Unlock()
	return ts
}

func (t *Transport) h3Congestion() *diag.CongestionStats {
	if len(t.pools) == 0 {
		return nil
	}
	for _, rt := range t.pools[0].pool.runtimes() {
		reporter, ok := rt.(interface {
			CongestionStats() (diag.CongestionStats, bool)
		})
		if !ok {
			continue
		}
		if snap, ok := reporter.CongestionStats(); ok {
			return &snap
		}
	}
	return nil
}

func (t *Transport) recordGrow(name string, live int, req transport.OpenRequest) {
	switch t.protocol {
	case config.ProtocolH3:
		stats.RecordSlotGrownH3()
	default:
		if name == "priority" {
			stats.RecordSlotGrownPriority()
		} else {
			stats.RecordSlotGrownBulk()
		}
	}
	log.Info("[TRANSPORT] slot grown", "proto", t.protocol, "pool", name, "live", live, "target", req.Target)
	ev := diag.GrowEvent{Pool: name, Live: live, Endpoint: req.Endpoint, Target: req.Target, Time: time.Now()}
	if t.protocol == config.ProtocolH3 {
		ev.Reason = "crowding"
		ev.Pool = t.protocol
	}
	t.growMu.Lock()
	t.growEvents = append(t.growEvents, ev)
	if len(t.growEvents) > transport.MaxGrowEvents {
		t.growEvents = append([]diag.GrowEvent(nil), t.growEvents[len(t.growEvents)-transport.MaxGrowEvents:]...)
	}
	t.growMu.Unlock()
}

func formatStatus(snap Snapshot) string {
	gens := append([]GenSnapshot(nil), snap.Generations...)
	for i := 1; i < len(gens); i++ {
		for j := i; j > 0 && gens[j].Index < gens[j-1].Index; j-- {
			gens[j], gens[j-1] = gens[j-1], gens[j]
		}
	}
	var b strings.Builder
	b.WriteByte('[')
	for i, g := range gens {
		if i > 0 {
			b.WriteString(", ")
		}
		var flags []string
		if g.Heavy > 0 {
			flags = append(flags, "heavy")
		}
		if g.Degraded {
			flags = append(flags, "degraded")
		}
		if g.Sealed {
			flags = append(flags, "expiring")
		}
		status := "idle"
		if g.Active > 0 {
			status = "active"
		}
		if len(flags) > 0 {
			status = strings.Join(flags, "+")
		}
		b.WriteString(strconv.Itoa(g.Index))
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(g.Active))
		b.WriteByte(':')
		b.WriteString(status)
	}
	b.WriteByte(']')
	return b.String()
}

// formatExpiringTargets 列出已封存代上仍未结束的业务流目标，同一目标多条流各列一项。
func formatExpiringTargets(snap Snapshot) string {
	return joinTargetEntries(expiringTargetEntries("", snap))
}

// formatH2ExpiringTargets 合并 priority/bulk 两个池的条目并加池名前缀；两个池的代号各自从 0 开始。
func formatH2ExpiringTargets(priority Snapshot, bulk *Snapshot) string {
	entries := expiringTargetEntries("priority", priority)
	if bulk != nil {
		entries = append(entries, expiringTargetEntries("bulk", *bulk)...)
	}
	return joinTargetEntries(entries)
}

// expiringTargetEntries 返回已封存代上仍未结束业务流的目标条目 "<index>:<target>"；
// prefix 非空时前置 "<prefix>:"。
func expiringTargetEntries(prefix string, snap Snapshot) []string {
	gens := append([]GenSnapshot(nil), snap.Generations...)
	slices.SortFunc(gens, func(a, b GenSnapshot) int { return a.Index - b.Index })
	var entries []string
	for _, g := range gens {
		if !g.Sealed {
			continue
		}
		for _, target := range g.Targets {
			entry := strconv.Itoa(g.Index) + ":" + target
			if prefix != "" {
				entry = prefix + ":" + entry
			}
			entries = append(entries, entry)
		}
	}
	return entries
}

func joinTargetEntries(entries []string) string {
	if len(entries) == 0 {
		return ""
	}
	return "[" + strings.Join(entries, ", ") + "]"
}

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

func (t *Transport) runRoundTrip(req *http.Request, lease *Lease, probe bool) (*http.Response, error) {
	resp, err := lease.RoundTrip(req)
	if err != nil {
		return nil, t.observeStreamError(lease, err)
	}
	if resp.StatusCode != http.StatusOK {
		rejectErr := &transport.HandshakeRejectedError{StatusCode: resp.StatusCode, Status: resp.Status}
		_ = resp.Body.Close()
		if transport.IsHandshakeTimeout(rejectErr) {
			// 服务端已收到请求头却等不到首记录，说明这条连接的首记录发送路径已经失效；
			// 只结束当前流会让后续新流继续落回同一代，必须封存本代。
			lease.Retire(false)
		}
		return nil, rejectErr
	}
	if isWebPageResponse(resp.Header.Get("Content-Type")) {
		pageErr := &transport.ServerAnsweredWithPageError{ContentType: resp.Header.Get("Content-Type")}
		_ = resp.Body.Close()
		return nil, pageErr
	}
	if probe && !probeutil.IsPayloadContentType(resp.Header.Get("Content-Type")) {
		probeErr := &transport.ProbeContentTypeError{ContentType: resp.Header.Get("Content-Type")}
		_ = resp.Body.Close()
		return nil, probeErr
	}
	return resp, nil
}

// observeStreamError 把适配器确认的连接级错误留在传输层：封存这一代、触发路径探针；
// 上层保留 ConnectionFailureError 标记，只有路径探针确认不可用时才追加 ErrPathUnavailable，
// 避免 failover 凭单流错误直接切路径。
func (t *Transport) observeStreamError(lease *Lease, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, transport.ErrPoolRetired) || errors.Is(err, transport.ErrDialRetired) {
		lease.Retire(false)
		return err
	}
	if transport.IsConnectionFailure(err) || errors.Is(err, transport.ErrInternalDialTimeout) {
		t.path.noteFailure()
		lease.Retire(false)
		if t.path.isDown() {
			return fmt.Errorf("%w: %w", transport.ErrPathUnavailable, err)
		}
		return err
	}
	return err
}

// connAlive checks whether the same logical generation can still complete a
// request; with one physical connection per generation the result is attributed
// to that generation.
func (t *Transport) connAlive(ctx context.Context, lease *Lease) (alive, ok bool) {
	if t.probeToken == "" || ctx.Err() != nil {
		return false, false
	}
	req, err := probeutil.HTTPRequest(ctx, http.MethodHead, t.serverURL, config.EndpointProbe, t.probeToken, t.userAgent)
	if err != nil {
		return false, false
	}
	stats.RecordSlotProbeHead()
	resp, err := lease.RoundTrip(req)
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, transport.ErrPoolRetired) || errors.Is(err, transport.ErrDialRetired) {
			return false, false
		}
		return false, true
	}
	_ = resp.Body.Close()
	return ctx.Err() == nil, ctx.Err() == nil
}

// probePath 只用“能否拿到任意 HTTP 响应”确认路径存活；状态码、探针能力与内容类型
// 属于质量/配置结论，不能把一次配置错误升级成路径故障。
func (t *Transport) probePath(ctx context.Context) pathProbeOutcome {
	lease, err := t.pools[0].pool.acquireFreshProbe(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return pathProbeInconclusive
		}
		return pathProbeInconclusive
	}
	defer lease.Release()
	req, err := probeutil.HTTPRequest(ctx, http.MethodHead, t.serverURL, config.EndpointProbe, t.probeToken, t.userAgent)
	if err != nil {
		_ = lease.Retire(false)
		return pathProbeInconclusive
	}
	stats.RecordSlotProbeHead()
	resp, err := lease.RoundTrip(req)
	if err != nil {
		_ = lease.Retire(false)
		if errors.Is(ctx.Err(), context.Canceled) ||
			errors.Is(err, transport.ErrPoolRetired) || errors.Is(err, transport.ErrDialRetired) {
			return pathProbeInconclusive
		}
		return pathProbeUnreachable
	}
	_ = resp.Body.Close()
	if !t.pools[0].pool.promoteProbe(lease.gen) {
		_ = lease.Retire(false)
	}
	return pathProbeReachable
}

var _ transport.Transport = (*Transport)(nil)
var _ transport.ServerAddrDescriber = (*Transport)(nil)
var _ transport.PathConfirmer = (*Transport)(nil)
