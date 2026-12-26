package genpool

import (
	"context"
	"errors"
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
// connections, redials and socket teardown belong to the generation adapter.
type Transport struct {
	serverURL  string
	userAgent  string
	probeToken string
	protocol   string
	onResponse func(*http.Response)
	pools      []namedPool

	growMu     sync.Mutex
	growEvents []diag.GrowEvent

	admitMu   sync.Mutex
	openWG    sync.WaitGroup
	closed    atomic.Bool
	closeOnce sync.Once
	closeDone chan struct{}
	closeErr  error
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
	return &Transport{
		serverURL: cfg.ServerURL, userAgent: cfg.UserAgent, probeToken: cfg.ProbeToken,
		protocol: config.ProtocolH2, onResponse: cfg.OnResponse, pools: pools, closeDone: make(chan struct{}),
	}, nil
}

func NewH3(cfg Config) (transport.Transport, error) {
	if cfg.Pool.NewGeneration == nil {
		return nil, errors.New("genpool: h3 factory is required")
	}
	return &Transport{
		serverURL: cfg.ServerURL, userAgent: cfg.UserAgent, probeToken: cfg.ProbeToken,
		protocol: config.ProtocolH3, onResponse: cfg.OnResponse,
		pools:     []namedPool{{name: "primary", pool: newPool(cfg.Pool)}},
		closeDone: make(chan struct{}),
	}, nil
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

	idx := 0
	if len(t.pools) > 1 && !req.HighPriority {
		idx = 1
	}
	np := t.pools[idx]
	lease, created, err := np.pool.Acquire(ctx, req.Probe)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	if created {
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
		respReady: make(chan struct{}),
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
		ts.H3State = diag.H3StateActive
		ts.H3Congestion = t.h3Congestion()
	} else {
		priority := t.pools[0].pool.Snapshot()
		ts.PriorityActiveStreams = priority.Active
		ts.PriorityConns = priority.Conns
		ts.PriorityConnsStatus = formatStatus(priority)
		if len(t.pools) > 1 {
			bulk := t.pools[1].pool.Snapshot()
			ts.BulkActiveStreams = bulk.Active
			ts.BulkConns = bulk.Conns
			ts.BulkConnsStatus = formatStatus(bulk)
		}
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
		status := "idle"
		if g.Active > 0 {
			status = "active"
		}
		if g.Sealed {
			status = "expiring"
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
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		rejectErr := &transport.HandshakeRejectedError{StatusCode: resp.StatusCode, Status: resp.Status}
		_ = resp.Body.Close()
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

// connAlive checks whether the same logical generation can still complete a
// request. It deliberately does not claim anything about one physical socket
// when the adapter may redial internally.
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

var _ transport.Transport = (*Transport)(nil)
var _ transport.ServerAddrDescriber = (*Transport)(nil)
