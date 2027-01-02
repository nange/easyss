package genpool

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport"
)

var errPoolClosed = errors.New("genpool: generation pool is closed")

// Generation is a logical connection pool owned by an adapter. Its physical
// connection and socket cleanup stay inside the adapter; one generation permits
// one physical connection.
type Generation interface {
	http.RoundTripper
	Close() error
}

// Timer is the subset of time.Timer needed by the deadline scheduler.
type Timer interface {
	Stop() bool
}

// Clock is injected by tests; the real implementation uses time.
type Clock interface {
	Now() time.Time
	AfterFunc(time.Duration, func()) Timer
}

type realClock struct{}

func (realClock) Now() time.Time                            { return time.Now() }
func (realClock) AfterFunc(d time.Duration, f func()) Timer { return time.AfterFunc(d, f) }

// PoolConfig describes one capacity band. NewGeneration must be cheap and
// must not block or invoke callbacks because it runs under the pool owner.
type PoolConfig struct {
	NewGeneration      func() Generation
	MaxGenerations     int
	MaxLiveGenerations int
	GrowAt             int
	IdleTimeout        time.Duration
	MaxLifetime        time.Duration
	MaxBytes           int64
	Clock              Clock
	// EnableHeavy/EnableDegraded 只由 h2 适配器打开；h3 使用独立的 QUIC 拥塞控制。
	EnableHeavy    bool
	EnableDegraded bool
}

type genState uint8

const (
	genActive genState = iota
	genDraining
	genClosing
	genClosed
)

type generation struct {
	id    uint64
	index int
	rt    Generation
	done  chan struct{}

	state     genState
	sealed    atomic.Bool
	probeOnly bool // 路径确认探针创建；确认成功前不参与普通业务调度。
	leases    int
	business  int
	probes    int
	// targets 是本代仍活跃的业务流按目标 "host:port" 的计数，探针流不记入；由 p.mu 保护。
	targets     map[string]int
	startedAt   time.Time
	expiresAt   time.Time
	idleAt      time.Time
	bytes       atomic.Int64
	closeCalled bool
	// retireDegraded 只在真正启动 Close 时记一次 degraded 退役统计。
	retireDegraded bool

	// heavy 是仍活跃的 heavy 流数；degraded 是 h2 连接级慢速结论，只影响调度。
	heavy    atomic.Int32
	degraded atomic.Bool
	healthMu sync.Mutex
	recv     int64
	sampling bool
	lastRecv int64
	lastAt   time.Time
	low      int
	suspect  bool
	// slowLow/slowNotified/slowHealthySeen 属于上报 failover 的 slow 疑似通道：本轮 heavy
	// 采样先见到健康吞吐后，连续低于慢速门槛才每代上报一次，不参与 degraded 的怀疑与封存判定。
	slowLow         int
	slowNotified    bool
	slowHealthySeen bool

	probeInFlight  bool
	probeSlow      int
	probeBackoff   int
	lastProbeAt    time.Time
	probeHoldUntil time.Time
	stallTimer     Timer
	stallSeq       uint64
}

// Lease pins one stream to one logical generation. A lease is acquired before
// I/O and released only after the adapter's RoundTrip and response body are done.
type Lease struct {
	pool  *pool
	gen   *generation
	probe bool
	// target 是业务流的代理目标 "host:port"，空串表示调用方未提供；释放时据此扣减代的目标计数。
	target string
	once   sync.Once
}

func (l *Lease) RoundTrip(req *http.Request) (*http.Response, error) {
	if l == nil || l.gen == nil {
		return nil, errPoolClosed
	}
	return l.gen.rt.RoundTrip(req)
}

func (l *Lease) Release() {
	if l == nil {
		return
	}
	l.once.Do(func() { l.pool.release(l) })
}

// Retire seals this lease's generation for new acquisitions. It does not wait
// for existing leases; force closes the adapter immediately.
func (l *Lease) Retire(force bool) bool {
	if l == nil || l.pool == nil || l.gen == nil {
		return false
	}
	l.pool.retire(l.gen, force)
	return true
}

func (l *Lease) Draining() bool {
	return l != nil && l.gen != nil && l.gen.sealed.Load()
}

func (l *Lease) AddBytes(n int64) {
	if l != nil && l.gen != nil && n > 0 && !l.probe {
		l.gen.bytes.Add(n)
	}
}

// AddReadBytes 单独记录下行字节：总量仍进入字节预算，h2 的健康采样只看下行吞吐。
func (l *Lease) AddReadBytes(n int64) {
	if l != nil && l.gen != nil && l.pool != nil && n > 0 && !l.probe {
		l.gen.bytes.Add(n)
		l.pool.noteRead(l.gen, n)
	}
}

func (l *Lease) GenerationIndex() int {
	if l == nil || l.gen == nil {
		return -1
	}
	return l.gen.index
}

type pool struct {
	cfg   PoolConfig
	clock Clock
	mu    sync.Mutex
	// changed 在存活代集合变化时关闭并重建，Acquire 在达到硬上限时等待它。
	changed chan struct{}

	gens   []*generation
	closed bool
	nextID uint64
	// degradedProbe 由 h2 Transport 注入；nil 表示无法主动确认，不得仅凭被动采样降级。
	degradedProbe            degradedProbeFunc
	degradedProbeUnsupported atomic.Bool
	// onSlowEvidence 在该池某代上报 slow 疑似或确认降级时回调；由 Transport 注入，nil 表示不通知。
	onSlowEvidence func(transport.SlowEvidenceKind)
	probeWG        sync.WaitGroup
	timer          Timer
	timerSeq       uint64
	closeErr       error
}

func newPool(cfg PoolConfig) *pool {
	if cfg.MaxGenerations < 1 {
		cfg.MaxGenerations = 1
	}
	if cfg.GrowAt < 1 {
		cfg.GrowAt = 1
	}
	if cfg.MaxLiveGenerations < cfg.MaxGenerations {
		cfg.MaxLiveGenerations = 2 * cfg.MaxGenerations
	}
	if cfg.Clock == nil {
		cfg.Clock = realClock{}
	}
	return &pool{cfg: cfg, clock: cfg.Clock, changed: make(chan struct{})}
}

// Acquire returns a lease on an active generation. Sealing and lease
// acquisition happen under the same lock, so either the lease belongs to the
// retiring generation or it lands on its successor.
func (p *pool) Acquire(ctx context.Context, probe bool) (*Lease, bool, error) {
	return p.acquire(ctx, probe, "")
}

// acquire 额外记录业务流的代理目标，供统计摘要列出已封存代上仍未结束的流。
func (p *pool) acquire(ctx context.Context, probe bool, target string) (*Lease, bool, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, false, errPoolClosed
		}
		p.expireLocked(p.clock.Now())

		active := p.activeLocked()
		var chosen *generation
		created := false
		if len(active) == 0 {
			if len(p.gens) >= p.cfg.MaxLiveGenerations {
				changed := p.changed
				p.mu.Unlock()
				select {
				case <-ctx.Done():
					return nil, false, ctx.Err()
				case <-changed:
					continue
				}
			}
			chosen = p.newGenerationLocked()
			created = true
		} else {
			var room, healthyBusy, heavyFallback *generation
			for _, g := range active {
				degraded := !probe && p.cfg.EnableDegraded && g.degraded.Load()
				if degraded {
					continue
				}
				heavy := !probe && p.cfg.EnableHeavy && g.heavy.Load() > 0
				if heavy {
					if heavyFallback == nil || g.leases < heavyFallback.leases {
						heavyFallback = g
					}
					continue
				}
				if g.business < p.cfg.GrowAt {
					if room == nil || g.leases < room.leases {
						room = g
					}
				} else if healthyBusy == nil || g.leases < healthyBusy.leases {
					healthyBusy = g
				}
			}
			canGrow := !probe && len(active) < p.cfg.MaxGenerations && len(p.gens) < p.cfg.MaxLiveGenerations
			switch {
			case room != nil:
				chosen = room
			case canGrow:
				chosen = p.newGenerationLocked()
				created = true
			case healthyBusy != nil:
				chosen = healthyBusy
			default:
				chosen = heavyFallback
				if heavyFallback != nil {
					stats.RecordTierHeavy()
				}
			}
		}
		if chosen == nil {
			changed := p.changed
			p.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, false, ctx.Err()
			case <-changed:
				continue
			}
		}
		p.takeLeaseLocked(chosen, probe, target)
		p.mu.Unlock()
		return &Lease{pool: p, gen: chosen, probe: probe, target: target}, created, nil
	}
}

func (p *pool) takeLeaseLocked(g *generation, probe bool, target string) {
	if g.leases == 0 {
		g.idleAt = time.Time{}
	}
	g.leases++
	if probe {
		g.probes++
	} else {
		g.business++
		if target != "" {
			if g.targets == nil {
				g.targets = make(map[string]int)
			}
			g.targets[target]++
		}
	}
	p.rescheduleLocked()
}

// noteRead 是 h2 专用的保守降级采样：只在有 heavy 流、读取持续发生且相邻样本间隔
// 不超过两个健康周期时评估吞吐。读取停顿或长间隔直接重设基线；低于 80KB/s 的低吞吐
// 只产生怀疑，必须由同代 /v3/probe 主动确认，不能仅凭应用层吞吐判定连接劣化。同一份
// 采样还维护上报 failover 的 slow 疑似通道（本轮先见健康吞吐，随后连续低于 256KiB/s，
// 与 degraded 判定独立）。
func (p *pool) noteRead(g *generation, n int64) {
	if g == nil || !p.cfg.EnableDegraded || n <= 0 {
		return
	}
	now := p.clock.Now()
	var startProbe, notifySuspect bool
	g.healthMu.Lock()
	g.recv += n
	recv := g.recv
	if g.sealed.Load() || p.degradedProbeUnsupported.Load() {
		g.stopStallTimerLocked()
		g.sampling = false
		g.low = 0
		g.suspect = false
		g.slowLow = 0
		g.slowNotified = false
		g.slowHealthySeen = false
		g.lastRecv = recv
		g.lastAt = now
		g.healthMu.Unlock()
		return
	}
	if g.heavy.Load() == 0 {
		g.stopStallTimerLocked()
		g.sampling = false
		g.low = 0
		g.suspect = false
		g.probeSlow = 0
		g.slowLow = 0
		g.slowNotified = false
		g.slowHealthySeen = false
		g.lastRecv = recv
		g.lastAt = now
		g.healthMu.Unlock()
		return
	}
	if !g.sampling {
		g.sampling = true
		g.low = 0
		g.slowLow = 0
		g.slowNotified = false
		g.slowHealthySeen = false
		g.lastRecv = recv
		g.lastAt = now
		p.ensureStallTimerLocked(g)
		g.healthMu.Unlock()
		return
	}
	p.ensureStallTimerLocked(g)
	elapsed := now.Sub(g.lastAt)
	if elapsed < config.HealthCheckInterval {
		g.healthMu.Unlock()
		return
	}
	if elapsed > 2*config.HealthCheckInterval {
		g.lastRecv = recv
		g.lastAt = now
		g.low = 0
		g.slowLow = 0
		g.slowNotified = false
		g.slowHealthySeen = false
		g.healthMu.Unlock()
		return
	}
	throughput := float64(recv-g.lastRecv) / elapsed.Seconds()
	g.lastRecv = recv
	g.lastAt = now
	if throughput >= float64(config.H2SlowSuspectThreshold) {
		g.slowHealthySeen = true
		g.slowLow = 0
		g.slowNotified = false
	} else if g.degraded.Load() || now.Before(g.probeHoldUntil) {
		// degraded 已封存或刚被主动探针判 fast：当前低吞吐不算路径慢疑似。
		g.slowLow = 0
	} else if !g.slowNotified && g.slowHealthySeen {
		if g.slowLow < config.H2SlowSuspectPersistCycles {
			g.slowLow++
		}
		if g.slowLow >= config.H2SlowSuspectPersistCycles {
			g.slowNotified = true
			notifySuspect = true
		}
	}
	if throughput >= float64(config.DegradedThroughputThreshold) {
		g.low = 0
		g.suspect = false
		g.probeSlow = 0
		g.probeBackoff = 0
		g.healthMu.Unlock()
		if notifySuspect {
			p.notifySlowEvidence(transport.SlowEvidenceSuspect)
		}
		return
	}
	if g.degraded.Load() {
		g.healthMu.Unlock()
		return
	}
	if now.Before(g.probeHoldUntil) {
		g.low = 0
		g.healthMu.Unlock()
		return
	}
	if g.low < config.DegradedPersistCycles {
		g.low++
	}
	if g.low >= config.DegradedPersistCycles {
		g.low = 0
		g.suspect = true
	}
	if g.suspect && !g.probeInFlight && now.Sub(g.lastProbeAt) >= degradedProbeCooldown(g.probeBackoff) {
		g.probeInFlight = true
		g.lastProbeAt = now
		startProbe = true
	}
	g.healthMu.Unlock()
	if notifySuspect {
		p.notifySlowEvidence(transport.SlowEvidenceSuspect)
	}
	if startProbe {
		p.startDegradedProbe(g)
	}
}

// notifySlowEvidence 在上报慢证据时调用观察者；调用方不得持有 healthMu/p.mu。
func (p *pool) notifySlowEvidence(kind transport.SlowEvidenceKind) {
	if p.onSlowEvidence != nil {
		p.onSlowEvidence(kind)
	}
}

func (p *pool) noteNoHeavy(g *generation) {
	if g == nil || !p.cfg.EnableDegraded {
		return
	}
	g.healthMu.Lock()
	if g.heavy.Load() != 0 {
		g.healthMu.Unlock()
		return
	}
	g.stopStallTimerLocked()
	g.sampling = false
	g.low = 0
	g.suspect = false
	g.probeSlow = 0
	g.slowLow = 0
	g.slowNotified = false
	g.slowHealthySeen = false
	g.lastRecv = g.recv
	g.lastAt = p.clock.Now()
	g.healthMu.Unlock()
}

// noteHeavy 在第一条 heavy 流标记时启动停滞检查；写流量也可能先触发 heavy，
// 此时若响应体在首字节前停滞，不能等待永远不会到来的 Read 事件。
func (p *pool) noteHeavy(g *generation) {
	if g == nil || !p.cfg.EnableDegraded {
		return
	}
	now := p.clock.Now()
	g.healthMu.Lock()
	if g.sealed.Load() || g.degraded.Load() || p.degradedProbeUnsupported.Load() || g.heavy.Load() == 0 {
		g.healthMu.Unlock()
		return
	}
	if !g.sampling {
		g.sampling = true
		g.low = 0
		g.suspect = false
		g.probeSlow = 0
		g.slowLow = 0
		g.slowNotified = false
		g.slowHealthySeen = false
		g.lastRecv = g.recv
		g.lastAt = now
	}
	p.ensureStallTimerLocked(g)
	g.healthMu.Unlock()
}

// acquireFreshProbe 始终为路径确认创建一条新物理连接，不复用可疑代。
func (p *pool) acquireFreshProbe(ctx context.Context) (*Lease, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, errPoolClosed
	}
	p.expireLocked(p.clock.Now())
	// 普通流量受 MaxLiveGenerations 约束；单飞探针最多临时多建一条确认连接，
	// 探针成功后若仍超出普通上限，会由调用方立即退役，不把额外连接留作正常代。
	if len(p.gens) >= p.cfg.MaxLiveGenerations+1 {
		return nil, errPoolClosed
	}
	g := p.newGenerationLocked()
	g.probeOnly = true
	p.takeLeaseLocked(g, true, "")
	return &Lease{pool: p, gen: g, probe: true}, nil
}

func (p *pool) overLiveLimit() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.overLiveLimitLocked()
}

func (p *pool) overLiveLimitLocked() bool {
	return len(p.gens) > p.cfg.MaxLiveGenerations
}

// promoteProbe 在路径探针成功后把临时代转为普通代；若普通活跃代已满，保留探针代只会
// 让业务调度越过 MaxGenerations，因此返回 false，由调用方退役该代。
func (p *pool) promoteProbe(g *generation) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if g == nil || g.state != genActive || !g.probeOnly {
		return false
	}
	active := 0
	for _, other := range p.gens {
		if other != g && other.state == genActive && !other.probeOnly {
			active++
		}
	}
	if active >= p.cfg.MaxGenerations || p.overLiveLimitLocked() {
		return false
	}
	g.probeOnly = false
	close(p.changed)
	p.changed = make(chan struct{})
	p.rescheduleLocked()
	return true
}

func (p *pool) newGenerationLocked() *generation {
	rt := p.cfg.NewGeneration()
	g := &generation{
		id:        p.nextID,
		rt:        rt,
		done:      make(chan struct{}),
		state:     genActive,
		startedAt: p.clock.Now(),
	}
	p.nextID++
	used := make(map[int]struct{}, len(p.gens))
	for _, old := range p.gens {
		used[old.index] = struct{}{}
	}
	for i := 0; ; i++ {
		if _, ok := used[i]; !ok {
			g.index = i
			break
		}
	}
	if p.cfg.MaxLifetime > 0 {
		g.expiresAt = g.startedAt.Add(p.cfg.MaxLifetime)
	}
	p.gens = append(p.gens, g)
	return g
}

func (p *pool) activeLocked() []*generation {
	out := make([]*generation, 0, len(p.gens))
	for _, g := range p.gens {
		if g.state == genActive && !g.probeOnly {
			out = append(out, g)
		}
	}
	return out
}

// expireLocked seals generations whose quotas or idle limits are due. Sealing
// is monotonic: once a generation stops admitting leases it is never reused.
func (p *pool) expireLocked(now time.Time) {
	for _, g := range p.gens {
		if g.state != genActive {
			continue
		}
		if !generationAvailable(g) {
			p.sealLocked(g)
			if g.leases == 0 {
				p.launchCloseLocked(g)
			}
			continue
		}
		rotated := false
		if p.cfg.MaxLifetime > 0 && !g.expiresAt.IsZero() && !now.Before(g.expiresAt) {
			rotated = true
		}
		if p.cfg.MaxBytes > 0 && g.bytes.Load() >= p.cfg.MaxBytes {
			rotated = true
		}
		idle := p.cfg.IdleTimeout > 0 && g.leases == 0 && !g.idleAt.IsZero() &&
			!now.Before(g.idleAt.Add(p.cfg.IdleTimeout))
		if rotated && !p.deferPlannedSealLocked(g) {
			p.sealLocked(g)
			stats.RecordConnRotated()
		} else if !rotated && idle {
			p.sealLocked(g)
		}
		if g.state == genDraining && g.leases == 0 {
			p.launchCloseLocked(g)
		}
	}
}

func generationAvailable(g *generation) bool {
	if g == nil || g.rt == nil {
		return false
	}
	if a, ok := g.rt.(interface{ Available() bool }); ok {
		return a.Available()
	}
	return true
}

// deferPlannedSealLocked 报告计划轮换是否必须暂缓：封存这个唯一活跃代会留下零个可接新流的代，
// 而存活代已达上限、没有名额创建后继。保留它继续接流，等旧代排空腾出名额后再轮换。
func (p *pool) deferPlannedSealLocked(g *generation) bool {
	if g == nil || g.state != genActive || g.probeOnly || g.leases == 0 || !generationAvailable(g) {
		return false
	}
	if len(p.gens) < p.cfg.MaxLiveGenerations {
		return false
	}
	for _, other := range p.gens {
		if other == g || other.state != genActive || other.probeOnly {
			continue
		}
		if generationAvailable(other) {
			return false
		}
	}
	return true
}

func (p *pool) sealLocked(g *generation) {
	if g.state != genActive {
		return
	}
	g.state = genDraining
	g.sealed.Store(true)
	g.healthMu.Lock()
	g.stopStallTimerLocked()
	g.healthMu.Unlock()
	close(p.changed)
	p.changed = make(chan struct{})
}

// launchCloseLocked starts the adapter's single Close outside the lock. The
// goroutine is a short-lived closer, not a per-generation polling loop.
func (p *pool) launchCloseLocked(g *generation) {
	if g.closeCalled {
		return
	}
	g.closeCalled = true
	g.state = genClosing
	if g.retireDegraded {
		stats.RecordSlotRetiredDegraded()
	}
	go func() {
		err := g.rt.Close()
		p.mu.Lock()
		if err != nil && p.closeErr == nil {
			p.closeErr = err
		}
		g.state = genClosed
		p.removeLocked(g)
		close(g.done)
		p.mu.Unlock()
	}()
}

func (p *pool) removeLocked(target *generation) {
	for i, g := range p.gens {
		if g == target {
			p.gens = append(p.gens[:i], p.gens[i+1:]...)
			close(p.changed)
			p.changed = make(chan struct{})
			return
		}
	}
}

func (p *pool) release(l *Lease) {
	p.mu.Lock()
	g := l.gen
	if g.leases > 0 {
		g.leases--
	}
	if l.probe {
		if g.probes > 0 {
			g.probes--
		}
	} else if g.business > 0 {
		g.business--
		if l.target != "" && g.targets[l.target] > 0 {
			if g.targets[l.target] == 1 {
				delete(g.targets, l.target)
			} else {
				g.targets[l.target]--
			}
		}
	}
	if g.state == genActive {
		if p.cfg.MaxBytes > 0 && g.bytes.Load() >= p.cfg.MaxBytes && !p.deferPlannedSealLocked(g) {
			p.sealLocked(g)
			stats.RecordConnRotated()
		}
		if g.state == genActive {
			if g.leases == 0 {
				g.idleAt = p.clock.Now()
			} else {
				g.idleAt = time.Time{}
			}
		}
	}
	if g.state == genDraining && g.leases == 0 {
		p.launchCloseLocked(g)
	}
	p.rescheduleLocked()
	p.mu.Unlock()
}

func (p *pool) retire(g *generation, force bool) {
	p.mu.Lock()
	if g.state != genClosed {
		p.sealLocked(g)
		if (force || g.leases == 0) && g.state == genDraining {
			p.launchCloseLocked(g)
		}
		p.rescheduleLocked()
	}
	p.mu.Unlock()
}

func (p *pool) retireDegraded(g *generation) {
	p.mu.Lock()
	if g.state != genClosed {
		g.retireDegraded = true
		p.sealLocked(g)
		if g.leases == 0 && g.state == genDraining {
			p.launchCloseLocked(g)
		}
		p.rescheduleLocked()
	}
	p.mu.Unlock()
}

func (p *pool) closeIdle() {
	p.mu.Lock()
	if !p.closed {
		now := p.clock.Now()
		p.expireLocked(now)
		for _, g := range p.gens {
			if g.state == genActive && g.leases == 0 {
				p.sealLocked(g)
				p.launchCloseLocked(g)
			}
		}
		p.rescheduleLocked()
	}
	p.mu.Unlock()
}

// stopAdmission 让等待容量的 Acquire 立即退出，但不关闭已有代；Transport.Close 用它
// 打破“Open 等租约释放、Close 等 Open 返回”的环。
func (p *pool) stopAdmission() {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		p.stopTimerLocked()
		close(p.changed)
		p.changed = make(chan struct{})
	}
	p.mu.Unlock()
}

// Close seals all generations, forces adapters to close, and waits for every
// adapter Close to return or the context to expire.
func (p *pool) Close(ctx context.Context) error {
	p.mu.Lock()
	p.closed = true
	p.stopTimerLocked()
	close(p.changed)
	p.changed = make(chan struct{})
	for _, g := range p.gens {
		p.sealLocked(g)
		if g.state == genDraining {
			p.launchCloseLocked(g)
		}
	}
	dones := make([]chan struct{}, 0, len(p.gens))
	for _, g := range p.gens {
		dones = append(dones, g.done)
	}
	p.mu.Unlock()
	for _, done := range dones {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	probeDone := make(chan struct{})
	go func() {
		p.probeWG.Wait()
		close(probeDone)
	}()
	select {
	case <-probeDone:
	case <-ctx.Done():
		return ctx.Err()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closeErr
}

func (p *pool) rescheduleLocked() {
	p.stopTimerLocked()
	if p.closed {
		return
	}
	now := p.clock.Now()
	next := time.Time{}
	for _, g := range p.gens {
		if g.state != genActive {
			continue
		}
		if !g.expiresAt.IsZero() && (g.expiresAt.After(now) || !p.deferPlannedSealLocked(g)) {
			if next.IsZero() || g.expiresAt.Before(next) {
				next = g.expiresAt
			}
		}
		if p.cfg.IdleTimeout > 0 && g.leases == 0 && !g.idleAt.IsZero() {
			due := g.idleAt.Add(p.cfg.IdleTimeout)
			if next.IsZero() || due.Before(next) {
				next = due
			}
		}
	}
	if next.IsZero() {
		return
	}
	p.timerSeq++
	seq := p.timerSeq
	delay := max(next.Sub(now), 0)
	p.timer = p.clock.AfterFunc(delay, func() { p.onTimer(seq) })
}

func (p *pool) stopTimerLocked() {
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	p.timerSeq++
}

func (p *pool) onTimer(seq uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || seq != p.timerSeq {
		return
	}
	p.timer = nil
	p.expireLocked(p.clock.Now())
	p.rescheduleLocked()
}

// GenSnapshot is a point-in-time view of one logical generation.
type GenSnapshot struct {
	ID          uint64
	Index       int
	Active      int
	Leases      int
	Sealed      bool
	Closing     bool
	Connections int
	// Targets 是本代仍活跃的业务流代理目标 "host:port"，同一目标每条流各占一项；空表示未跟踪。
	Targets  []string
	Created  time.Time
	Heavy    int32
	Degraded bool
}

type Snapshot struct {
	Generations []GenSnapshot
	Active      int
	Leases      int
	Conns       int
}

// Snapshot copies metadata under the owner lock, then asks adapters for their
// connection signal without holding the lifecycle lock.
func (p *pool) Snapshot() Snapshot {
	p.mu.Lock()
	type item struct {
		g *generation
		s GenSnapshot
	}
	items := make([]item, 0, len(p.gens))
	snap := Snapshot{}
	for _, g := range p.gens {
		var targets []string
		if len(g.targets) > 0 {
			targets = make([]string, 0, g.business)
			for target, n := range g.targets {
				for range n {
					targets = append(targets, target)
				}
			}
			slices.Sort(targets)
		}
		items = append(items, item{g: g, s: GenSnapshot{
			ID: g.id, Index: g.index, Active: g.business, Leases: g.leases,
			Sealed: g.state != genActive, Closing: g.state == genClosing, Created: g.startedAt,
			Heavy: g.heavy.Load(), Degraded: g.degraded.Load(), Targets: targets,
		}})
		snap.Active += g.business
		snap.Leases += g.leases
	}
	p.mu.Unlock()
	for _, it := range items {
		s := it.s
		if c, ok := it.g.rt.(interface{ Connections() int }); ok {
			s.Connections = c.Connections()
			snap.Conns += s.Connections
		}
		snap.Generations = append(snap.Generations, s)
	}
	return snap
}

// runtimes 返回全部存活代，active 代在前，供诊断优先读取当前连接。
func (p *pool) runtimes() []Generation {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Generation, 0, len(p.gens))
	for _, g := range p.gens {
		if g.state == genActive {
			out = append(out, g.rt)
		}
	}
	for _, g := range p.gens {
		if g.state != genActive {
			out = append(out, g.rt)
		}
	}
	return out
}
