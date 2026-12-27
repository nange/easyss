package genpool

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nange/easyss/v3/stats"
)

var errPoolClosed = errors.New("genpool: generation pool is closed")

// Generation is a logical connection pool owned by an adapter. Its physical
// connections, redials and idle cleanup stay inside the adapter.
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

	state       genState
	sealed      atomic.Bool
	leases      int
	business    int
	probes      int
	startedAt   time.Time
	expiresAt   time.Time
	idleAt      time.Time
	bytes       atomic.Int64
	closeCalled bool
}

// Lease pins one stream to one logical generation. A lease is acquired before
// I/O and released only after the adapter's RoundTrip and response body are done.
type Lease struct {
	pool  *pool
	gen   *generation
	probe bool
	once  sync.Once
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

	gens     []*generation
	closed   bool
	nextID   uint64
	timer    Timer
	timerSeq uint64
	closeErr error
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
			busy := true
			var least *generation
			for _, g := range active {
				if g.business < p.cfg.GrowAt {
					busy = false
				}
				if least == nil || g.leases < least.leases {
					least = g
				}
			}
			if busy && len(active) < p.cfg.MaxGenerations && len(p.gens) < p.cfg.MaxLiveGenerations {
				chosen = p.newGenerationLocked()
				created = true
			} else {
				chosen = least
			}
		}
		if chosen == nil {
			p.mu.Unlock()
			return nil, false, errPoolClosed
		}
		p.takeLeaseLocked(chosen, probe)
		p.mu.Unlock()
		return &Lease{pool: p, gen: chosen, probe: probe}, created, nil
	}
}

func (p *pool) takeLeaseLocked(g *generation, probe bool) {
	if g.leases == 0 {
		g.idleAt = time.Time{}
	}
	g.leases++
	if probe {
		g.probes++
	} else {
		g.business++
	}
	p.rescheduleLocked()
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
	p.takeLeaseLocked(g, true)
	return &Lease{pool: p, gen: g, probe: true}, nil
}

func (p *pool) overLiveLimit() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.gens) > p.cfg.MaxLiveGenerations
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
		if g.state == genActive {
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
		if rotated || idle {
			p.sealLocked(g)
			if rotated {
				stats.RecordConnRotated()
			}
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

func (p *pool) sealLocked(g *generation) {
	if g.state != genActive {
		return
	}
	g.state = genDraining
	g.sealed.Store(true)
}

// launchCloseLocked starts the adapter's single Close outside the lock. The
// goroutine is a short-lived closer, not a per-generation polling loop.
func (p *pool) launchCloseLocked(g *generation) {
	if g.closeCalled {
		return
	}
	g.closeCalled = true
	g.state = genClosing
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
	}
	if g.state == genActive {
		if p.cfg.MaxBytes > 0 && g.bytes.Load() >= p.cfg.MaxBytes {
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
		if !g.expiresAt.IsZero() && (next.IsZero() || g.expiresAt.Before(next)) {
			next = g.expiresAt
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
	Created     time.Time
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
		items = append(items, item{g: g, s: GenSnapshot{
			ID: g.id, Index: g.index, Active: g.business, Leases: g.leases,
			Sealed: g.state != genActive, Closing: g.state == genClosing, Created: g.startedAt,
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

func (p *pool) runtimes() []Generation {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Generation, 0, len(p.gens))
	for _, g := range p.gens {
		out = append(out, g.rt)
	}
	return out
}
