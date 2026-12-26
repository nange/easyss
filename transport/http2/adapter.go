package http2

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/genpool"
	"github.com/nange/easyss/v3/transport/internal/browser"
)

// Config is the h2 adapter input. Scheduling belongs to genpool; this package
// owns uTLS dialing and the net/http transport inside each logical generation.
type Config struct {
	ServerURL         string
	TLSConfig         *utls.Config
	MaxSlotCount      int
	StreamThreshold   int
	PrioritySlotRatio float64
	Timeouts          config.Timeouts
	ConnMaxBytes      int64
	DialContext       func(ctx context.Context, network, addr string) (net.Conn, error)
	ProbeToken        string
	OnResponse        func(*http.Response)
}

func New(cfg Config) (transport.Transport, error) {
	if cfg.TLSConfig == nil {
		return nil, errors.New("http2: TLSConfig is required")
	}
	dialContext := cfg.DialContext
	if dialContext == nil {
		dialContext = defaultDialContext
	}
	timeouts := cfg.Timeouts.Normalize()
	connMaxBytes := cfg.ConnMaxBytes
	if connMaxBytes <= 0 {
		connMaxBytes = config.DefaultConnMaxBytes
	}

	maxSlots := cfg.MaxSlotCount
	if maxSlots < 1 {
		maxSlots = 6
	}
	maxSlots = min(maxSlots, config.MaxConnCountMax)
	threshold := cfg.StreamThreshold
	if threshold < 1 {
		threshold = 8
	}
	threshold = min(threshold, config.MaxStreamThreshold)
	ratio := cfg.PrioritySlotRatio
	if ratio <= 0 || ratio > 1 {
		ratio = config.DefaultPrioritySlotRatio
	}
	prioritySlots := min(max(int(float64(maxSlots)*ratio), 1), maxSlots)
	bulkSlots := maxSlots - prioritySlots
	if bulkSlots < 1 {
		if prioritySlots > 1 {
			prioritySlots = maxSlots - 1
			bulkSlots = 1
		} else {
			bulkSlots = 0
		}
	}

	newGeneration := func() genpool.Generation {
		gate := &dialGate{}
		return &netHTTPPool{
			t:    buildTransportWithGate(gate, cfg.TLSConfig, timeouts, dialContext),
			gate: gate,
		}
	}
	return genpool.NewH2(genpool.H2Config{
		Priority: genpool.PoolConfig{
			NewGeneration: newGeneration, MaxGenerations: prioritySlots, GrowAt: threshold,
			IdleTimeout: timeouts.IdleConn, MaxLifetime: timeouts.ConnLifetime, MaxBytes: connMaxBytes,
		},
		Bulk: genpool.PoolConfig{
			NewGeneration: newGeneration, MaxGenerations: bulkSlots, GrowAt: threshold * 2,
			IdleTimeout: timeouts.IdleConn, MaxLifetime: timeouts.ConnLifetime, MaxBytes: connMaxBytes,
		},
		ServerURL: cfg.ServerURL, UserAgent: browser.ChromeUserAgent(), ProbeToken: cfg.ProbeToken, OnResponse: cfg.OnResponse,
	})
}

// dialGate serializes retiring a logical generation with its in-flight dials.
// It tracks physical sockets only so force Close can interrupt them; normal
// connection churn never reports back to the lifecycle owner.
type dialGate struct {
	mu         sync.Mutex
	retired    bool
	conns      map[*trackedConn]struct{}
	dialCtx    context.Context
	dialCancel context.CancelFunc
	dials      sync.WaitGroup
}

func (g *dialGate) allowsDial() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.retired
}

func (g *dialGate) beginDial() (context.Context, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.retired {
		return nil, false
	}
	if g.dialCtx == nil {
		g.dialCtx, g.dialCancel = context.WithCancel(context.Background())
	}
	g.dials.Add(1)
	return g.dialCtx, true
}

func (g *dialGate) registerIfActive(conn *utls.UConn) (*trackedConn, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.retired {
		return nil, false
	}
	tc := &trackedConn{Conn: conn, gate: g}
	if g.conns == nil {
		g.conns = make(map[*trackedConn]struct{})
	}
	g.conns[tc] = struct{}{}
	return tc, true
}

func (g *dialGate) forget(conn *trackedConn) {
	g.mu.Lock()
	delete(g.conns, conn)
	g.mu.Unlock()
}

func (g *dialGate) connections() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.conns)
}

// closeConnections stops new dials, cancels and waits for in-flight dials,
// then force-closes sockets that net/http may still consider active.
func (g *dialGate) closeConnections() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.retired = true
	if g.dialCtx == nil {
		g.dialCtx, g.dialCancel = context.WithCancel(context.Background())
	}
	cancel := g.dialCancel
	g.mu.Unlock()
	cancel()
	g.dials.Wait()

	g.mu.Lock()
	conns := make([]*trackedConn, 0, len(g.conns))
	for conn := range g.conns {
		conns = append(conns, conn)
	}
	g.mu.Unlock()
	for _, conn := range conns {
		_ = conn.forceClose()
	}
}

var (
	errHTTP2PoolRetired = fmt.Errorf("%w: %w", transport.ErrPoolRetired, net.ErrClosed)
	errHTTP2DialRetired = fmt.Errorf("%w: %w", transport.ErrDialRetired, net.ErrClosed)
)

// netHTTPPool is a genpool.Generation. net/http owns all physical connection
// reuse and redial inside it.
type netHTTPPool struct {
	t    *http.Transport
	gate *dialGate
}

func (p *netHTTPPool) RoundTrip(req *http.Request) (*http.Response, error) {
	if p.gate != nil && !p.gate.allowsDial() {
		return nil, errHTTP2PoolRetired
	}
	return p.t.RoundTrip(req)
}

func (p *netHTTPPool) Connections() int {
	if p.gate == nil {
		return 0
	}
	return p.gate.connections()
}

func (p *netHTTPPool) Close() error {
	if p.gate != nil {
		p.gate.closeConnections()
	}
	p.t.CloseIdleConnections()
	return nil
}

// trackedConn lets force Close interrupt sockets without exposing them to
// lifecycle policy.
type trackedConn struct {
	net.Conn
	gate      *dialGate
	closeOnce sync.Once
	closeErr  error
}

func (c *trackedConn) Close() error {
	c.closeOnce.Do(func() {
		c.closeErr = c.Conn.Close()
		if c.gate != nil {
			c.gate.forget(c)
		}
	})
	return c.closeErr
}

func (c *trackedConn) forceClose() error {
	// A forced generation shutdown cannot wait for a peer to answer close_notify.
	_ = c.SetWriteDeadline(time.Now())
	return c.Close()
}

func buildTransport(utlsCfg *utls.Config, timeouts config.Timeouts, dialContext func(context.Context, string, string) (net.Conn, error)) *http.Transport {
	return buildTransportWithGate(&dialGate{}, utlsCfg, timeouts, dialContext)
}

func buildTransportWithGate(gate *dialGate, utlsCfg *utls.Config, timeouts config.Timeouts, dialContext func(context.Context, string, string) (net.Conn, error)) *http.Transport {
	if gate == nil {
		gate = &dialGate{}
	}
	protos := &http.Protocols{}
	protos.SetHTTP2(true)
	protos.SetUnencryptedHTTP2(true)

	return &http.Transport{
		TLSClientConfig: &tls.Config{NextProtos: config.NextProtos},
		Protocols:       protos,
		HTTP2: &http.HTTP2Config{
			MaxReadFrameSize:              config.HTTP2ClientMaxReadFrameSize,
			MaxReceiveBufferPerConnection: config.HTTP2ClientReceiveBufferPerConnection,
			MaxReceiveBufferPerStream:     config.HTTP2ClientReceiveBufferPerStream,
			MaxDecoderHeaderTableSize:     config.HTTP2ClientMaxDecoderHeaderTableSize,
			SendPingTimeout:               2 * timeouts.Base,
			PingTimeout:                   timeouts.Base / 3,
			WriteByteTimeout:              timeouts.Base,
		},
		ForceAttemptHTTP2:      true,
		MaxConnsPerHost:        1,
		IdleConnTimeout:        timeouts.IdleConn,
		MaxResponseHeaderBytes: config.HTTP2ClientMaxResponseHeaderBytes,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			baseCtx, ok := gate.beginDial()
			if !ok {
				return nil, errHTTP2DialRetired
			}
			defer gate.dials.Done()
			dialCtx, cancel := context.WithTimeoutCause(ctx, timeouts.Dial, transport.ErrInternalDialTimeout)
			stopCancel := context.AfterFunc(baseCtx, cancel)
			defer stopCancel()
			defer cancel()
			internalTimeout := func(err error) error {
				if errors.Is(context.Cause(dialCtx), transport.ErrInternalDialTimeout) {
					return fmt.Errorf("%w: %w: %w", transport.ErrInternalDialTimeout, dialCtx.Err(), err)
				}
				return err
			}

			tcpConn, err := dialContext(dialCtx, network, addr)
			if err != nil {
				return nil, internalTimeout(err)
			}

			ucfg := utlsCfg.Clone()
			if ucfg.ServerName == "" {
				host, _, err := net.SplitHostPort(addr)
				if err == nil {
					ucfg.ServerName = host
				}
			}

			uconn := utls.UClient(tcpConn, ucfg, utls.HelloChrome_Auto)
			if err := uconn.HandshakeContext(dialCtx); err != nil {
				_ = tcpConn.Close()
				return nil, internalTimeout(err)
			}
			if proto := uconn.ConnectionState().NegotiatedProtocol; proto != "h2" {
				_ = uconn.Close()
				return nil, fmt.Errorf("server negotiated %q, want h2", proto)
			}
			tc, ok := gate.registerIfActive(uconn)
			if !ok {
				_ = uconn.Close()
				return nil, errHTTP2DialRetired
			}
			return tc, nil
		},
	}
}

func defaultDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{KeepAlive: 30 * time.Second}
	return dialer.DialContext(ctx, network, addr)
}
