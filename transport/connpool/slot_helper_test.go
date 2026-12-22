package connpool

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// waitFor 等一个异步状态在测试预算内成立。旧代的关闭由所有者异步执行，测试不能假设
// 换代调用返回时 Pool.Close 已经跑完。
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// stubPool 是引擎测试用的空池：不发网络请求，只满足 Pool 契约。alive 控制 ConnAlive，
// 供"无连接身份时按代失效"的用例使用。
type stubPool struct{ alive bool }

func (p stubPool) RoundTrip(*http.Request) (*http.Response, error) { return nil, http.ErrNotSupported }
func (p stubPool) CloseIdleConnections()                           {}
func (p stubPool) RetireNewDials()                                 {}
func (p stubPool) Close() error                                    { return nil }
func (p stubPool) ConnAlive() bool                                 { return p.alive }
func (p stubPool) SameGenerationRedial() bool                      { return false }

// realPool 让探测测试在环跑真实的 net/http 往返；连接身份由测试自己 attachConn。
type realPool struct {
	t     *http.Transport
	alive atomic.Bool
}

func (p *realPool) RoundTrip(r *http.Request) (*http.Response, error) { return p.t.RoundTrip(r) }
func (p *realPool) CloseIdleConnections()                             { p.t.CloseIdleConnections() }
func (p *realPool) Close() error {
	p.alive.Store(false)
	p.t.CloseIdleConnections()
	return nil
}

// ConnAlive 报告池是否拨出过连接：引擎只在观测不到连接身份时用它，语义与 h3 适配器一致。
func (p *realPool) ConnAlive() bool            { return p.alive.Load() }
func (p *realPool) SameGenerationRedial() bool { return false }
func (p *realPool) RetireNewDials()            {}

// realFactory 造真实的 net/http 池（无 TLS 指纹伪装），使引擎测试能在环拨号。
type realFactory struct {
	tlsCfg *tls.Config
	// dial 覆盖拨号（测试用来注入阻塞或计数）；nil 用默认拨号器。
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (f realFactory) NewPool(g Gen) Pool {
	dial := f.dial
	if dial == nil {
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
		}
	}
	pool := &realPool{}
	pool.t = &http.Transport{
		TLSClientConfig:   f.tlsCfg,
		ForceAttemptHTTP2: true,
		MaxConnsPerHost:   1,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			// 生产里由适配器的拨号路径登记并回报身份；测试工厂复刻同一语义，
			// 否则 GotConn 后无法把流绑定到它实际使用的连接。
			tok := g.RegisterConn(c)
			pool.alive.Store(true)
			return &realTrackedConn{Conn: c, tok: tok}, nil
		},
	}
	return pool
}

type realTrackedConn struct {
	net.Conn
	tok *Conn
}

func (c *realTrackedConn) TransportConn() *Conn { return c.tok }

// slotWithPool 返回一个池已就绪、但没有池工厂的槽位：判死路径只清空连接身份
// （那一代的 conn CAS），不会动池——没有工厂时 advanceGeneration 直接返回，既不
// 重建也不清空（生产槽位由 newSlot 装上工厂，见 transportSlot.advanceGeneration）。仅测试
// 使用——裸构造的槽位在生命周期/调度测试里只需要一个池占位。
func slotWithPool(candidates ...any) *transportSlot {
	p := Pool(stubPool{})
	if len(candidates) > 0 {
		switch v := candidates[0].(type) {
		case Pool:
			if v != nil {
				p = v
			}
		case *http.Transport:
			if v != nil {
				p = &realPool{t: v}
			}
		}
	}
	s := &transportSlot{}
	s.gen.Store(&slotTransport{slot: s, pool: p})
	return s
}

// slotWithGenFactory 返回一个带池工厂的槽位：判死与连接回收能真的换上新一代
// （生产槽位由 newSlot 装上工厂，见 transportSlot.advanceGeneration）。工厂建出的
// 池是空的，因此测试必须自己用 attachConn 装上连接身份。
func slotWithGenFactory() *transportSlot {
	s := &transportSlot{}
	s.newGen = func() *slotTransport { return &slotTransport{slot: s, pool: &stubPool{}} }
	s.gen.Store(s.newGen())
	return s
}

// attachConn 给槽位当前一代装上一个可控的连接身份——测试无法真的拨号，只能
// 直接构造身份（生产路径由适配器的 RegisterConn 写入）。
func attachConn(s *transportSlot, c net.Conn) *Conn {
	sc := NewConn(c)
	s.generation().conn.Store(sc)
	return sc
}

// probeSlotWithPool 返回一个"这一代有连接身份"的池已就绪槽位：探测在这一代没有连接时
// 拒绝白拨一条新连接（见 slotProber.probe），测试用占位身份满足它，真实连接由池拨出。
func probeSlotWithPool(candidates ...any) *transportSlot {
	s := slotWithPool(candidates...)
	attachConn(s, &countingConn{})
	return s
}

// trackedConnForTest 复刻适配器侧的连接包装（http2 的 trackedConn）：关闭即作废所属代。
// 引擎测试用它验证 Gen.Retire 契约——生产路径由各适配器实现同一语义。
type trackedConnForTest struct {
	net.Conn
	gen  Gen
	self *Conn
}

func (c *trackedConnForTest) Close() error {
	c.gen.Retire(c.self)
	return c.Conn.Close()
}

// TransportConn 实现 IdentityConn：GotConn 回报的连接经它映射回身份。
func (c *trackedConnForTest) TransportConn() *Conn { return c.self }
