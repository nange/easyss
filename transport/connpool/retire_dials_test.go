package connpool

import (
	"io"
	"net"
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

type retireOrderRecorder struct {
	mu     sync.Mutex
	events []string
}

func (r *retireOrderRecorder) add(event string) {
	r.mu.Lock()
	r.events = append(r.events, event)
	r.mu.Unlock()
}

func (r *retireOrderRecorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.events...)
}

type retireOrderCloser struct{ rec *retireOrderRecorder }

func (c *retireOrderCloser) Close() error {
	c.rec.add("close_token")
	return nil
}

type retireOrderPool struct{ rec *retireOrderRecorder }

func (p *retireOrderPool) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, io.EOF
}
func (p *retireOrderPool) RetireNewDials()            { p.rec.add("retire_dials") }
func (p *retireOrderPool) CloseIdleConnections()      { p.rec.add("close_idle") }
func (p *retireOrderPool) Close() error               { return nil }
func (p *retireOrderPool) ConnAlive() bool            { return true }
func (p *retireOrderPool) ResolveConn(net.Conn) *Conn { return nil }
func (p *retireOrderPool) SameGenerationRedial() bool { return false }

// 换代后的旧池必须先停止接收新拨号，再关闭旧身份并清理空闲连接。
func TestRetireConnRetiresNewDialsBeforeClosingOldIdentity(t *testing.T) {
	rec := &retireOrderRecorder{}
	slot := &transportSlot{}
	gen := &slotTransport{slot: slot, pool: &retireOrderPool{rec: rec}}
	tok := NewConn(&retireOrderCloser{rec: rec})
	gen.conn.Store(tok)
	slot.newGen = func() *slotTransport {
		return &slotTransport{slot: slot, pool: &retireOrderPool{rec: rec}}
	}
	slot.gen.Store(gen)

	require.True(t, slot.invalidateConnIf(gen, tok, "test"))
	require.Equal(t, []string{"retire_dials", "close_idle", "close_token"}, rec.snapshot())
}

// 连接自然关闭走 Gen.Retire -> retireGeneration 时，同样必须退役旧池的拨号入口；
// 适配器关闭回调不能重入 CloseIdleConnections，所以这里只期望 retire_dials。
func TestRetireGenerationRetiresOldPoolDials(t *testing.T) {
	rec := &retireOrderRecorder{}
	slot := &transportSlot{}
	gen := &slotTransport{slot: slot, pool: &retireOrderPool{rec: rec}}
	tok := NewConn(&retireOrderCloser{rec: rec})
	gen.conn.Store(tok)
	slot.newGen = func() *slotTransport {
		return &slotTransport{slot: slot, pool: &retireOrderPool{rec: rec}}
	}
	slot.gen.Store(gen)

	slot.retireGeneration(gen, tok)
	require.NotSame(t, gen, slot.generation(), "retireGeneration must advance to a new generation")
	require.Equal(t, []string{"retire_dials"}, rec.snapshot())
}
