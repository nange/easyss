package connpool

import (
	"net"
	"net/http/httptrace"
	"sync/atomic"
	"testing"
	"time"
)

type testByteCarrier struct {
	bytes  atomic.Int64
	closes atomic.Int32
}

func (c *testByteCarrier) Close() error {
	c.closes.Add(1)
	return nil
}

func (c *testByteCarrier) AddBytes(n int64) { c.bytes.Add(n) }
func (c *testByteCarrier) BytesUsed() int64 { return c.bytes.Load() }

type testPlainCarrier struct {
	closes atomic.Int32
}

func (c *testPlainCarrier) Close() error {
	c.closes.Add(1)
	return nil
}

// 同一代新旧连接并存时，流字节应记到自己绑定连接 token，不能混入当前连接的预算。
func TestPoolStreamTracksBytesPerBoundConn(t *testing.T) {
	oldCarrier := &testByteCarrier{}
	newCarrier := &testByteCarrier{}
	oldTok := NewConn(oldCarrier)
	newTok := NewConn(newCarrier)
	slot := &transportSlot{}
	gen := &slotTransport{slot: slot}
	gen.conn.Store(newTok)
	slot.gen.Store(gen)

	oldStream := &poolStream{slot: slot}
	oldStream.conn.Store(oldTok)
	newStream := &poolStream{slot: slot}
	newStream.conn.Store(newTok)

	oldStream.trackWrite(100)
	oldStream.trackRead(20)
	newStream.trackWrite(7)
	if got := oldCarrier.BytesUsed(); got != 120 {
		t.Fatalf("old connection bytes = %d, want 120", got)
	}
	if got := newCarrier.BytesUsed(); got != 7 {
		t.Fatalf("new connection bytes = %d, want 7", got)
	}
	if got := slot.connBytes.Load(); got != 0 {
		t.Fatalf("slot connBytes = %d, want 0 when both tokens support ByteUsage", got)
	}

	rot := rotator{connMaxBytes: 100}
	if rot.due(slot, time.Now()) {
		t.Fatal("bytes on the old connection must not trigger rotation of the current connection")
	}
	newStream.trackWrite(93)
	if !rot.due(slot, time.Now()) {
		t.Fatal("current connection reaching its own byte budget must trigger rotation")
	}
}

// 不支持 ByteUsage 的载体（h2）以及尚未绑定 token 的流仍回退到槽位字节预算。
func TestPoolStreamFallsBackToSlotByteBudget(t *testing.T) {
	plain := &testPlainCarrier{}
	tok := NewConn(plain)
	slot := &transportSlot{}
	gen := &slotTransport{slot: slot}
	gen.conn.Store(tok)
	slot.gen.Store(gen)

	bound := &poolStream{slot: slot}
	bound.conn.Store(tok)
	bound.trackWrite(40)
	if got := slot.connBytes.Load(); got != 40 {
		t.Fatalf("slot connBytes after bound fallback = %d, want 40", got)
	}
	if _, ok := tok.BytesUsed(); ok {
		t.Fatal("plain carrier must report ByteUsage unsupported")
	}
	rot := rotator{connMaxBytes: 40}
	if !rot.due(slot, time.Now()) {
		t.Fatal("slot fallback bytes reaching budget must trigger rotation")
	}

	unbound := &poolStream{slot: slot}
	unbound.trackRead(5)
	if got := slot.connBytes.Load(); got != 45 {
		t.Fatalf("slot connBytes after unbound fallback = %d, want 45", got)
	}
}

type testResolvePool struct {
	stubPool
	tok *Conn
}

func (p *testResolvePool) ResolveConn(net.Conn) *Conn { return p.tok }

func TestPoolStreamNoteConnResolvesAdapterIdentity(t *testing.T) {
	tok := NewConn(&testPlainCarrier{})
	slot := &transportSlot{}
	gen := &slotTransport{slot: slot, pool: &testResolvePool{tok: tok}}
	slot.gen.Store(gen)
	stream := &poolStream{slot: slot}
	stream.gen.Store(gen)

	stream.noteConn(httptrace.GotConnInfo{Conn: &countingConn{}})
	if got := stream.conn.Load(); got != tok {
		t.Fatalf("stream conn token = %p, want resolved token %p", got, tok)
	}
}
