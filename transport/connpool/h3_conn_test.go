package connpool

import (
	"net"
	"net/http/httptrace"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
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
	{
		got := oldCarrier.BytesUsed()
		require.Equal(t, int64(120), got, "old connection bytes = %d, want 120", got)
	}
	{
		got := newCarrier.BytesUsed()
		require.Equal(t, int64(7), got, "new connection bytes = %d, want 7", got)
	}
	{
		got := slot.connBytes.Load()
		require.Zero(t, got, "slot connBytes = %d, want 0 when both tokens support ByteUsage", got)
	}

	rot := rotator{connMaxBytes: 100}
	require.False(t, rot.due(slot, time.Now()), "bytes on the old connection must not trigger rotation of the current connection")
	newStream.trackWrite(93)
	require.True(t, rot.due(slot, time.Now()), "current connection reaching its own byte budget must trigger rotation")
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
	{
		got := slot.connBytes.Load()
		require.Equal(t, int64(40), got, "slot connBytes after bound fallback = %d, want 40", got)
	}
	{
		_, ok := tok.BytesUsed()
		require.False(t, ok, "plain carrier must report ByteUsage unsupported")
	}
	rot := rotator{connMaxBytes: 40}
	require.True(t, rot.due(slot, time.Now()), "slot fallback bytes reaching budget must trigger rotation")

	unbound := &poolStream{slot: slot}
	unbound.trackRead(5)
	{
		got := slot.connBytes.Load()
		require.Equal(t, int64(45), got, "slot connBytes after unbound fallback = %d, want 45", got)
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
	{
		got := stream.conn.Load()
		require.Same(t, tok, got, "stream conn token = %p, want resolved token %p", got, tok)
	}
}
