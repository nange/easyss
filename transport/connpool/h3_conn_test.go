package connpool

import (
	"net"
	"net/http/httptrace"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// testCarrier 只充当可关闭的底层载体：字节计数归连接令牌，与载体能力无关。
type testCarrier struct {
	closes int
}

func (c *testCarrier) Close() error {
	c.closes++
	return nil
}

// 同一代新旧连接并存时，流字节应记到自己绑定连接 token，不能混入当前连接的预算。
func TestPoolStreamTracksBytesPerBoundConn(t *testing.T) {
	oldTok := NewConn(&testCarrier{})
	newTok := NewConn(&testCarrier{})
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
		got := oldTok.BytesUsed()
		require.Equal(t, int64(120), got, "old connection bytes = %d, want 120", got)
	}
	{
		got := newTok.BytesUsed()
		require.Equal(t, int64(7), got, "new connection bytes = %d, want 7", got)
	}
	{
		got := slot.connBytes.Load()
		require.Zero(t, got, "slot connBytes = %d, want 0 when both streams are bound to tokens", got)
	}

	rot := rotator{connMaxBytes: 100}
	require.False(t, rot.due(slot, time.Now()), "bytes on the old connection must not trigger rotation of the current connection")
	newStream.trackWrite(93)
	require.True(t, rot.due(slot, time.Now()), "current connection reaching its own byte budget must trigger rotation")
}

// 拿到连接身份前的读写只记在槽位上作兜底；绑定令牌后记到令牌，适配器不再需要实现
// 可选的字节统计接口。
func TestPoolStreamCountsBytesOnBoundTokenOrSlotFallback(t *testing.T) {
	tok := NewConn(&testCarrier{})
	slot := &transportSlot{}
	gen := &slotTransport{slot: slot}
	slot.gen.Store(gen)

	unbound := &poolStream{slot: slot}
	unbound.trackWrite(45)
	{
		got := slot.connBytes.Load()
		require.Equal(t, int64(45), got, "slot connBytes before identity = %d, want 45", got)
	}
	{
		got := tok.BytesUsed()
		require.Zero(t, got, "token bytes before binding = %d, want 0", got)
	}
	rot := rotator{connMaxBytes: 40}
	require.True(t, rot.due(slot, time.Now()), "slot fallback bytes reaching budget must trigger rotation")

	gen.conn.Store(tok)
	bound := &poolStream{slot: slot}
	bound.conn.Store(tok)
	bound.trackWrite(40)
	{
		got := tok.BytesUsed()
		require.Equal(t, int64(40), got, "bound token bytes = %d, want 40", got)
	}
	{
		got := slot.connBytes.Load()
		require.Equal(t, int64(45), got, "bound stream must not add to slot connBytes: %d", got)
	}
	rot = rotator{connMaxBytes: 100}
	require.False(t, rot.due(slot, time.Now()), "40 bytes on the current token is below a 100-byte budget")
	bound.trackWrite(60)
	require.True(t, rot.due(slot, time.Now()), "bound token reaching its byte budget must trigger rotation")
}

type testResolvePool struct {
	stubPool
	tok *Conn
}

func (p *testResolvePool) ResolveConn(net.Conn) *Conn { return p.tok }

func TestPoolStreamNoteConnResolvesAdapterIdentity(t *testing.T) {
	tok := NewConn(&testCarrier{})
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
