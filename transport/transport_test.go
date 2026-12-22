package transport

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

type defaultCapabilityStream struct {
	StreamBase
}

func (*defaultCapabilityStream) Read([]byte) (int, error)    { return 0, nil }
func (*defaultCapabilityStream) Write(p []byte) (int, error) { return len(p), nil }
func (*defaultCapabilityStream) CloseWrite() error           { return nil }
func (*defaultCapabilityStream) Close() error                { return nil }

type forwardingCapabilityStream struct {
	Stream
}

type enabledCapabilityStream struct {
	StreamBase
	lastEvent PathEvent
}

func (*enabledCapabilityStream) Read([]byte) (int, error)    { return 0, nil }
func (*enabledCapabilityStream) Write(p []byte) (int, error) { return len(p), nil }
func (*enabledCapabilityStream) CloseWrite() error           { return nil }
func (*enabledCapabilityStream) Close() error                { return nil }
func (*enabledCapabilityStream) SlotDraining() bool          { return true }
func (*enabledCapabilityStream) AwaitResponse(context.Context) error {
	return context.DeadlineExceeded
}
func (*enabledCapabilityStream) ConnAlive(context.Context) (bool, bool) { return true, true }
func (*enabledCapabilityStream) RetireConn() bool                       { return true }
func (*enabledCapabilityStream) InvalidateConn() bool                   { return true }
func (s *enabledCapabilityStream) ReportPathEvent(event PathEvent)      { s.lastEvent = event }

// StreamBase 的默认值就是"不支持这些能力"时调用方原先观察到的语义。
func TestStreamBaseDefaults(t *testing.T) {
	var stream Stream = &defaultCapabilityStream{}
	require.False(t, stream.SlotDraining(), "default SlotDraining = true, want false")
	{
		err := stream.AwaitResponse(context.Background())
		require.NoError(t, err, "default AwaitResponse = %v, want nil", err)
	}
	{
		alive, ok := stream.ConnAlive(context.Background())
		require.False(t, alive || ok, "default ConnAlive = (%v,%v), want unknown", alive, ok)
	}
	require.False(t, stream.InvalidateConn(), "default InvalidateConn = true, want false")
	require.False(t, stream.RetireConn(), "default RetireConn = true, want false")
	stream.ReportPathEvent(PathDead) // default no-op must not panic
	stream.MarkBootstrapSent()       // no-op must not panic
}

// PathEvent 的零值是"没有结论"，消费方必须忽略。
func TestPathEventZeroValueIsUnknown(t *testing.T) {
	var zero PathEvent
	require.Equal(t, PathEventUnknown, zero, "zero PathEvent = %d, want PathEventUnknown (%d)", zero, PathEventUnknown)
}

// 包装层嵌入内层 Stream 后，未覆写的能力自动转发，不必逐个实现可选接口。
func TestEmbeddedStreamForwardsCapabilities(t *testing.T) {
	inner := &enabledCapabilityStream{}
	var wrapper Stream = &forwardingCapabilityStream{Stream: inner}
	require.True(t, wrapper.SlotDraining(), "embedded stream lost SlotDraining")
	require.True(t, wrapper.InvalidateConn(), "embedded stream lost InvalidateConn")
	require.True(t, wrapper.RetireConn(), "embedded stream lost RetireConn")
	wrapper.ReportPathEvent(PathDead)
	require.Equal(t, PathDead, inner.lastEvent, "embedded stream lost ReportPathEvent: got %d, want PathDead (%d)", inner.lastEvent, PathDead)
	{
		err := wrapper.AwaitResponse(context.Background())
		require.ErrorIs(t, err, context.DeadlineExceeded, "embedded stream lost AwaitResponse: %v", err)
	}
	{
		alive, ok := wrapper.ConnAlive(context.Background())
		require.False(t, !alive || !ok, "embedded stream lost ConnAlive: (%v,%v)", alive, ok)
	}
}
