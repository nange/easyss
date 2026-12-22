package transport

import (
	"context"
	"testing"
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
	if stream.SlotDraining() {
		t.Fatal("default SlotDraining = true, want false")
	}
	if err := stream.AwaitResponse(context.Background()); err != nil {
		t.Fatalf("default AwaitResponse = %v, want nil", err)
	}
	if alive, ok := stream.ConnAlive(context.Background()); alive || ok {
		t.Fatalf("default ConnAlive = (%v,%v), want unknown", alive, ok)
	}
	if stream.InvalidateConn() {
		t.Fatal("default InvalidateConn = true, want false")
	}
	if stream.RetireConn() {
		t.Fatal("default RetireConn = true, want false")
	}
	stream.ReportPathEvent(PathDead) // default no-op must not panic
	stream.MarkBootstrapSent()       // no-op must not panic
}

// PathEvent 的零值是"没有结论"，消费方必须忽略。
func TestPathEventZeroValueIsUnknown(t *testing.T) {
	var zero PathEvent
	if zero != PathEventUnknown {
		t.Fatalf("zero PathEvent = %d, want PathEventUnknown (%d)", zero, PathEventUnknown)
	}
}

// 包装层嵌入内层 Stream 后，未覆写的能力自动转发，不必逐个实现可选接口。
func TestEmbeddedStreamForwardsCapabilities(t *testing.T) {
	inner := &enabledCapabilityStream{}
	var wrapper Stream = &forwardingCapabilityStream{Stream: inner}
	if !wrapper.SlotDraining() {
		t.Fatal("embedded stream lost SlotDraining")
	}
	if !wrapper.InvalidateConn() {
		t.Fatal("embedded stream lost InvalidateConn")
	}
	if !wrapper.RetireConn() {
		t.Fatal("embedded stream lost RetireConn")
	}
	wrapper.ReportPathEvent(PathDead)
	if inner.lastEvent != PathDead {
		t.Fatalf("embedded stream lost ReportPathEvent: got %d, want PathDead (%d)", inner.lastEvent, PathDead)
	}
	if err := wrapper.AwaitResponse(context.Background()); err != context.DeadlineExceeded {
		t.Fatalf("embedded stream lost AwaitResponse: %v", err)
	}
	if alive, ok := wrapper.ConnAlive(context.Background()); !alive || !ok {
		t.Fatalf("embedded stream lost ConnAlive: (%v,%v)", alive, ok)
	}
}
