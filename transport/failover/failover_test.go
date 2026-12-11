package failover

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

type fakeStream struct {
	awaitErr error
	closed   atomic.Bool
}

func (s *fakeStream) Read([]byte) (int, error)    { return 0, io.EOF }
func (s *fakeStream) Write(p []byte) (int, error) { return len(p), nil }
func (s *fakeStream) CloseWrite() error           { return nil }
func (s *fakeStream) Close() error                { s.closed.Store(true); return nil }
func (s *fakeStream) AwaitResponse(context.Context) error {
	return s.awaitErr
}

type fakeTransport struct {
	openErr  error
	awaitErr error
	opened   atomic.Int32
}

func (f *fakeTransport) Open(context.Context, transport.OpenRequest) (transport.Stream, error) {
	f.opened.Add(1)
	if f.openErr != nil {
		return nil, f.openErr
	}
	return &fakeStream{awaitErr: f.awaitErr}, nil
}
func (f *fakeTransport) CloseIdle()                      {}
func (f *fakeTransport) Close() error                    { return nil }
func (f *fakeTransport) Stats() transport.TransportStats { return transport.TransportStats{} }

func newTestTransport(mode Mode, primary, secondary *fakeTransport) *Transport {
	return New(Config{
		Mode:          mode,
		Primary:       primary,
		RescueTimeout: time.Second,
		BuildSecondary: func() (transport.Transport, error) {
			if secondary == nil {
				return nil, errors.New("no h3")
			}
			return secondary, nil
		},
	})
}

// auto：h2 完全不通时用 h3 把这次请求救回来，并让后续请求直接走 h3。
func TestAutoRescuesWhenH2Fails(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	secondary := &fakeTransport{}
	tr := newTestTransport(ModeAuto, primary, secondary)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if stream == nil {
		t.Fatal("rescue must return a stream")
	}
	if secondary.opened.Load() != 1 {
		t.Fatalf("h3 opened %d times, want 1", secondary.opened.Load())
	}

	// 第二次请求不应再碰 h2（否则每个请求都白等一次超时）。
	before := primary.opened.Load()
	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err != nil {
		t.Fatalf("second Open: %v", err)
	}
	if primary.opened.Load() != before {
		t.Fatal("h2 must not be retried once it was declared down")
	}
}

// 传输层错误才算"h2 不通"；服务端明确拒绝是配置问题，绝不能触发协议切换。
func TestAutoDoesNotRescueOnRejection(t *testing.T) {
	primary := &fakeTransport{awaitErr: &transport.HandshakeRejectedError{StatusCode: 404, Status: "404 Not Found"}}
	secondary := &fakeTransport{}
	tr := newTestTransport(ModeAuto, primary, secondary)

	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err == nil {
		t.Fatal("expected the rejection to be returned")
	}
	if secondary.opened.Load() != 0 {
		t.Fatal("a rejected handshake must not switch to h3")
	}
}

// h3 也失败时记负缓存：后续请求不再尝试 h3，也不重建传输。
func TestH3FailureIsCached(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	secondary := &fakeTransport{openErr: errors.New("udp blocked")}
	tr := newTestTransport(ModeAuto, primary, secondary)

	for range 3 {
		if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err == nil {
			t.Fatal("expected an error when both transports fail")
		}
	}
	if got := secondary.opened.Load(); got != 1 {
		t.Fatalf("h3 opened %d times, want 1 (negative cache)", got)
	}
}

// h3 严格模式：只走 h3，不回退。
func TestModeH3Only(t *testing.T) {
	primary := &fakeTransport{}
	secondary := &fakeTransport{}
	tr := newTestTransport(ModeH3, primary, secondary)

	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if primary.opened.Load() != 0 {
		t.Fatal("strict h3 mode must never use h2")
	}
	if secondary.opened.Load() != 1 {
		t.Fatalf("h3 opened %d times, want 1", secondary.opened.Load())
	}
}

// h2 模式：不创建 h3，也不做任何切换。
func TestModeH2Only(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("down")}
	tr := newTestTransport(ModeH2, primary, &fakeTransport{})

	if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err == nil {
		t.Fatal("expected the h2 error")
	}
	if tr.loadSecondary() != nil {
		t.Fatal("h2 mode must not build the h3 transport")
	}
}

var _ = config.HTTP3RescueTimeout
