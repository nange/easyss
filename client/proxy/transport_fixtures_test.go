package proxy

import (
	"context"
	"io"
	"sync"

	"github.com/nange/easyss/v3/client/session"
	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/shaper"
	"github.com/nange/easyss/v3/transport"
)

// mockStream 是只关心数据面的最小测试流：读立即 EOF，写可注入错误。
type mockStream struct {
	writeErr error
	written  []byte
}

func (s *mockStream) Read(p []byte) (int, error) { return 0, io.EOF }
func (s *mockStream) Write(p []byte) (int, error) {
	if s.writeErr != nil {
		return 0, s.writeErr
	}
	s.written = append(s.written, p...)
	return len(p), nil
}
func (s *mockStream) CloseWrite() error { return nil }
func (s *mockStream) Close() error      { return nil }

// plainAttempt 把只关心数据面的测试流包装成 Attempt：响应立即就绪、判活未知、
// 治理一律报告未处理（走全局回收兜底）。
type plainAttempt struct {
	transport.Stream
}

func (plainAttempt) MarkBootstrapSent()                     {}
func (plainAttempt) AwaitResponse(context.Context) error    { return nil }
func (plainAttempt) ConnAlive(context.Context) (bool, bool) { return false, false }
func (plainAttempt) Draining() bool                         { return false }
func (plainAttempt) Abort(transport.AbortDisposition) bool  { return false }

type mockTransport struct {
	mu             sync.Mutex
	openCount      int
	closeIdleCount int
	streams        []transport.Stream
	openErrs       []error
	transportStats transport.TransportStats
	// onCloseIdle 在计数递增后回调，供用例断言无按代失效时的回退顺序。
	onCloseIdle func()
}

func (m *mockTransport) Open(ctx context.Context, req transport.OpenRequest) (transport.Attempt, error) {
	m.mu.Lock()
	idx := m.openCount
	m.openCount++
	m.mu.Unlock()

	if idx < len(m.openErrs) && m.openErrs[idx] != nil {
		return nil, m.openErrs[idx]
	}
	if idx < len(m.streams) {
		if att, ok := m.streams[idx].(transport.Attempt); ok {
			return att, nil
		}
		return plainAttempt{Stream: m.streams[idx]}, nil
	}
	return plainAttempt{Stream: &mockStream{}}, nil
}

func (m *mockTransport) CloseIdle() {
	m.mu.Lock()
	m.closeIdleCount++
	hook := m.onCloseIdle
	m.mu.Unlock()
	if hook != nil {
		hook()
	}
}

func (m *mockTransport) Stats() transport.TransportStats { return m.transportStats }
func (m *mockTransport) Close() error                    { return nil }

func (m *mockTransport) openCalls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.openCount
}

// saltCapturingTransport 包装 Transport 并记录每次 Open 的 Salt。
type saltCapturingTransport struct {
	inner transport.Transport
	mu    sync.Mutex
	salts []string
}

func (t *saltCapturingTransport) Open(ctx context.Context, req transport.OpenRequest) (transport.Attempt, error) {
	t.mu.Lock()
	t.salts = append(t.salts, req.Salt)
	t.mu.Unlock()
	return t.inner.Open(ctx, req)
}

func (t *saltCapturingTransport) CloseIdle()                      {}
func (t *saltCapturingTransport) Stats() transport.TransportStats { return transport.TransportStats{} }
func (t *saltCapturingTransport) Close() error                    { return t.inner.Close() }

// testStreamMasterKey 与测试夹具构造的会话主密钥一致，用例据此解出服务端方向的记录。
func testStreamMasterKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

func newTestStreamHandler(tr transport.Transport) *StreamHandler {
	h, err := NewStreamHandler(StreamHandlerConfig{
		Opener:   session.NewOpener(tr, testStreamMasterKey(), shaper.Config{}),
		Timeouts: config.Timeouts{},
	})
	if err != nil {
		panic(err)
	}
	return h
}
