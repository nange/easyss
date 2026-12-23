package failover

import (
	"context"
	"errors"
	"testing"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/diag"
	"github.com/stretchr/testify/require"
)

// 服务端在首记录写入阶段就明确拒绝时同样不是传输层失败：写错误必须原样抛出，h2 不判死。
// 拒绝原因（口令、限流、端点）不会因为换协议或重连而消失，判死等于把 h2 永久关掉。
func TestRejectionDuringBootstrapWriteDoesNotSwitch(t *testing.T) {
	rejected := &transport.HandshakeRejectedError{StatusCode: 429, Status: "429 Too Many Requests"}
	primary := &fakeTransport{stream: &fakeStream{writeErr: rejected}}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	require.NoError(t, err, "Open")
	{
		_, err := stream.Write([]byte("record"))
		require.True(t, transport.IsHandshakeRejected(err), "write error = %v, want the rejection passed through unchanged", err)
	}
	require.False(t, tr.ctl.stateSnapshot().h2Down, "a rejection during the bootstrap write must not mark h2 down")
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "second Open")
	}
	require.EqualValues(t, 0, secondary.opened.Load(), "a rejected handshake must not switch to h3")
}

// 救援流拿不到响应（服务端没开 h3、UDP 被封锁）时，连续失败达到阈值就暂停 h3：
// 否则 h2 判死期间的每个请求都要白付一次握手超时。
func TestRescueFailuresPauseH3(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	secondary := &fakeTransport{stream: &fakeStream{awaitErr: context.DeadlineExceeded}}
	tr := newTestTransport(primary, secondary, nil)

	// 第一次 Open 把 h2 的开流错误如实返回并判死，之后才走 h3 救援。
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.Error(t, err, "the first Open must surface the h2 error")
	}
	rescue := func() {
		stream, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "rescue Open")
		_ = stream.AwaitResponse(context.Background())
	}
	for range config.HTTP3RescueFailThreshold {
		rescue()
	}
	{
		got := secondary.opened.Load()
		require.EqualValues(t, config.HTTP3RescueFailThreshold, got, "h3 opened %d times, want %d", got, config.HTTP3RescueFailThreshold)
	}

	// 冷却期内不再尝试 h3：请求立刻失败，而不是再等一次握手超时。
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.Error(t, err, "expected a fast failure while h3 is cooling down")
	}
	{
		got := secondary.opened.Load()
		require.EqualValues(t, config.HTTP3RescueFailThreshold, got, "h3 was retried during the cooldown: %d opens", got)
	}
	{
		state := tr.Stats().H3State
		require.Equal(t, diag.H3StateCooling, state, "H3State = %q, want cooling", state)
	}
}

// 一次成功必须清零连续失败计数：偶发丢包不能累积成暂停。
func TestRescueSuccessResetsFailures(t *testing.T) {
	primary := &fakeTransport{openErr: errors.New("tcp blocked")}
	secondary := &fakeTransport{stream: &fakeStream{awaitErr: context.DeadlineExceeded}}
	tr := newTestTransport(primary, secondary, nil)

	// 第一次 Open 把 h2 的开流错误如实返回并判死，之后才走 h3 救援。
	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.Error(t, err, "the first Open must surface the h2 error")
	}
	rescue := func() {
		stream, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.NoError(t, err, "rescue Open")
		_ = stream.AwaitResponse(context.Background())
	}

	rescue()                         // 第 1 次失败
	secondary.stream = &fakeStream{} // 一次成功
	rescue()
	rescue() // 重新从 1 开始计数

	require.False(t, tr.ctl.h3CoolingDown(), "a successful rescue must reset the failure count")
}

// 关闭后并发到达的 Open 不能惰性建出 h3 传输：Close 已经跑完，那个传输（及其 UDP
// socket 与 goroutine）永远不会被关闭。
func TestOpenAfterCloseDoesNotBuildSecondary(t *testing.T) {
	primary := &fakeTransport{}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, nil)

	{
		err := tr.Close()
		require.NoError(t, err, "Close")
	}
	tr.ctl.updateState(func(s *state) { s.h2Down = true }) // 让 Open 走 h3 救援分支

	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.ErrorIs(t, err, errClosed, "Open after Close = %v, want errClosed", err)
	}
	require.EqualValues(t, 0, secondary.opened.Load(), "a closed transport must not build the h3 transport")
}

// h3 构建立即失败时 secondary 始终为 nil：Stats 仍必须报 unsupported，而不是被"池还没建"
// 的提前返回遮成 standby。
func TestStatsKeepUnsupportedWithoutPool(t *testing.T) {
	tr := newTestTransport(&fakeTransport{}, nil, nil)
	tr.ctl.updateState(func(s *state) { s.h2Down = true })

	{
		_, err := tr.Open(context.Background(), transport.OpenRequest{})
		require.Error(t, err, "expected the rescue to fail when h3 cannot be built")
	}
	{
		state := tr.Stats().H3State
		require.Equal(t, diag.H3StateUnsupported, state, "H3State = %q, want unsupported", state)
	}
}

// auto 的握手失败日志靠 ServerAddrDescriber 归因：failover 必须把主传输的地址转发出去。
func TestServerAddrDelegated(t *testing.T) {
	primary := &fakeAddrTransport{fakeTransport: fakeTransport{}, addr: "example.com:443"}
	tr := New(Config{Primary: primary, BuildSecondary: func() (transport.Transport, error) {
		return &fakeTransport{}, nil
	}})
	{
		got, want := tr.ServerAddr(), "example.com:443"
		require.Equal(t, want, got, "ServerAddr = %q, want %q", got, want)
	}
}

type fakeAddrTransport struct {
	fakeTransport
	addr string
}

func (f *fakeAddrTransport) ServerAddr() string { return f.addr }
