package http3

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	qhttp3 "github.com/apernet/quic-go/http3"
	"github.com/stretchr/testify/require"
)

// Close 必须取消并等待仍在解析/握手阶段的拨号；并发 Close 不得在第一次关闭完成前返回。
func TestCloseCancelsAndWaitsInFlightDial(t *testing.T) {
	entered := make(chan struct{})
	exited := make(chan struct{})
	var once sync.Once
	p := &quicPool{
		tr: &qhttp3.Transport{},
		cfg: Config{ResolveAddrs: func(ctx context.Context) ([]*net.UDPAddr, error) {
			once.Do(func() { close(entered) })
			<-ctx.Done()
			close(exited)
			return nil, ctx.Err()
		}},
	}
	dialDone := make(chan error, 1)
	go func() {
		_, err := p.dial(context.Background(), "127.0.0.1:1", nil, nil)
		dialDone <- err
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "dial never started")
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- p.Close() }()
	select {
	case err := <-closeDone:
		require.NoError(t, err, "Close")
	case <-time.After(2 * time.Second):
		require.FailNow(t, "Close did not cancel the in-flight dial")
	}
	select {
	case <-exited:
	default:
		require.FailNow(t, "Close returned before the in-flight dial exited")
	}
	select {
	case err := <-dialDone:
		require.Error(t, err, "dial unexpectedly succeeded")
	case <-time.After(2 * time.Second):
		require.FailNow(t, "dial goroutine did not exit")
	}
	{
		err := p.Close()
		require.NoError(t, err, "second Close")
	}
}

// 默认解析路径也必须受拨号 ctx 约束：Close 取消拨号时，不能还留在不受 ctx 影响的
// 系统解析里，否则等待在途拨号的 Close 会被无限拖住。
func TestServerAddrsHonorsCanceledDialContext(t *testing.T) {
	p := &quicPool{cfg: Config{ServerURL: "https://localhost:443"}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	{
		addrs, err := p.serverAddrs(ctx)
		require.Error(t, err, "serverAddrs returned %v for a canceled dial context, want an error", addrs)
	}
}

// 第一次 Close 被在途拨号拖住时，并发的第二次 Close 不能先返回，否则调用方会误以为
// 资源已经释放。
func TestConcurrentCloseWaitsForFirstClose(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	p := &quicPool{
		tr: &qhttp3.Transport{},
		cfg: Config{ResolveAddrs: func(context.Context) ([]*net.UDPAddr, error) {
			once.Do(func() { close(entered) })
			<-release
			return nil, context.Canceled
		}},
	}
	dialDone := make(chan error, 1)
	go func() {
		_, err := p.dial(context.Background(), "127.0.0.1:1", nil, nil)
		dialDone <- err
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "dial never started")
	}

	first := make(chan error, 1)
	go func() { first <- p.Close() }()
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.closed
	}, 2*time.Second, time.Millisecond, "first Close never marked the pool closed")
	second := make(chan error, 1)
	go func() { second <- p.Close() }()
	select {
	case err := <-second:
		require.FailNowf(t, "second Close returned while the first Close was still waiting for the dial", "second Close returned %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	for name, ch := range map[string]chan error{"first": first, "second": second} {
		select {
		case err := <-ch:
			require.NoError(t, err, "%s Close", name)
		case <-time.After(2 * time.Second):
			require.FailNowf(t, "Close did not return", "%s Close did not return within 2s", name)
		}
	}
	select {
	case err := <-dialDone:
		require.Error(t, err, "dial unexpectedly succeeded")
	case <-time.After(2 * time.Second):
		require.FailNow(t, "dial goroutine did not exit")
	}
}
