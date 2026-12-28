package proxy

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 模拟外层 exchangeFor 与 flight 之间的窗口内已有条目：进入 flight 后必须重查并直接
// 复用，不能再跑 OpenExchange——首载荷会写进一条马上被丢弃的引导记录，调用方随后还会
// 在复用的交换上再发一次。
func TestCreateExchangeReusesRegisteredEntry(t *testing.T) {
	existingStream := newBlockingStream()
	existing := newUDPExchangeForTest(existingStream)
	var opens atomic.Int32
	p := newUDPPool(udpPoolOptions{
		OpenExchange: func(context.Context, string, []byte) (*UDPExchange, error) {
			opens.Add(1)
			return newUDPExchangeForTest(newBlockingStream()), nil
		},
	})
	p.exchanges["client_target"] = existing

	creation, err := p.createExchange(context.Background(), "client_target", "target:53", []byte("q"), new(int))
	require.NoError(t, err, "createExchange")
	require.Same(t, existing, creation.ue, "returned %p, want the already registered exchange %p", creation.ue, existing)
	require.False(t, creation.created, "reusing an existing exchange must not report created")
	{
		got := opens.Load()
		require.Equal(t, int32(0), got, "OpenExchange calls = %d, want 0", got)
	}
	require.False(t, existingStream.isClosed(), "the reused exchange must stay open")
}

// flight 内重查命中的复用者与本次创建者持有同一个 token；经 flight 路径覆盖
// (created=false, owner==token)。若归属判定只看 owner，调用方会跳过 Send 并多起一个
// receiveLoop。入口快路径会遮蔽复用分支，所以这里直接走 acquireExchangeFlight。
func TestAcquireExchangeFlightReuseIsNotCreated(t *testing.T) {
	existingStream := newBlockingStream()
	existing := newUDPExchangeForTest(existingStream)
	var opens atomic.Int32
	p := newUDPPool(udpPoolOptions{
		OpenExchange: func(context.Context, string, []byte) (*UDPExchange, error) {
			opens.Add(1)
			return newUDPExchangeForTest(newBlockingStream()), nil
		},
	})
	p.exchanges["client_target"] = existing

	ue, created, err := p.acquireExchangeFlight(context.Background(), "client_target", "target:53", []byte("q"))
	require.NoError(t, err, "acquireExchangeFlight")
	require.Same(t, existing, ue, "returned %p, want the already registered exchange %p", ue, existing)
	require.False(t, created, "a caller reusing a registered exchange must not report created")
	{
		got := opens.Load()
		require.Equal(t, int32(0), got, "OpenExchange calls = %d, want 0", got)
	}
	require.False(t, existingStream.isClosed(), "the reused exchange must stay open")
}

// 入口重查之后同 key 的 flight 串行，正常流程不会再插入条目；这里防御的是将来新增的
// 写点。若真的出现条目，覆盖会让旧交换失去回收者，复用则意味着首个载荷已经在即将
// 丢弃的流上发过一遍；两者都不能做，关掉新交换并报错。
func TestCreateExchangeRefusesRegistrationDuringFlight(t *testing.T) {
	existingStream := newBlockingStream()
	existing := newUDPExchangeForTest(existingStream)
	freshStream := newBlockingStream()

	p := newUDPPool(udpPoolOptions{})
	p.opts.OpenExchange = func(context.Context, string, []byte) (*UDPExchange, error) {
		p.mu.Lock()
		p.exchanges["client_target"] = existing
		p.mu.Unlock()
		return newUDPExchangeForTest(freshStream), nil
	}

	_, err := p.createExchange(context.Background(), "client_target", "target:53", []byte("q"), new(int))
	require.Error(t, err, "createExchange must refuse a registration that appeared during OpenExchange")
	{
		got := p.exchanges["client_target"]
		require.Same(t, existing, got, "registered exchange = %p, want %p", got, existing)
	}
	require.True(t, freshStream.isClosed(), "the freshly opened duplicate must be closed")
	require.False(t, existingStream.isClosed(), "the already registered exchange must stay open")
}

// singleflight 合并创建时只能有一个调用者拿到 created=true（由它启动 receiveLoop）；
// 等待者共享同一个交换。singleflight 的 shared 对执行者也可能是 true，不能用它判断。
func TestAcquireExchangeSharedFlightCreatesOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var opens atomic.Int32
		releaseOpen := make(chan struct{})
		p := newUDPPool(udpPoolOptions{
			OpenExchange: func(context.Context, string, []byte) (*UDPExchange, error) {
				opens.Add(1)
				<-releaseOpen
				return newUDPExchangeForTest(newBlockingStream()), nil
			},
		})

		const callers = 16
		start := make(chan struct{})
		results := make(chan *UDPExchange, callers)
		var createdCount atomic.Int32
		var wg sync.WaitGroup
		for range callers {
			wg.Go(func() {
				<-start
				ue, created, err := p.acquireExchange(context.Background(), "client_target", "target:53", []byte("q"))
				if err != nil {
					assert.NoError(t, err, "acquireExchange")
					return
				}
				if created {
					createdCount.Add(1)
				}
				results <- ue
			})
		}
		close(start)
		synctest.Wait() // 创建者阻塞在 OpenExchange，其余调用者阻塞在 singleflight
		close(releaseOpen)
		wg.Wait()
		close(results)

		{
			got := opens.Load()
			require.Equal(t, int32(1), got, "OpenExchange calls = %d, want 1", got)
		}
		{
			got := createdCount.Load()
			require.Equal(t, int32(1), got, "created callers = %d, want exactly 1", got)
		}
		var first *UDPExchange
		for ue := range results {
			if first == nil {
				first = ue
				continue
			}
			require.Same(t, first, ue, "callers got different exchanges: %p and %p", ue, first)
		}
		p.close()
	})
}

func TestAcquireExchangeRefusesAfterClose(t *testing.T) {
	stream := newBlockingStream()
	p := newUDPPool(udpPoolOptions{
		OpenExchange: func(context.Context, string, []byte) (*UDPExchange, error) {
			return newUDPExchangeForTest(stream), nil
		},
	})
	p.close()

	{
		_, _, err := p.acquireExchange(context.Background(), "client_target", "target:53", nil)
		require.ErrorIs(t, err, errSocksServerClosed, "acquireExchange error = %v, want errSocksServerClosed", err)
	}
	require.True(t, stream.isClosed(), "an exchange opened after close must be closed")
}

// trackedConn 只用于断言池是否关闭了某条 socket。
type trackedConn struct{ closed atomic.Bool }

func (c *trackedConn) Read([]byte) (int, error)    { return 0, io.EOF }
func (c *trackedConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *trackedConn) Close() error {
	c.closed.Store(true)
	return nil
}
func (c *trackedConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *trackedConn) RemoteAddr() net.Addr             { return &net.UDPAddr{} }
func (c *trackedConn) SetDeadline(time.Time) error      { return nil }
func (c *trackedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *trackedConn) SetWriteDeadline(time.Time) error { return nil }

// 直连路径与 exchange 路径有同一个登记窗口：后到的 flight 不能覆盖已登记的 socket，
// 否则旧 socket 的读循环（现已无 deadline）会永久泄漏。
func TestAcquireDirectKeepsExistingRegistration(t *testing.T) {
	existingStream := &trackedConn{}
	existing := &directUDPConn{conn: existingStream}
	freshStream := &trackedConn{}

	p := newUDPPool(udpPoolOptions{})
	p.opts.Dial = func(context.Context, string, string) (net.Conn, error) {
		p.mu.Lock()
		p.direct["direct_key"] = existing
		p.mu.Unlock()
		return freshStream, nil
	}

	dc, created, err := p.acquireDirect("direct_key", "target:53")
	require.NoError(t, err, "acquireDirect")
	require.Same(t, existing, dc, "returned %p, want the already registered direct conn %p", dc, existing)
	require.False(t, created, "reusing an existing direct conn must not report created")
	{
		got := p.direct["direct_key"]
		require.Same(t, existing, got, "registered direct conn = %p, want %p", got, existing)
	}
	require.True(t, freshStream.closed.Load(), "the freshly dialed duplicate socket must be closed")
	require.False(t, existingStream.closed.Load(), "the reused direct conn must stay open")
}

// singleflight 合并时只能有一个调用者拿到 created=true（由它启动读循环）。
func TestAcquireDirectSharedFlightCreatesOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dials atomic.Int32
		releaseDial := make(chan struct{})
		p := newUDPPool(udpPoolOptions{
			Dial: func(context.Context, string, string) (net.Conn, error) {
				dials.Add(1)
				<-releaseDial
				return &trackedConn{}, nil
			},
		})

		const callers = 16
		start := make(chan struct{})
		results := make(chan *directUDPConn, callers)
		var createdCount atomic.Int32
		var wg sync.WaitGroup
		for range callers {
			wg.Go(func() {
				<-start
				dc, created, err := p.acquireDirect("direct_key", "target:53")
				if err != nil {
					assert.NoError(t, err, "acquireDirect")
					return
				}
				if created {
					createdCount.Add(1)
				}
				results <- dc
			})
		}
		close(start)
		synctest.Wait() // 拨号者阻塞在 Dial，其余调用者阻塞在 singleflight
		close(releaseDial)
		wg.Wait()
		close(results)

		{
			got := dials.Load()
			require.Equal(t, int32(1), got, "Dial calls = %d, want 1", got)
		}
		{
			got := createdCount.Load()
			require.Equal(t, int32(1), got, "created callers = %d, want exactly 1", got)
		}
		var first *directUDPConn
		for dc := range results {
			if first == nil {
				first = dc
				continue
			}
			require.Same(t, first, dc, "callers got different direct conns: %p and %p", dc, first)
		}
		p.close()
	})
}

// TestRemoveExchangeKeepsReplacement 固定"过期的 receiveLoop 收尾不得删掉
// 新交换"：驱逐/空闲清理摘除旧交换后，同一 key 可能已经登记了替代者；旧
// receiveLoop 的 defer 若无条件 delete，会把替代者从池里抹掉，留下一个无人
// 回收的交换（非 DNS 的 UDP 交换没有读空闲定时器）。
func TestRemoveExchangeKeepsReplacement(t *testing.T) {
	p := newUDPPool(udpPoolOptions{})

	oldStream := newBlockingStream()
	old := newUDPExchangeForTest(oldStream)
	replacementStream := newBlockingStream()
	replacement := newUDPExchangeForTest(replacementStream)

	p.exchanges["client_target"] = replacement
	p.removeExchange("client_target", old)

	{
		got := p.exchanges["client_target"]
		require.Same(t, replacement, got, "replacement exchange was removed from the pool: got %p, want %p", got, replacement)
	}
	require.True(t, oldStream.isClosed(), "the removed exchange must still be closed")
	require.False(t, replacementStream.isClosed(), "the replacement exchange must not be closed")
}

// TestAddUDPRelayRefusesAfterClose 固定“Close 扫描过表之后不再接受新中继”：
// 否则在扫描与登记之间插入的 socket 不会被任何一方关闭。
func TestAddUDPRelayRefusesAfterClose(t *testing.T) {
	s := &Socks5Server{}
	s.closeUDPRelays()

	require.False(t, s.addUDPRelay(&udpRelay{}), "relay registration must be refused after the server is closed")
}

// TestRemoveExchangeDeletesOwnEntry 覆盖正常收尾：条目仍指向本交换时删除。
func TestRemoveExchangeDeletesOwnEntry(t *testing.T) {
	p := newUDPPool(udpPoolOptions{})
	stream := newBlockingStream()
	ue := newUDPExchangeForTest(stream)
	p.exchanges["client_target"] = ue

	p.removeExchange("client_target", ue)

	{
		_, ok := p.exchanges["client_target"]
		require.False(t, ok, "the owning exchange should be removed from the pool")
	}
	require.True(t, stream.isClosed(), "the removed exchange must be closed")
}
