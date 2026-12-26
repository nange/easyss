package http2

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

// A live logical generation must keep serving attached streams while rotation
// moves new streams to a successor built by the normal net/http adapter.
func TestGenerationRotationKeepsInflightH2StreamAlive(t *testing.T) {
	releaseA := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseA) }) }
	t.Cleanup(release)

	var conns atomic.Int32
	var closed atomic.Int32
	startedA := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r.Body, buf); err != nil {
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pong"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		if r.Header.Get(config.HeaderXES) != "A" {
			return
		}
		close(startedA)
		select {
		case <-releaseA:
			_, _ = w.Write([]byte("tail"))
		case <-r.Context().Done():
		}
	}))
	srv.EnableHTTP2 = true
	srv.Config.Protocols = &http.Protocols{}
	srv.Config.Protocols.SetHTTP2(true)
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			conns.Add(1)
		case http.StateClosed:
			closed.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	tr, err := New(Config{
		ServerURL: srv.URL,
		TLSConfig: &utls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 测试服务器自签证书
			NextProtos:         config.NextProtos,
		},
		Timeouts: config.Timeouts{Base: time.Second, ConnLifetime: 80 * time.Millisecond},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	open := func(salt string) transport.Attempt {
		t.Helper()
		attempt, err := tr.Open(context.Background(), transport.OpenRequest{
			Endpoint: config.EndpointTCP, Salt: salt, HighPriority: true,
		})
		require.NoError(t, err)
		_, err = attempt.Write([]byte("ping"))
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		require.NoError(t, attempt.AwaitResponse(ctx))
		got := make([]byte, 4)
		_, err = io.ReadFull(attempt, got)
		require.NoError(t, err)
		require.Equal(t, "pong", string(got))
		return attempt
	}

	first := open("A")
	select {
	case <-startedA:
	case <-time.After(3 * time.Second):
		require.FailNow(t, "server never saw the first stream")
	}
	require.Eventually(t, func() bool { return conns.Load() == 1 }, 3*time.Second, time.Millisecond)

	// ConnLifetime is wall-clock based; wait past expiry before opening the successor.
	time.Sleep(120 * time.Millisecond)
	second := open("B")
	require.Eventually(t, func() bool { return conns.Load() >= 2 }, 3*time.Second, time.Millisecond)
	require.Zero(t, closed.Load(), "the first logical generation still carries an inflight stream")

	release()
	tail := make([]byte, 4)
	_, err = io.ReadFull(first, tail)
	require.NoError(t, err)
	require.Equal(t, "tail", string(tail))
	require.NoError(t, first.Close())
	require.NoError(t, second.Close())
	require.Eventually(t, func() bool { return closed.Load() >= 1 }, 3*time.Second, time.Millisecond)
}
