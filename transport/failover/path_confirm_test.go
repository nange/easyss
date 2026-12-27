package failover

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
	"github.com/nange/easyss/v3/transport/genpool"
	"github.com/stretchr/testify/require"
)

// confirmingTransport 记录恢复探测是否走 PathConfirmer；未实现该接口时恢复会走普通 Open。
type confirmingTransport struct {
	fakeTransport
	confirmed atomic.Int32
	confirm   func(context.Context) bool
}

func (c *confirmingTransport) ConfirmPath(ctx context.Context) bool {
	c.confirmed.Add(1)
	if c.confirm != nil {
		return c.confirm(ctx)
	}
	return true
}

func newPathConfirmTransport(primary, secondary transport.Transport, backoff []time.Duration) *Transport {
	return newTransport(Config{
		Primary:       primary,
		RescueTimeout: 200 * time.Millisecond,
		ProbeBackoff:  backoff,
		ProbeEndpoint: "/v3/probe",
		ProbeToken:    "token",
		BuildSecondary: func() (transport.Transport, error) {
			return secondary, nil
		},
	}, time.Hour)
}

func TestH2RecoveryUsesPathConfirm(t *testing.T) {
	primary := &confirmingTransport{}
	tr := newPathConfirmTransport(primary, &fakeTransport{}, []time.Duration{10 * time.Millisecond})
	t.Cleanup(func() { _ = tr.Close() })

	tr.ctl.markH2Down(errors.New("path unavailable"))
	waitFor(t, "h2 recovery path confirm", func() bool { return primary.confirmed.Load() >= 1 })
	waitFor(t, "h2 recovery", func() bool { return !tr.ctl.stateSnapshot().h2Down })
}

func TestH2RecoveryPathConfirmFailureRetriesAfterBackoff(t *testing.T) {
	primary := &confirmingTransport{confirm: func(context.Context) bool { return false }}
	tr := newPathConfirmTransport(primary, &fakeTransport{}, []time.Duration{10 * time.Millisecond, 20 * time.Millisecond})
	t.Cleanup(func() { _ = tr.Close() })

	tr.ctl.markH2Down(errors.New("path unavailable"))
	waitFor(t, "first path confirm", func() bool { return primary.confirmed.Load() >= 1 })
	waitFor(t, "retry after backoff", func() bool { return primary.confirmed.Load() >= 2 })
	require.True(t, tr.ctl.stateSnapshot().h2Down)
	require.Zero(t, primary.opened.Load(), "a failed path confirm must not fall through to an ordinary probe stream")
}

func TestH3RescueRecoveryUsesPathConfirm(t *testing.T) {
	primary := &confirmingTransport{}
	secondary := &confirmingTransport{}
	tr := newPathConfirmTransport(primary, secondary, []time.Duration{time.Hour})
	t.Cleanup(func() { _ = tr.Close() })

	tr.ctl.updateState(func(s *state) {
		s.h2Down = true
		s.h3CooldownUntil = time.Now().Add(20 * time.Millisecond)
	})
	waitFor(t, "h3 rescue path confirm", func() bool { return secondary.confirmed.Load() >= 1 })
	waitFor(t, "h3 cooldown cleared", func() bool { return !tr.ctl.h3CoolingDown() })
}

// pathGeneration 模拟会经历服务端重启的物理路径：healthy 为 false 时所有请求按连接失败处理。
type pathGeneration struct {
	healthy *atomic.Bool
}

func (g *pathGeneration) RoundTrip(req *http.Request) (*http.Response, error) {
	if !g.healthy.Load() {
		return nil, &transport.ConnectionFailureError{Cause: errors.New("dial refused")}
	}
	return &http.Response{
		StatusCode:    http.StatusOK,
		Status:        "200 OK",
		Header:        http.Header{"Content-Type": []string{"application/octet-stream"}},
		Body:          io.NopCloser(strings.NewReader("")),
		ContentLength: 0,
		Request:       req,
	}, nil
}

func (g *pathGeneration) Close() error { return nil }

// 服务端恢复后，failover 的 h2 恢复探测必须触发路径门立即确认，不能等路径门自己的下一轮退避。
func TestH2RecoveryAfterServerRestartIsPrompt(t *testing.T) {
	var healthy atomic.Bool
	primary, err := genpool.NewH2(genpool.H2Config{
		Priority: genpool.PoolConfig{
			NewGeneration:  func() genpool.Generation { return &pathGeneration{healthy: &healthy} },
			MaxGenerations: 1,
		},
		ServerURL:  "https://example.test",
		ProbeToken: "token",
	})
	require.NoError(t, err)
	tr := New(Config{
		Primary:        primary,
		BuildSecondary: func() (transport.Transport, error) { return &fakeTransport{}, nil },
		ProbeEndpoint:  config.EndpointProbe,
		ProbeToken:     "token",
		ProbeBackoff:   []time.Duration{20 * time.Millisecond},
		RescueTimeout:  200 * time.Millisecond,
	})
	t.Cleanup(func() { _ = tr.Close() })

	require.Eventually(t, func() bool {
		attempt, err := tr.Open(context.Background(), transport.OpenRequest{Endpoint: config.EndpointTCP})
		if err == nil {
			_ = attempt.Close()
		}
		return tr.ctl.stateSnapshot().h2Down
	}, 2*time.Second, 5*time.Millisecond, "h2 path was never marked down")

	healthy.Store(true)
	require.Eventually(t, func() bool { return !tr.ctl.stateSnapshot().h2Down },
		1*time.Second, 2*time.Millisecond, "h2 recovery waited for the path guard's own backoff")
}
