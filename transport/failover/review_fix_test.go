package failover

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

// bootstrap 首写期间调用方 ctx 超时（错误链里带 context.DeadlineExceeded）不是路径失败：
// 不能把整条 h2 判死，下一次请求仍应走 h2。
func TestBootstrapWriteDeadlineDoesNotMarkH2Down(t *testing.T) {
	primary := &fakeTransport{stream: &fakeStream{
		writeErr: fmt.Errorf("%w: %w", io.ErrClosedPipe, context.DeadlineExceeded),
	}}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
	t.Cleanup(func() { _ = tr.Close() })

	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := stream.Write([]byte("bootstrap")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("write error = %v, want DeadlineExceeded preserved", err)
	}
	if tr.h2Down.Load() {
		t.Fatal("a caller deadline during the first write must not mark h2 down")
	}
	before := primary.opened.Load()
	next, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open after deadline: %v", err)
	}
	_ = next.Close()
	if primary.opened.Load() != before+1 || secondary.opened.Load() != 0 {
		t.Fatalf("next Open must stay on h2: primary=%d secondary=%d",
			primary.opened.Load(), secondary.opened.Load())
	}
}

// 升级流的 bootstrap 等待窗口到期（等待 ctx 已超时）不能当作 h3 路径失败；但 awaiter 自己
// 返回的 DeadlineExceeded（等待 ctx 仍有效）仍是真实失败，用于救援/升级负反馈。
func TestBootstrapAwaitDeadlineDependsOnWaitContext(t *testing.T) {
	t.Run("upgraded", func(t *testing.T) {
		h := newUpgradeHarness(t)
		h.startUpgraded(t, time.Now())
		epoch := h.tr.upgradeEpoch.Load()
		h.secondary.stream = &fakeStream{awaitErr: context.DeadlineExceeded}
		stream, err := h.tr.Open(context.Background(), transport.OpenRequest{})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		if err := stream.(transport.ResponseAwaiter).AwaitResponse(expired); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("AwaitResponse = %v, want DeadlineExceeded", err)
		}
		if got := h.tr.upgradeFailStreak; got != 0 {
			t.Fatalf("upgradeFailStreak after expired wait ctx = %d, want 0", got)
		}
		if err := stream.(transport.ResponseAwaiter).AwaitResponse(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("AwaitResponse = %v, want DeadlineExceeded", err)
		}
		if got := h.tr.upgradeFailStreak; got != 1 {
			t.Fatalf("upgradeFailStreak after live-ctx DeadlineExceeded = %d, want 1", got)
		}
		_ = epoch
		_ = stream.Close()
	})
	t.Run("rescue", func(t *testing.T) {
		primary := &fakeTransport{openErr: errors.New("tcp blocked")}
		secondary := &fakeTransport{stream: &fakeStream{awaitErr: context.DeadlineExceeded}}
		tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
		t.Cleanup(func() { _ = tr.Close() })
		if _, err := tr.Open(context.Background(), transport.OpenRequest{}); err == nil {
			t.Fatal("expected the h2 open error")
		}
		stream, err := tr.Open(context.Background(), transport.OpenRequest{})
		if err != nil {
			t.Fatalf("rescue Open: %v", err)
		}
		expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		if err := stream.(transport.ResponseAwaiter).AwaitResponse(expired); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("AwaitResponse = %v, want DeadlineExceeded", err)
		}
		if got := tr.h3Failures.Load(); got != 0 {
			t.Fatalf("h3Failures after expired wait ctx = %d, want 0", got)
		}
		if tr.h3CoolingDown() {
			t.Fatal("expired wait ctx must not arm the rescue cooldown")
		}
		if err := stream.(transport.ResponseAwaiter).AwaitResponse(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("AwaitResponse = %v, want DeadlineExceeded", err)
		}
		if got := tr.h3Failures.Load(); got != 1 {
			t.Fatalf("h3Failures after live-ctx DeadlineExceeded = %d, want 1", got)
		}
	})
}

// h2 恢复后，恢复前打开的旧 watchStream 迟到的 InvalidateConn / ErrConnRetired 不能再把
// 新代 h2 判死；新代流自己的失效信号仍然有效。
func TestStaleH2StreamSignalsIgnoredAfterRecovery(t *testing.T) {
	primary := &fakeTransport{}
	secondary := &fakeTransport{}
	tr := newTestTransport(primary, secondary, []time.Duration{time.Hour})
	t.Cleanup(func() { _ = tr.Close() })

	s1, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open s1: %v", err)
	}
	s2, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open s2: %v", err)
	}
	s1.(transport.ConnInvalidator).InvalidateConn()
	if !tr.h2Down.Load() {
		t.Fatal("current-generation invalidation must mark h2 down")
	}
	gen := tr.h2DownGen.Load()
	if !tr.finishH2Recovery(gen) {
		t.Fatal("finishH2Recovery failed")
	}
	if tr.h2Down.Load() {
		t.Fatal("h2 should be recovered")
	}

	// 旧代流 S2 的迟到失效：InvalidateConn 与 ErrConnRetired 都不能重新判死。
	s2.(transport.ConnInvalidator).InvalidateConn()
	if tr.h2Down.Load() {
		t.Fatal("a pre-recovery watchStream must not re-mark recovered h2 down via InvalidateConn")
	}
	primary.stream.readErr = transport.ErrConnRetired
	if _, err := s2.Read(make([]byte, 4)); !errors.Is(err, transport.ErrConnRetired) {
		t.Fatalf("old stream Read = %v, want ErrConnRetired", err)
	}
	if tr.h2Down.Load() {
		t.Fatal("a pre-recovery watchStream must not re-mark recovered h2 down via ErrConnRetired")
	}

	// 新代流（恢复后 Open）仍能触发判死。
	s3, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open s3: %v", err)
	}
	if _, err := s3.Read(make([]byte, 4)); !errors.Is(err, transport.ErrConnRetired) {
		t.Fatalf("new stream Read = %v, want ErrConnRetired", err)
	}
	if !tr.h2Down.Load() {
		t.Fatal("a current-generation stream signal must still mark h2 down")
	}
}

// probeInFlight 期间达到阈值的 upgradeFailStreak 在探针结束后必须重放请求，不能丢证据。
func TestRetainedStreamFailureEvidenceRetriedAfterProbeFinishes(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	epoch := h.tr.upgradeEpoch.Load()
	now := time.Now()
	h.tr.stateMu.Lock()
	h.tr.probeInFlight = true
	h.tr.nextProbeAt = now.Add(time.Hour)
	h.tr.lastProbeAt = now.Add(-config.H3UpgradeStreamProbeMinInterval - time.Second)
	h.tr.probeRound++
	round := h.tr.probeRound
	h.tr.stateMu.Unlock()

	for range config.H3UpgradeStreamFailThreshold {
		h.tr.observeUpgradeResult(epoch, false)
	}
	h.tr.stateMu.Lock()
	if got := h.tr.upgradeFailStreak; got != config.H3UpgradeStreamFailThreshold {
		t.Fatalf("retained streak = %d, want %d", got, config.H3UpgradeStreamFailThreshold)
	}
	launch := probeRoundLaunch{phase: upgradePhase(h.tr.upgrade.Load()), epoch: epoch}
	h.tr.stateMu.Unlock()
	if h.tr.probeUrgentPending {
		t.Fatal("urgent probe must stay pending=false while it was rejected in flight")
	}

	var calls atomic.Int32
	h.tr.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(1<<20, 60*time.Millisecond)
		}
		return outcomeOK(2<<20, 60*time.Millisecond)
	}
	h.tr.runProbeRound(round, false, true, launch)
	if got := calls.Load(); got != 2 {
		t.Fatalf("probe calls = %d, want 2", got)
	}
	h.tr.stateMu.Lock()
	pending, streak := h.tr.probeUrgentPending, h.tr.upgradeFailStreak
	h.tr.stateMu.Unlock()
	if !pending || streak != 0 {
		t.Fatalf("after probe finished: pending=%v streak=%d, want true/0", pending, streak)
	}
}

// 探针刚结束仍在 30s 节流窗内：保留证据并挂起 urgent，把短退避排到最早可发起时刻，
// 到期后无需新的真实流失败也能自动发起归因探针。
func TestRetainedStreamFailureEvidenceSchedulesDelayedUrgent(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	epoch := h.tr.upgradeEpoch.Load()
	now := time.Now()
	h.tr.stateMu.Lock()
	h.tr.probeInFlight = true
	h.tr.nextProbeAt = now.Add(time.Hour)
	h.tr.lastProbeAt = now
	h.tr.probeRound++
	round := h.tr.probeRound
	launch := probeRoundLaunch{phase: upgradePhase(h.tr.upgrade.Load()), epoch: epoch}
	h.tr.stateMu.Unlock()
	for range config.H3UpgradeStreamFailThreshold {
		h.tr.observeUpgradeResult(epoch, false)
	}
	var calls atomic.Int32
	h.tr.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(1<<20, 60*time.Millisecond)
		}
		return outcomeOK(2<<20, 60*time.Millisecond)
	}
	h.tr.runProbeRound(round, false, true, launch)
	h.tr.stateMu.Lock()
	pending := h.tr.probeUrgentPending
	streak := h.tr.upgradeFailStreak
	backoff := h.tr.probeUrgentBackoffUntil
	h.tr.stateMu.Unlock()
	if !pending || streak != config.H3UpgradeStreamFailThreshold {
		t.Fatalf("throttled completion: pending=%v streak=%d, want true/%d",
			pending, streak, config.H3UpgradeStreamFailThreshold)
	}
	if !backoff.After(time.Now()) || backoff.Sub(now) > config.H3UpgradeStreamProbeMinInterval+time.Second {
		t.Fatalf("probeUrgentBackoffUntil = %v (from %v), want the 30s min interval", backoff, now)
	}

	h.tr.stateMu.Lock()
	h.tr.probeUrgentBackoffUntil = time.Now().Add(-time.Second)
	h.tr.stateMu.Unlock()
	h.tr.upgradeTick(time.Now())
	h.waitProbeCalls(t, &calls, 4)
}

// h2 判死但 h3 池尚未建出时，Stats 必须显示 active，不能遮成 standby。
func TestStatsH2DownWithoutSecondaryPool(t *testing.T) {
	primary := &fakeTransport{}
	secondary := &fakeTransport{}
	tr := newTransport(Config{
		Primary:        primary,
		BuildSecondary: func() (transport.Transport, error) { return secondary, nil },
	}, time.Hour)
	t.Cleanup(func() { _ = tr.Close() })
	tr.h2Down.Store(true)
	if got := tr.Stats().H3State; got != "active" {
		t.Fatalf("H3State = %q, want active for h2Down without a built h3 pool", got)
	}
}

// failover 汇总必须把 secondary(h3) 的 GrowEvents 与 primary(h2) 合并，时间最新在前。
func TestStatsMergesSecondaryGrowEvents(t *testing.T) {
	older := time.Now().Add(-time.Minute)
	newer := time.Now()
	primary := &fakeTransport{stats: transport.TransportStats{GrowEvents: []transport.GrowEvent{
		{Time: older, Pool: "priority", Live: 1},
	}}}
	secondary := &fakeTransport{stats: transport.TransportStats{GrowEvents: []transport.GrowEvent{
		{Time: newer, Pool: "h3", Live: 2, Reason: "rotation"},
	}}}
	tr := newTestTransport(primary, secondary, nil)
	t.Cleanup(func() { _ = tr.Close() })
	if _, err := tr.secondaryTransport(); err != nil {
		t.Fatalf("build secondary: %v", err)
	}
	got := tr.Stats().GrowEvents
	if len(got) != 2 {
		t.Fatalf("GrowEvents = %d, want 2 merged", len(got))
	}
	if got[0].Pool != "h3" || !got[0].Time.Equal(newer) {
		t.Fatalf("GrowEvents[0] = %+v, want the newer h3 event first", got[0])
	}
	if got[1].Pool != "priority" || !got[1].Time.Equal(older) {
		t.Fatalf("GrowEvents[1] = %+v, want the older h2 event", got[1])
	}
	if len(primary.stats.GrowEvents) != 1 {
		t.Fatal("merging must not mutate the primary's slice")
	}
}

// 待办 urgent 探针的短退避必须反映在 NextProbeAt，而不是被周期探针的排期遮住。
func TestStatsNextProbeAtShowsPendingUrgentBackoff(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	now := time.Now()
	urgentAt := now.Add(20 * time.Second)
	h.tr.stateMu.Lock()
	h.tr.probeUrgentPending = true
	h.tr.probeUrgentBackoffUntil = urgentAt
	h.tr.nextProbeAt = now.Add(2 * time.Hour)
	h.tr.stateMu.Unlock()
	up := h.tr.Stats().H3Upgrade
	if up == nil || up.NextProbeAt == nil {
		t.Fatalf("NextProbeAt missing: %+v", up)
	}
	if !up.NextProbeAt.Equal(urgentAt) {
		t.Fatalf("NextProbeAt = %v, want pending urgent backoff %v", up.NextProbeAt, urgentAt)
	}
}

// urgent 探针也计入对外文档口径的 LastProbeAt / ProbeRound（含故障归因探针）。
func TestUrgentProbeUpdatesProbeStats(t *testing.T) {
	h := newUpgradeHarness(t)
	h.startUpgraded(t, time.Now())
	before := h.tr.Stats().H3Upgrade
	if before == nil {
		t.Fatal("missing upgrade stats")
	}
	roundBefore := before.ProbeRound
	h.tr.stateMu.Lock()
	h.tr.probeUrgentPending = true
	h.tr.nextProbeAt = time.Time{}
	h.tr.stateMu.Unlock()
	var calls atomic.Int32
	h.tr.probeFn = func(_ context.Context, tr transport.Transport) probeOutcome {
		calls.Add(1)
		if tr == h.primary {
			return outcomeOK(20<<10, 60*time.Millisecond)
		}
		return outcomeOK(400<<10, 80*time.Millisecond)
	}
	start := time.Now()
	h.tr.upgradeTick(start)
	h.waitProbeCalls(t, &calls, 2)
	after := h.tr.Stats().H3Upgrade
	if after == nil || after.LastProbeAt == nil {
		t.Fatalf("urgent probe must update LastProbeAt: %+v", after)
	}
	if after.ProbeRound != roundBefore+1 {
		t.Fatalf("ProbeRound = %d, want %d after urgent probe", after.ProbeRound, roundBefore+1)
	}
	if after.LastProbeAt.Before(start) {
		t.Fatalf("LastProbeAt = %v, before urgent probe launch %v", after.LastProbeAt, start)
	}
}

// inner 不支持 ConnInvalidator 时 watchStream.InvalidateConn 没有真正失效任何连接，不能判死传输。
type plainOnlyStream struct{}

func (s *plainOnlyStream) Read([]byte) (int, error)    { return 0, io.EOF }
func (s *plainOnlyStream) Write(p []byte) (int, error) { return len(p), nil }
func (s *plainOnlyStream) CloseWrite() error           { return nil }
func (s *plainOnlyStream) Close() error                { return nil }

type plainOnlyTransport struct{ stream *plainOnlyStream }

func (p *plainOnlyTransport) Open(context.Context, transport.OpenRequest) (transport.Stream, error) {
	return p.stream, nil
}
func (p *plainOnlyTransport) CloseIdle()                      {}
func (p *plainOnlyTransport) Stats() transport.TransportStats { return transport.TransportStats{} }
func (p *plainOnlyTransport) Close() error                    { return nil }

func TestInvalidateConnWithoutInnerSupportDoesNotMarkH2Down(t *testing.T) {
	tr := newTransport(Config{
		Primary:        &plainOnlyTransport{stream: &plainOnlyStream{}},
		BuildSecondary: func() (transport.Transport, error) { return &fakeTransport{}, nil },
	}, time.Hour)
	t.Cleanup(func() { _ = tr.Close() })
	stream, err := tr.Open(context.Background(), transport.OpenRequest{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	inv, ok := stream.(transport.ConnInvalidator)
	if !ok {
		t.Fatal("watchStream must keep exposing ConnInvalidator")
	}
	inv.InvalidateConn()
	if tr.h2Down.Load() {
		t.Fatal("InvalidateConn without inner support must not mark h2 down")
	}
}
