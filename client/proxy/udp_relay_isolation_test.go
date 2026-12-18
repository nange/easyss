package proxy

import (
	"context"
	"net"
	"testing"
	"time"
)

// TestUDPPoolKeysIncludeRelayID 固定会话池键按 ASSOCIATE 隔离：同一个本地源地址被新
// relay 复用时，旧 relay 的 proxy/direct/DNS 条目都不能被命中。
func TestUDPPoolKeysIncludeRelayID(t *testing.T) {
	t.Parallel()

	src := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 43210}
	const dst = "142.250.0.1:443"
	r1 := &udpRelay{id: 1}
	r2 := &udpRelay{id: 2}

	tests := []struct {
		name string
		k1   string
		k2   string
	}{
		{"direct", r1.directKey(src.String(), dst), r2.directKey(src.String(), dst)},
		{"proxy", r1.proxyKey(src.String(), dst), r2.proxyKey(src.String(), dst)},
		{"dns", dnsExchangeKey(r1.id, src, "8.8.8.8:53"), dnsExchangeKey(r2.id, src, "8.8.8.8:53")},
	}
	for _, tc := range tests {
		if tc.k1 == tc.k2 {
			t.Errorf("%s key collides across relay IDs: %q", tc.name, tc.k1)
		}
	}
}

func TestUDPPoolRemoveRelayOnlyDropsItsEntries(t *testing.T) {
	t.Parallel()

	p := newUDPPool(udpPoolOptions{IdleTimeout: time.Minute})
	t.Cleanup(p.close)

	src := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 43210}
	r1 := &udpRelay{id: 11}
	r2 := &udpRelay{id: 12}

	r1Proxy := r1.proxyKey(src.String(), "198.51.100.1:443")
	r1DNS := dnsExchangeKey(r1.id, src, "8.8.8.8:53")
	r2Proxy := r2.proxyKey(src.String(), "198.51.100.1:443")
	p.exchanges[r1Proxy] = &UDPExchange{stream: newBlockingStream()}
	p.exchanges[r1DNS] = &UDPExchange{stream: newBlockingStream()}
	p.exchanges[r2Proxy] = &UDPExchange{stream: newBlockingStream()}

	r1Direct := r1.directKey(src.String(), "198.51.100.2:443")
	r2Direct := r2.directKey(src.String(), "198.51.100.2:443")
	c1a, c1b := net.Pipe()
	c2a, c2b := net.Pipe()
	t.Cleanup(func() {
		_ = c1b.Close()
		_ = c2b.Close()
	})
	p.direct[r1Direct] = &directUDPConn{conn: c1a}
	p.direct[r2Direct] = &directUDPConn{conn: c2a}

	p.removeRelay(r1.id)

	for _, key := range []string{r1Proxy, r1DNS} {
		if _, ok := p.exchanges[key]; ok {
			t.Errorf("exchange %q of the removed relay is still registered", key)
		}
	}
	if _, ok := p.direct[r1Direct]; ok {
		t.Errorf("direct session %q of the removed relay is still registered", r1Direct)
	}
	if _, ok := p.exchanges[r2Proxy]; !ok {
		t.Errorf("exchange %q of another relay was removed", r2Proxy)
	}
	if _, ok := p.direct[r2Direct]; !ok {
		t.Errorf("direct session %q of another relay was removed", r2Direct)
	}
}

// TestDirectUDPNewRelayDoesNotReuseOldSessionAfterSourcePortReuse 复现端口复用竞态：
// 旧 relay 的池条目尚未清理（旧 relay socket 已关闭）时，新 relay 用同一客户端源地址
// 访问同一目标，必须创建自己的直连会话并收到回包，不能命中旧条目。
func TestDirectUDPNewRelayDoesNotReuseOldSessionAfterSourcePortReuse(t *testing.T) {
	echoAddr, stopEcho := startUDPEcho(t)
	defer stopEcho()

	srv := newDirectUDPTestServer(t, func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	})

	clientConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	t.Cleanup(func() { _ = clientConn.Close() })
	clientAddr := clientConn.LocalAddr().(*net.UDPAddr)

	oldRelay := newDisposableUDPRelay(t, srv, clientAddr)
	oldKey := oldRelay.directKey(clientAddr.String(), echoAddr)
	if err := srv.directUDPRelay(oldRelay, echoAddr, []byte("old"), clientAddr.String()); err != nil {
		t.Fatalf("directUDPRelay(old): %v", err)
	}
	if got := readDirectUDPReply(t, clientConn, echoAddr); got != "old" {
		t.Fatalf("old relay reply = %q, want %q", got, "old")
	}
	oldDC, ok := srv.udp.directFor(oldKey)
	if !ok {
		t.Fatal("old direct session not registered")
	}

	// 旧 relay 的 UDP socket 已随控制连接结束，但池条目还在清理前的宽限窗口里。
	if err := oldRelay.socket.Close(); err != nil {
		t.Fatalf("close old relay socket: %v", err)
	}

	newRelay := newDisposableUDPRelay(t, srv, clientAddr)
	if newRelay.id == oldRelay.id {
		t.Fatalf("new relay reused relay id %d", newRelay.id)
	}
	newKey := newRelay.directKey(clientAddr.String(), echoAddr)
	if newKey == oldKey {
		t.Fatalf("new relay reused pool key %q", newKey)
	}
	if err := srv.directUDPRelay(newRelay, echoAddr, []byte("new"), clientAddr.String()); err != nil {
		t.Fatalf("directUDPRelay(new): %v", err)
	}
	if got := readDirectUDPReply(t, clientConn, echoAddr); got != "new" {
		t.Fatalf("new relay reply = %q, want %q", got, "new")
	}
	newDC, ok := srv.udp.directFor(newKey)
	if !ok || newDC == nil {
		t.Fatal("new direct session not registered")
	}
	if newDC == oldDC {
		t.Fatal("new relay reused the old direct session")
	}

	srv.udp.removeRelay(oldRelay.id)
	if _, ok := srv.udp.directFor(oldKey); ok {
		t.Fatal("old relay cleanup left its direct session behind")
	}
	if _, ok := srv.udp.directFor(newKey); !ok {
		t.Fatal("old relay cleanup removed the new relay's direct session")
	}

	if err := srv.directUDPRelay(newRelay, echoAddr, []byte("again"), clientAddr.String()); err != nil {
		t.Fatalf("directUDPRelay(new, again): %v", err)
	}
	if got := readDirectUDPReply(t, clientConn, echoAddr); got != "again" {
		t.Fatalf("new relay reply after old cleanup = %q, want %q", got, "again")
	}
}

func readDirectUDPReply(t *testing.T, conn *net.UDPConn, wantTarget string) string {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	buf := make([]byte, 4096)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read relayed reply: %v", err)
	}
	target, data := parseUDPFrame(t, buf[:n])
	if target != wantTarget {
		t.Fatalf("reply target = %q, want %q", target, wantTarget)
	}
	return string(data)
}

func udpPoolCounts(s *Socks5Server) (exchanges, direct int) {
	s.udp.mu.RLock()
	defer s.udp.mu.RUnlock()
	return len(s.udp.exchanges), len(s.udp.direct)
}
