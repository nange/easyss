package http3

import (
	"net"
	"testing"

	"github.com/apernet/quic-go"
	qhttp3 "github.com/apernet/quic-go/http3"
)

// Close 与拨号是并发路径：握手收尾晚于 Close 时，这次拨号装进来的 socket 必须被拒收，
// 否则 UDP socket 与 quic.Transport 的收发 goroutine 再也没人能关。
func TestInstallAfterCloseIsRejected(t *testing.T) {
	p := &quicPool{tr: &qhttp3.Transport{}}
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	qt := &quic.Transport{Conn: pc}

	if p.install(qt, pc, nil, nil) {
		t.Fatal("a closed pool must not adopt a new socket")
	}
	if p.udp != nil || p.pc != nil {
		t.Fatal("a closed pool must not keep the socket")
	}
}
