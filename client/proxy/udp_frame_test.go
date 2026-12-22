package proxy

import (
	"fmt"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

// buildUDPFrame 按 SOCKS5 UDP 请求格式手工组帧（RSV/FRAG/ATYP/地址/端口/数据），
// 同时返回解析后的帧与原始字节。刻意不借库的组帧器：换库不会波及测试，线格式
// 也被测试固化。
func buildUDPFrame(t *testing.T, target string, data []byte) (*socks5Frame, []byte) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(target)
	require.NoError(t, err, "split target %q", target)
	port, err := net.LookupPort("udp", portStr)
	require.NoError(t, err, "parse port %q", portStr)

	var raw []byte
	if ip := net.ParseIP(host).To4(); ip != nil {
		raw = []byte{0, 0, 0, 0x01, ip[0], ip[1], ip[2], ip[3]}
	} else if ip := net.ParseIP(host).To16(); ip != nil {
		raw = append([]byte{0, 0, 0, 0x04}, ip...)
	} else {
		require.LessOrEqual(t, len(host), 255, "host %q is too long for a SOCKS5 domain", host)
		raw = append([]byte{0, 0, 0, 0x03, byte(len(host))}, host...)
	}
	raw = append(raw, byte(port>>8), byte(port))
	raw = append(raw, data...)

	return &socks5Frame{cmd: 0x03, target: target}, raw
}

// parseUDPFrame 解析一条 SOCKS5 UDP 应答帧，返回目标地址（host:port）与载荷。
func parseUDPFrame(t *testing.T, raw []byte) (target string, data []byte) {
	t.Helper()
	require.GreaterOrEqual(t, len(raw), 4, "datagram is %d bytes, too short for a SOCKS5 header", len(raw))
	atyp := raw[3]
	rest := raw[4:]
	var host string
	switch atyp {
	case 0x01:
		require.GreaterOrEqual(t, len(rest), 4, "truncated IPv4 address in datagram: %q", raw)
		host = net.IP(rest[:4]).String()
		rest = rest[4:]
	case 0x04:
		require.GreaterOrEqual(t, len(rest), 16, "truncated IPv6 address in datagram: %q", raw)
		host = net.IP(rest[:16]).String()
		rest = rest[16:]
	case 0x03:
		require.GreaterOrEqual(t, len(rest), 1, "truncated domain length in datagram: %q", raw)
		n := int(rest[0])
		require.GreaterOrEqual(t, len(rest), 1+n, "truncated domain in datagram: %q", raw)
		host = string(rest[1 : 1+n])
		rest = rest[1+n:]
	default:
		require.Failf(t, "unknown atyp in datagram", "atyp=%d raw=%q", atyp, raw)
	}
	require.GreaterOrEqual(t, len(rest), 2, "truncated port in datagram: %q", raw)
	port := int(rest[0])<<8 | int(rest[1])
	return fmt.Sprintf("%s:%d", host, port), rest[2:]
}
