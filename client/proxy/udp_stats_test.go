package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	easydns "github.com/nange/easyss/v3/client/dns"
	"github.com/nange/easyss/v3/client/router"
	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/crypto"
	"github.com/nange/easyss/v3/protocol"
	"github.com/nange/easyss/v3/stats"
	"github.com/nange/easyss/v3/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 本文件覆盖 UDP 中继对「原始字节」计数器的记账：托盘速度与 /stats 只由 rawBytesSent/rawBytesRecv
// 驱动，而 UDP 交换不经过 relay.Bidirectional，因此每条经隧道的 UDP 路径都必须自己记账，漏一条速度就停在 0。
// 口径只统计经隧道的流量，直连 UDP/TCP 不经服务器，都不计入。

// scriptedUDPStream 是 transport.Stream：Write 追加到可回读缓冲，Read 从注入缓冲读取。
type scriptedUDPStream struct {
	mu       sync.Mutex
	written  []byte
	injected bytes.Buffer
	wake     chan struct{}
}

func newScriptedUDPStream() *scriptedUDPStream {
	return &scriptedUDPStream{wake: make(chan struct{}, 1)}
}

func (s *scriptedUDPStream) Write(p []byte) (int, error) {
	s.mu.Lock()
	s.written = append(s.written, p...)
	s.mu.Unlock()
	return len(p), nil
}

func (s *scriptedUDPStream) Read(p []byte) (int, error) {
	s.mu.Lock()
	if s.injected.Len() > 0 {
		n, _ := s.injected.Read(p)
		s.mu.Unlock()
		return n, nil
	}
	s.mu.Unlock()

	select {
	case <-s.wake:
		return 0, nil // 被唤醒后重试一次读取
	case <-time.After(time.Second):
		return 0, io.EOF // 用例不再注入数据：结束接收循环
	}
}

func (s *scriptedUDPStream) CloseWrite() error { return nil }
func (s *scriptedUDPStream) Close() error      { return nil }

func (s *scriptedUDPStream) inject(record []byte) {
	s.mu.Lock()
	s.injected.Write(record)
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *scriptedUDPStream) writtenBytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.written...)
}

// udpSessionCodec 用交换创建时的 salt 派生出同一套会话密钥，像服务端一样编解码记录。
type udpSessionCodec struct {
	masterKey []byte
	salt      []byte
	method    protocol.Method
}

func newUDPSessionCodec(t *testing.T, masterKey []byte, saltB64 string) *udpSessionCodec {
	t.Helper()

	salt, err := base64.RawURLEncoding.DecodeString(saltB64)
	require.NoError(t, err, "decode salt %q", saltB64)
	return &udpSessionCodec{masterKey: masterKey, salt: salt, method: protocol.MethodAES256GCM}
}

func (c *udpSessionCodec) newKeys() (*crypto.StreamKeys, error) {
	return crypto.NewStreamKeys(c.masterKey, c.salt, config.EndpointUDP)
}

// parseWrittenDatagrams 解密目前已写出的记录并返回其中的 DATAGRAM 载荷，顺序与服务端一致：
// 首条是 bootstrap 阶段，其余是 session 阶段；尾部不完整的记录直接忽略，由调用方轮询重试。
func (c *udpSessionCodec) parseWrittenDatagrams(raw []byte) ([][]byte, error) {
	if len(raw) < protocol.MaxCipherLenSize {
		return nil, nil
	}

	sk, err := c.newKeys()
	if err != nil {
		return nil, err
	}
	var datagrams [][]byte
	first, err := sk.ReadFirstRecord(bytes.NewReader(raw))
	if err != nil {
		return nil, nil // 首条记录尚未写完
	}
	for _, f := range first.Leftover {
		if f.Type == protocol.FrameDATAGRAM {
			datagrams = append(datagrams, append([]byte(nil), f.Payload...))
		}
	}

	// 首条记录的线上长度：3 字节 cipher_len + ciphertext。
	firstLen := protocol.MaxCipherLenSize + (int(raw[0])<<16 | int(raw[1])<<8 | int(raw[2]))
	if len(raw) <= firstLen {
		return datagrams, nil
	}

	rx, err := sk.NewReader(bytes.NewReader(raw[firstLen:]), crypto.DirC2S, c.method)
	if err != nil {
		return datagrams, err
	}
	for {
		frame, err := rx.ReadFrame()
		if err != nil {
			return datagrams, nil // io.EOF（记录边界）或尾部记录尚不完整
		}
		if frame.Type == protocol.FrameDATAGRAM {
			datagrams = append(datagrams, append([]byte(nil), frame.Payload...))
		}
	}
}

func (c *udpSessionCodec) serverRecord(t *testing.T, payload []byte) []byte {
	t.Helper()

	sk, err := c.newKeys()
	require.NoError(t, err, "NewStreamKeys")
	var buf bytes.Buffer
	w, err := sk.NewWriter(&buf, crypto.DirS2C, c.method)
	require.NoError(t, err, "NewWriter(s2c)")
	{
		err := w.WriteRecord(protocol.EncodeFrames([]protocol.Frame{protocol.NewFrameDATAGRAM(payload)}))
		require.NoError(t, err, "write s2c record")
	}
	return buf.Bytes()
}

// newUDPStatsServer 构造使用给定 StreamHandler 的 SOCKS5 服务器，并登记一个带真实 socket 的 UDP 中继。
func newUDPStatsServer(t *testing.T, h *StreamHandler, clientPort int) (*Socks5Server, *udpRelay) {
	t.Helper()

	srv, err := NewSocks5Server(Socks5Options{
		ListenAddr: "127.0.0.1:0",
		Handler:    h,
		Method:     protocol.MethodAES256GCM,
		Timeouts: config.Timeouts{
			Base:       30 * time.Second,
			Dial:       10 * time.Second,
			StreamIdle: 30 * time.Second,
		},
	})
	require.NoError(t, err, "NewSocks5Server")
	client := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: clientPort}
	return srv, newDisposableUDPRelay(t, srv, client)
}

// TestUDPProxyRelayCountsRawBytes 覆盖经隧道的 UDP 中继（QUIC 主力路径）：首个数据报会合并进
// 引导记录、不走 UDPExchange.Send，它和后续数据报都必须计入上行，服务端下发的计入下行。
func TestUDPProxyRelayCountsRawBytes(t *testing.T) {
	stream := newScriptedUDPStream()
	tr := &saltCapturingTransport{inner: &mockTransport{streams: []transport.Stream{stream}}}
	h := newTestStreamHandler(tr)
	srv, relay := newUDPStatsServer(t, h, 43210)

	target := "142.250.0.1:443" // 真实场景里是 QUIC 的 UDP 443
	first := []byte("first-datagram-merged-into-bootstrap")
	follow := []byte("follow-up-datagram")
	reply := []byte("server-datagram-reply")

	before := stats.Collect()
	{
		err := srv.proxyUDPRelay(relay, target, first, relay.datagramSource().String())
		require.NoError(t, err, "proxyUDPRelay(first)")
	}
	{
		_, ok := srv.udp.exchangeFor(relay.proxyKey(relay.datagramSource().String(), target))
		require.True(t, ok, "exchange was not registered")
	}
	{
		err := srv.proxyUDPRelay(relay, target, follow, relay.datagramSource().String())
		require.NoError(t, err, "proxyUDPRelay(follow)")
	}

	codec := newUDPSessionCodec(t, testStreamMasterKey(), tr.salts[0])
	stream.inject(codec.serverRecord(t, reply))

	waitFor(t, 5*time.Second, func() bool {
		return stats.Collect().RawBytesRecv-before.RawBytesRecv == int64(len(reply))
	})
	after := stats.Collect()

	{
		got, want := after.RawBytesSent-before.RawBytesSent, int64(len(first)+len(follow))
		assert.Equal(t, want, got, "raw upload delta = %d, want %d (QUIC upstream must be counted, including the bootstrap-merged first datagram)", got, want)
	}
	{
		got, want := after.RawBytesRecv-before.RawBytesRecv, int64(len(reply))
		assert.Equal(t, want, got, "raw download delta = %d, want %d", got, want)
	}
}

// TestUDPProxyRelayTunnelsEachPayloadOnce 固化每个数据报恰好隧道化一次：解密后的 DATAGRAM 序列
// 必须与发出的完全一致（记账不得改变转发行为）。
func TestUDPProxyRelayTunnelsEachPayloadOnce(t *testing.T) {
	stream := newScriptedUDPStream()
	tr := &saltCapturingTransport{inner: &mockTransport{streams: []transport.Stream{stream}}}
	h := newTestStreamHandler(tr)
	srv, relay := newUDPStatsServer(t, h, 43211)

	target := "142.250.0.2:443"
	payloads := [][]byte{[]byte("one"), []byte("two"), []byte("three")}
	for _, p := range payloads {
		{
			err := srv.proxyUDPRelay(relay, target, p, relay.datagramSource().String())
			require.NoError(t, err, "proxyUDPRelay(%q)", p)
		}
	}
	key := relay.proxyKey(relay.datagramSource().String(), target)
	ue, ok := srv.udp.exchangeFor(key)
	require.True(t, ok, "exchange was not registered")
	{
		err := ue.sess.Stream.Flush()
		require.NoError(t, err, "flush shaper")
	}

	codec := newUDPSessionCodec(t, testStreamMasterKey(), tr.salts[0])
	var got [][]byte
	// shaper 异步冲刷且首个数据报由引导记录承载，只能轮询到全部数据报出现。
	require.Eventually(t, func() bool {
		var err error
		got, err = codec.parseWrittenDatagrams(stream.writtenBytes())
		return err == nil && len(got) >= len(payloads)
	}, 5*time.Second, 10*time.Millisecond, "tunnel did not carry all DATAGRAM frames")
	require.Len(t, got, len(payloads), "tunnel carried %d DATAGRAM frames, want %d", len(got), len(payloads))
	for i, want := range payloads {
		assert.Equal(t, want, got[i], "datagram %d = %q, want %q", i, got[i], want)
	}
}

// TestUDPDirectRelayExcludedFromSpeedCounters 固化直连流量不计入速度计数器，口径与直连 TCP 一致；
// 用例走完整 ASSOCIATE 路径并断言回声真的回来了，否则"没有计数"可能只是中继没跑起来。
func TestUDPDirectRelayExcludedFromSpeedCounters(t *testing.T) {
	echoAddr, stopEcho := startUDPEcho(t)
	defer stopEcho()

	rt, err := router.New(router.Config{ProxyRule: router.ProxyRuleDirect, IPV6Rule: router.IPV6RuleDisable})
	require.NoError(t, err, "router.New")
	srv := newTestSocks5ServerWithRouter(t, freeLoopbackAddr(t), rt)
	startDone := make(chan struct{}, 1)
	go func() {
		_ = srv.Start()
		startDone <- struct{}{}
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		select {
		case <-startDone:
		case <-time.After(5 * time.Second):
			assert.Fail(t, "Socks5Server.Start did not return after Close")
		}
	})
	waitListenerUp(t, srv.listenAddr, 5*time.Second)

	ctrl, relayAddr := socks5Associate(t, srv.listenAddr)
	defer ctrl.Close() //nolint:errcheck
	client, err := net.DialUDP("udp", nil, relayAddr)
	require.NoError(t, err, "dial relay udp")
	defer client.Close() //nolint:errcheck

	payload := []byte("direct-udp-payload-0123456789")
	_, frame := buildUDPFrame(t, echoAddr, payload)

	before := stats.Collect()
	const rounds = 5
	for range rounds {
		{
			_, err := client.Write(frame)
			require.NoError(t, err, "write datagram")
		}
		{
			err := client.SetReadDeadline(time.Now().Add(5 * time.Second))
			require.NoError(t, err, "set read deadline")
		}
		buf := make([]byte, 2048)
		n, err := client.Read(buf)
		require.NoError(t, err, "read relayed echo")
		{
			_, got := parseUDPFrame(t, buf[:n])
			require.Equal(t, payload, got, "echo payload = %q, want %q", got, payload)
		}
	}

	after := stats.Collect()
	{
		got := after.RawBytesSent - before.RawBytesSent
		assert.Equal(t, int64(0), got, "raw upload delta = %d, want 0 (direct traffic must stay out of the speed counters)", got)
	}
	{
		got := after.RawBytesRecv - before.RawBytesRecv
		assert.Equal(t, int64(0), got, "raw download delta = %d, want 0 (direct traffic must stay out of the speed counters)", got)
	}
}

// TestUDPProxyDNSRepliesCountRawBytes 覆盖经隧道的 DNS 交换：应答走 onData 回调而非 SOCKS5 中继，
// 上下行都必须记账。
func TestUDPProxyDNSRepliesCountRawBytes(t *testing.T) {
	stream := newScriptedUDPStream()
	tr := &saltCapturingTransport{inner: &mockTransport{streams: []transport.Stream{stream}}}
	h := newTestStreamHandler(tr)

	pool := newUDPPool(udpPoolOptions{
		OpenExchange: func(ctx context.Context, target string, firstPayload []byte) (*UDPExchange, error) {
			return h.OpenUDPExchange(ctx, target, protocol.MethodAES256GCM, firstPayload)
		},
	})
	pool.start()
	t.Cleanup(pool.close)

	// 应答要经过完整的 DNS 后处理（AAAA 剥离、缓存、学习），拦截器需要真实的 Router 与 Cache。
	rt, err := router.New(router.Config{})
	require.NoError(t, err, "router.New")
	d := &dnsInterceptor{router: rt, cache: easydns.NewCache(""), pool: pool, respTimeout: time.Minute}

	query := new(dns.Msg)
	query.SetQuestion("www.youtube.com.", dns.TypeA)
	raw, err := query.Pack()
	require.NoError(t, err, "pack query")
	reply := new(dns.Msg)
	reply.SetReply(query)
	reply.Answer = append(reply.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "www.youtube.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP("142.250.0.3").To4(),
	})
	packed, err := reply.Pack()
	require.NoError(t, err, "pack reply")

	delivered := make(chan []byte, 1)
	before := stats.Collect()
	req := udpDNSQuery{
		raw: raw,
		msg: query,
		src: "127.0.0.1:53000",
		dst: "8.8.8.8:53",
		reply: udpReply{raw: func(data []byte) {
			select {
			case delivered <- data:
			default:
			}
		}},
	}
	{
		err := d.proxyUDPQuery(&net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 43213}, req, dnsExchange{plan: dnsPlan{domain: "www.youtube.com", qtype: "A", action: dnsActionProxy}})
		require.NoError(t, err, "proxyUDPQuery")
	}

	codec := newUDPSessionCodec(t, testStreamMasterKey(), tr.salts[0])
	stream.inject(codec.serverRecord(t, packed))

	select {
	case <-delivered:
	case <-time.After(5 * time.Second):
		require.Fail(t, "tunneled DNS reply was never delivered to the client")
	}

	after := stats.Collect()
	{
		got, want := after.RawBytesRecv-before.RawBytesRecv, int64(len(packed))
		assert.Equal(t, want, got, "raw download delta = %d, want %d", got, want)
	}
	{
		got, want := after.RawBytesSent-before.RawBytesSent, int64(len(raw))
		assert.Equal(t, want, got, "raw upload delta = %d, want %d", got, want)
	}
}

// waitFor 轮询 cond 直到为真或超时，避免固定 sleep。
func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	require.Eventually(t, cond, timeout, 10*time.Millisecond, "condition was not met within timeout=%v", timeout)
}
