package http2

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/nange/easyss/v3/transport/connpool"
	"github.com/nange/easyss/v3/transport/internal/lifecycle"
)

const (
	h2FrameData         byte = 0x0
	h2FrameHeaders      byte = 0x1
	h2FrameRSTStream    byte = 0x3
	h2FrameGoAway       byte = 0x7
	h2FlagEndStream          = 0x1
	h2ClientPrefaceSize      = 24
	h2FrameHeaderSize        = 9
	h2MaxEarlyEnded          = 512
)

// h2ConnHealth 只观察 HTTP/2 的流边界和连接控制帧，不读取或改写任何载荷。它属于连接
// 所有权层：是否失效由协议生命周期决定，与业务流最后返回了哪个错误无关。
type h2ConnHealth struct {
	mu       sync.Mutex
	tok      *connpool.Conn
	active   map[uint32]struct{}
	streams  map[uint32]connpool.StreamEvidence
	bindings map[uint32]connpool.ProtocolBinding
	localEnd map[uint32]struct{}
	// pendingHeaders 是本连接正在编码的请求 evidence；写头由 wmu 串行化，同一时刻只有一个。
	pendingHeaders *h2StreamBinding
	in             h2FrameScanner
	out            h2FrameScanner
	conn           lifecycle.ConnState
	failure        error
	draining       bool
	lastStream     uint32
	outboundID     uint32
	endedFirst     map[uint32]struct{}
}

func newH2ConnHealth(tok *connpool.Conn) *h2ConnHealth {
	h := &h2ConnHealth{
		tok:      tok,
		conn:     lifecycle.NewConn(),
		active:   make(map[uint32]struct{}),
		streams:  make(map[uint32]connpool.StreamEvidence),
		bindings: make(map[uint32]connpool.ProtocolBinding),
		localEnd: make(map[uint32]struct{}),
	}
	h.in = h2FrameScanner{
		onHeader: h.inHeader,
		onGoAway: h.inGoAway,
	}
	h.out = h2FrameScanner{
		prefaceLeft: h2ClientPrefaceSize,
		onHeader:    h.outHeader,
		onGoAway:    h.outGoAway,
	}
	return h
}

func (h *h2ConnHealth) observeRead(p []byte) {
	h.reportCause(h.feedRead(p))
}

func (h *h2ConnHealth) feedRead(p []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.in.feed(p)
	return h.failureLocked()
}

func (h *h2ConnHealth) observeWrite(p []byte) {
	h.reportCause(h.feedWrite(p))
}

func (h *h2ConnHealth) feedWrite(p []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.out.feed(p)
	return h.failureLocked()
}

func (h *h2ConnHealth) reportCause(cause error) {
	if cause != nil {
		if h.tok != nil {
			h.tok.ReportFailure(cause)
		}
	}
}

// reserveStreamEvidence 由 WroteHeaderField 在 HEADERS 字节写出前调用，只登记尚未绑定的
// 本次请求；已绑定流之后的 trailer 字段不会再次接管 pending。
func (h *h2ConnHealth) reserveStreamEvidence(binding *h2StreamBinding) {
	if h == nil || binding == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if binding.bound.Load() {
		return
	}
	h.pendingHeaders = binding
}

// finishHeaderBinding 在 WroteHeaders 时清理未产生完整 HEADERS 帧的登记，并保留旧路径
// 兜底绑定；成功的绑定已在 outHeader 看到新流 ID 时由 h 自己完成。
func (h *h2ConnHealth) finishHeaderBinding(binding *h2StreamBinding) {
	if h == nil || binding == nil {
		return
	}
	h.mu.Lock()
	if h.pendingHeaders == binding {
		h.pendingHeaders = nil
	}
	h.mu.Unlock()
	if !binding.bound.Load() {
		h.bindStreamEvidence(binding.ev)
	}
}

// bindStreamEvidence 是 WroteHeaderField 未生效时的兜底；只接受尚未绑定的活跃流，
// 失败的后续写不能借用上一条流的 outboundID 覆盖已有证据。
func (h *h2ConnHealth) bindStreamEvidence(ev connpool.StreamEvidence) {
	if h == nil || ev == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.bindEvidenceLocked(h.outboundID, ev)
}

func (h *h2ConnHealth) bindEvidenceLocked(id uint32, ev connpool.StreamEvidence) bool {
	if _, active := h.active[id]; !active {
		return false
	}
	if _, bound := h.streams[id]; bound {
		return false
	}
	h.streams[id] = ev
	if binder, ok := ev.(connpool.ProtocolEvidenceBinder); ok {
		if old := h.bindings[id]; old != nil {
			old.End()
		}
		binding, alreadyEnded := binder.BindProtocol(h.tok, func() { h.onLocalEnded(id) })
		if alreadyEnded {
			if binding != nil {
				binding.End()
			}
			delete(h.bindings, id)
			h.localEndedLocked(id)
			h.removeActiveLocked(id)
			return true
		}
		if binding != nil {
			h.bindings[id] = binding
		} else {
			delete(h.bindings, id)
		}
	}
	return true
}

// removeActiveLocked 结束流的协议活跃证据并关闭该绑定句柄；本地结论本身不修改协议活跃集合。
func (h *h2ConnHealth) removeActiveLocked(id uint32) {
	delete(h.active, id)
	delete(h.streams, id)
	delete(h.localEnd, id)
	if binding := h.bindings[id]; binding != nil {
		binding.End()
		delete(h.bindings, id)
	}
}

// activeEvidenceLocked 返回连接 owner 账本中仍未决的证据数；本地结论由流事件直接更新
// ConnState，这里不读取流谓词。
func (h *h2ConnHealth) activeEvidenceLocked() int {
	return h.conn.PendingEvidence()
}

func (h *h2ConnHealth) localEndedLocked(id uint32) {
	if h.conn.Phase() == lifecycle.ConnClosed {
		return
	}
	h.localEnd[id] = struct{}{}
	h.conn, _ = h.conn.LocalEnded(lifecycle.EvidenceID(id))
}

// onLocalEnded 由流/尝试 owner 在释放自己的状态锁后回调；h2 不读取流上的原子谓词。
func (h *h2ConnHealth) onLocalEnded(id uint32) {
	h.mu.Lock()
	if _, active := h.active[id]; active {
		h.localEndedLocked(id)
	}
	h.mu.Unlock()
}

func (h *h2ConnHealth) failureLocked() error {
	if h.conn.Verdict() == lifecycle.VerdictFault {
		return h.failure
	}
	return nil
}

func (h *h2ConnHealth) recordFaultLocked(cause error) {
	if cause == nil || h.conn.Verdict() == lifecycle.VerdictFault {
		return
	}
	next, ok := h.conn.RecordFault()
	if !ok {
		return
	}
	h.conn = next
	if h.failure == nil {
		h.failure = cause
	}
}

func (h *h2ConnHealth) readError(err error) {
	h.reportCause(h.registerReadError(err, false))
}

func (h *h2ConnHealth) registerReadError(err error, interrupted bool) error {
	if err == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if (!interrupted || !errors.Is(err, os.ErrDeadlineExceeded)) &&
		h.conn.Verdict() != lifecycle.VerdictFault && h.conn.Phase() != lifecycle.ConnClosed {
		switch {
		case h.in.partial() || h.unregisteredOutboundHeaders():
			h.recordFaultLocked(fmt.Errorf("http2: connection ended inside a frame: %w", err))
		case h.conn.PendingEvidence() > 0:
			h.recordFaultLocked(fmt.Errorf("http2: connection lost with %d active streams: %w",
				h.conn.PendingEvidence(), err))
		}
	}
	return h.failureLocked()
}

func (h *h2ConnHealth) writeError(err error) {
	h.reportCause(h.registerWriteError(err, false))
}

func (h *h2ConnHealth) registerWriteError(err error, interrupted bool) error {
	if err == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if (!interrupted || !errors.Is(err, os.ErrDeadlineExceeded)) &&
		h.conn.Verdict() != lifecycle.VerdictFault && h.conn.Phase() != lifecycle.ConnClosed {
		switch {
		case h.unregisteredOutboundHeaders():
			h.recordFaultLocked(fmt.Errorf("http2: connection write lost inside outbound HEADERS: %w", err))
		case h.conn.PendingEvidence() > 0:
			h.recordFaultLocked(fmt.Errorf("http2: connection write lost with %d active streams: %w",
				h.conn.PendingEvidence(), err))
		}
	}
	return h.failureLocked()
}

func (h *h2ConnHealth) beginForceClose() {
	h.mu.Lock()
	h.conn, _ = h.conn.BeginClose(true)
	h.mu.Unlock()
}

// closing 由 trackedConn.Close 调用。h2 在协议错误、PING 超时和空闲清理时都会走到这里；
// 本地已声明 Force 的关闭把未决证据记为 Inconclusive；未声明关闭来源的外部关闭若仍有
// 活跃或未决证据或半截入站帧，则由连接 owner 记为 Fault。
func (h *h2ConnHealth) closing() {
	h.mu.Lock()
	if h.conn.Verdict() != lifecycle.VerdictFault && h.conn.Phase() == lifecycle.ConnOpen {
		switch {
		case h.in.partial():
			h.recordFaultLocked(errors.New("http2: connection closed inside a frame"))
		case h.conn.PendingEvidence() > 0:
			h.recordFaultLocked(fmt.Errorf("http2: connection closed with %d active streams", h.conn.PendingEvidence()))
		}
	}
	next, sealed := h.conn.ObserveClosed()
	h.conn = next
	cause := h.failureLocked()
	h.mu.Unlock()
	if !sealed {
		return
	}
	if cause != nil {
		h.reportCause(cause)
	} else if h.tok != nil {
		h.tok.Finish()
	}
}

// unregisteredOutboundHeaders 只补充尚未登记为活跃流的 HEADERS；其他出站半帧只是写循环的
// 瞬时状态。优雅 GOAWAY 已拒绝的迟到流不能算作被中断的在飞流。
func (h *h2ConnHealth) unregisteredOutboundHeaders() bool {
	if !h.out.partialHeaders() {
		return false
	}
	next := uint32(1)
	if h.outboundID != 0 {
		next = h.outboundID + 2
	}
	return !h.draining || next <= h.lastStream
}

func (h *h2ConnHealth) inHeader(f h2FrameHeader) {
	switch f.kind {
	case h2FrameHeaders, h2FrameData:
		if f.flags&h2FlagEndStream != 0 {
			h.inboundEnded(f.stream)
		}
	case h2FrameRSTStream:
		h.inboundEnded(f.stream)
	}
}

func (h *h2ConnHealth) inboundEnded(id uint32) {
	h.conn, _ = h.conn.PeerResolved(lifecycle.EvidenceID(id))
	h.removeActiveLocked(id)
	if id != 0 && id%2 == 1 && id > h.outboundID && id-h.outboundID <= 2*h2MaxEarlyEnded &&
		len(h.endedFirst) < h2MaxEarlyEnded {
		if h.endedFirst == nil {
			h.endedFirst = make(map[uint32]struct{})
		}
		h.endedFirst[id] = struct{}{}
	}
}

func (h *h2ConnHealth) outHeader(f h2FrameHeader) {
	switch f.kind {
	case h2FrameHeaders:
		if f.stream == 0 || f.stream%2 != 1 || f.stream <= h.outboundID {
			return
		}
		h.outboundID = f.stream
		if _, ended := h.endedFirst[f.stream]; ended {
			delete(h.endedFirst, f.stream)
			return
		}
		if h.draining && f.stream > h.lastStream {
			return
		}
		next, ok := h.conn.OpenEvidence(lifecycle.EvidenceID(f.stream))
		if !ok {
			return
		}
		h.conn = next
		h.active[f.stream] = struct{}{}
		if binding := h.pendingHeaders; binding != nil {
			h.pendingHeaders = nil
			if h.bindEvidenceLocked(f.stream, binding.ev) {
				binding.bound.Store(true)
			}
		}
	case h2FrameRSTStream:
		if _, locallyEnded := h.localEnd[f.stream]; locallyEnded {
			h.conn, _ = h.conn.LocalEnded(lifecycle.EvidenceID(f.stream))
			h.removeActiveLocked(f.stream)
		}
	}
}

func (h *h2ConnHealth) inGoAway(lastStream, code uint32) {
	if code != 0 {
		h.failLocked(fmt.Errorf("http2: server GOAWAY error code %d", code))
		return
	}
	if !h.draining || lastStream < h.lastStream {
		h.lastStream = lastStream
	}
	h.draining = true
	for id := range h.active {
		if id > lastStream {
			h.conn, _ = h.conn.PeerResolved(lifecycle.EvidenceID(id))
			h.removeActiveLocked(id)
		}
	}
}

func (h *h2ConnHealth) outGoAway(_ uint32, code uint32) {
	if code != 0 {
		h.failLocked(fmt.Errorf("http2: client closed connection with error code %d", code))
	}
}

// failLocked 由持有 h.mu 的帧观察回调调用；实际通知在 feed 返回后统一发出。
func (h *h2ConnHealth) failLocked(cause error) {
	h.recordFaultLocked(cause)
}

type h2FrameHeader struct {
	kind   byte
	flags  byte
	stream uint32
}

// h2FrameScanner 只保留帧头和 GOAWAY 的前八个载荷字节；其余载荷原样跳过，不复制、
// 不解析 HPACK，也不改变连接字节流。
type h2FrameScanner struct {
	prefaceLeft int
	hdr         [h2FrameHeaderSize]byte
	hdrN        int
	remaining   uint32
	cur         h2FrameHeader
	goAway      [8]byte
	goAwayN     int
	capture     bool
	onHeader    func(h2FrameHeader)
	onGoAway    func(lastStream, code uint32)
}

func (s *h2FrameScanner) feed(p []byte) {
	for len(p) > 0 {
		if s.prefaceLeft > 0 {
			n := min(s.prefaceLeft, len(p))
			s.prefaceLeft -= n
			p = p[n:]
			continue
		}
		if s.remaining == 0 && s.hdrN < h2FrameHeaderSize {
			n := copy(s.hdr[s.hdrN:], p)
			s.hdrN += n
			p = p[n:]
			if s.hdrN < h2FrameHeaderSize {
				return
			}
			length := uint32(s.hdr[0])<<16 | uint32(s.hdr[1])<<8 | uint32(s.hdr[2])
			s.cur = h2FrameHeader{
				kind:   s.hdr[3],
				flags:  s.hdr[4],
				stream: binary.BigEndian.Uint32(s.hdr[5:9]) & 0x7fffffff,
			}
			s.hdrN = 0
			s.remaining = length
			s.goAwayN = 0
			s.capture = s.cur.kind == h2FrameGoAway && length >= 8
			if s.onHeader != nil {
				s.onHeader(s.cur)
			}
		}
		if s.remaining == 0 {
			continue
		}
		n := min(int(s.remaining), len(p))
		if s.capture {
			copied := copy(s.goAway[s.goAwayN:], p[:n])
			s.goAwayN += copied
			if s.goAwayN == len(s.goAway) {
				s.capture = false
				if s.onGoAway != nil {
					last := binary.BigEndian.Uint32(s.goAway[0:4]) & 0x7fffffff
					code := binary.BigEndian.Uint32(s.goAway[4:8])
					s.onGoAway(last, code)
				}
			}
		}
		s.remaining -= uint32(n)
		p = p[n:]
	}
}

func (s *h2FrameScanner) partial() bool {
	return s.hdrN > 0 || s.remaining > 0
}

// partialHeaders 报告一个 HEADERS 帧头已经开始写出但尚未写完整。
func (s *h2FrameScanner) partialHeaders() bool {
	return s.remaining == 0 && s.hdrN >= 4 && s.hdr[3] == h2FrameHeaders
}
