package http2

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/nange/easyss/v3/transport/connpool"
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
	mu         sync.Mutex
	tok        *connpool.Conn
	active     map[uint32]struct{}
	streams    map[uint32]connpool.StreamEvidence
	in         h2FrameScanner
	out        h2FrameScanner
	localClose bool
	failed     bool
	failure    error
	draining   bool
	lastStream uint32
	outboundID uint32
	endedFirst map[uint32]struct{}
}

func newH2ConnHealth(tok *connpool.Conn) *h2ConnHealth {
	h := &h2ConnHealth{
		tok:     tok,
		active:  make(map[uint32]struct{}),
		streams: make(map[uint32]connpool.StreamEvidence),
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
	h.mu.Lock()
	h.in.feed(p)
	cause := h.failure
	h.mu.Unlock()
	if cause != nil {
		h.tok.ReportFailure(cause)
	}
}

func (h *h2ConnHealth) observeWrite(p []byte) {
	h.mu.Lock()
	h.out.feed(p)
	cause := h.failure
	h.mu.Unlock()
	if cause != nil {
		h.tok.ReportFailure(cause)
	}
}

// bindStreamEvidence 由适配器在 WroteHeaders 回调里调用；outHeader 已登记对应的活跃流。
func (h *h2ConnHealth) bindStreamEvidence(ev connpool.StreamEvidence) {
	if h == nil || ev == nil {
		return
	}
	observer, _ := ev.(interface{ OnLocalEnded(func()) })
	h.mu.Lock()
	id := h.outboundID
	bound := false
	if _, active := h.active[id]; active {
		if ev.LocalEnded() {
			delete(h.active, id)
			delete(h.streams, id)
			h.tok.SetActiveStreams(h.activeEvidenceLocked())
		} else {
			h.streams[id] = ev
			bound = true
		}
	}
	h.mu.Unlock()
	if bound && observer != nil {
		observer.OnLocalEnded(func() { h.refreshLocalEndedEvidence(id, ev) })
	}
}

// refreshLocalEndedEvidence 在流形成本地结论时同步刷新活跃证据缓存；否则无新帧的
// 本地收尾会让 tok.ActiveStreams 长期停留在旧值。
func (h *h2ConnHealth) refreshLocalEndedEvidence(id uint32, ev connpool.StreamEvidence) {
	if h == nil || ev == nil || !ev.LocalEnded() {
		return
	}
	h.mu.Lock()
	if _, ok := h.streams[id]; ok {
		delete(h.streams, id)
		delete(h.active, id)
		h.tok.SetActiveStreams(h.activeEvidenceLocked())
	} else if _, ok := h.active[id]; ok {
		delete(h.active, id)
		h.tok.SetActiveStreams(h.activeEvidenceLocked())
	}
	h.mu.Unlock()
}

// activeEvidenceLocked 只统计仍可能构成连接故障证据的流；本地结论已定但收尾 RST 尚未
// 被观察到的流不算。ev 为 nil 表示尚未绑定，按协议活跃证据处理。
func (h *h2ConnHealth) activeEvidenceLocked() int {
	n := 0
	for id := range h.active {
		if ev := h.streams[id]; ev == nil || !ev.LocalEnded() {
			n++
		}
	}
	return n
}

func (h *h2ConnHealth) readError(err error) {
	if err == nil {
		return
	}
	h.mu.Lock()
	if !h.localClose && !h.failed {
		switch {
		case h.in.partial() || h.unregisteredOutboundHeaders():
			h.failed = true
			h.failure = fmt.Errorf("http2: connection ended inside a frame: %w", err)
		case h.activeEvidenceLocked() > 0:
			h.failed = true
			h.failure = fmt.Errorf("http2: connection lost with %d active streams: %w", h.activeEvidenceLocked(), err)
		}
	}
	cause := h.failure
	h.mu.Unlock()
	if cause != nil {
		h.tok.ReportFailure(cause)
	}
}

func (h *h2ConnHealth) writeError(err error) {
	if err == nil {
		return
	}
	h.mu.Lock()
	if !h.localClose && !h.failed && (h.unregisteredOutboundHeaders() || h.activeEvidenceLocked() > 0) {
		h.failed = true
		switch {
		case h.unregisteredOutboundHeaders():
			h.failure = fmt.Errorf("http2: connection write lost inside outbound HEADERS: %w", err)
		case h.activeEvidenceLocked() > 0:
			h.failure = fmt.Errorf("http2: connection write lost with %d active streams: %w", h.activeEvidenceLocked(), err)
		}
	}
	cause := h.failure
	h.mu.Unlock()
	if cause != nil {
		h.tok.ReportFailure(cause)
	}
}

func (h *h2ConnHealth) localCloseRequested() {
	h.mu.Lock()
	h.localClose = true
	h.mu.Unlock()
}

// closing 由 trackedConn.Close 调用。h2 在协议错误、PING 超时和空闲清理时都会走到这里；
// 只有仍有未完成或半截入站帧的连接才把关闭当作故障。
func (h *h2ConnHealth) closing() {
	h.mu.Lock()
	if !h.localClose && !h.failed {
		switch {
		case h.in.partial():
			h.failed = true
			h.failure = errors.New("http2: connection closed inside a frame")
		case h.activeEvidenceLocked() > 0:
			h.failed = true
			h.failure = fmt.Errorf("http2: connection closed with %d active streams", h.activeEvidenceLocked())
		}
	}
	cause := h.failure
	h.mu.Unlock()
	if cause != nil {
		h.tok.ReportFailure(cause)
	} else {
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
	h.tok.SetActiveStreams(h.activeEvidenceLocked())
}

func (h *h2ConnHealth) inboundEnded(id uint32) {
	delete(h.active, id)
	delete(h.streams, id)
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
		h.active[f.stream] = struct{}{}
	case h2FrameRSTStream:
		if ev := h.streams[f.stream]; ev != nil && ev.LocalEnded() {
			delete(h.active, f.stream)
			delete(h.streams, f.stream)
		}
	}
	h.tok.SetActiveStreams(h.activeEvidenceLocked())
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
			delete(h.active, id)
			delete(h.streams, id)
		}
	}
	h.tok.SetActiveStreams(h.activeEvidenceLocked())
}

func (h *h2ConnHealth) outGoAway(_ uint32, code uint32) {
	if code != 0 {
		h.failLocked(fmt.Errorf("http2: client closed connection with error code %d", code))
	}
}

// failLocked 由持有 h.mu 的帧观察回调调用；实际通知在 feed 返回后统一发出。
func (h *h2ConnHealth) failLocked(cause error) {
	if !h.localClose && !h.failed {
		h.failed = true
		h.failure = cause
	}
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
