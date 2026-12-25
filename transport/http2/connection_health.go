package http2

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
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
	mu       sync.Mutex
	tok      *connpool.Conn
	active   map[uint32]struct{}
	streams  map[uint32]connpool.StreamEvidence
	bindings map[uint32]connpool.ProtocolBinding
	// pendingHeaders 是本连接正在编码的请求 evidence；写头由 wmu 串行化，同一时刻只有一个。
	pendingHeaders *h2StreamBinding
	in             h2FrameScanner
	out            h2FrameScanner
	localClose     bool
	failed         bool
	failure        error
	draining       bool
	lastStream     uint32
	outboundID     uint32
	endedFirst     map[uint32]struct{}
}

func newH2ConnHealth(tok *connpool.Conn) *h2ConnHealth {
	h := &h2ConnHealth{
		tok:      tok,
		active:   make(map[uint32]struct{}),
		streams:  make(map[uint32]connpool.StreamEvidence),
		bindings: make(map[uint32]connpool.ProtocolBinding),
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

// scanRead 只观察入站字节并返回已登记的故障原因，不触发外部通知；调用方负责在关闭
// 闸门内完成字节扫描后再认领终态与投递，避免关闭抢先 Finish 吞掉已返回的字节。
func (h *h2ConnHealth) scanRead(p []byte) error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	h.in.feed(p)
	cause := h.failure
	h.mu.Unlock()
	return cause
}

func (h *h2ConnHealth) scanWrite(p []byte) error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	h.out.feed(p)
	cause := h.failure
	h.mu.Unlock()
	return cause
}

func (h *h2ConnHealth) reportFailure(cause error) {
	if h == nil || cause == nil || h.tok == nil {
		return
	}
	h.tok.ReportFailure(cause)
}

func (h *h2ConnHealth) observeRead(p []byte) {
	cause := h.scanRead(p)
	if cause != nil {
		h.reportFailure(cause)
	}
}

func (h *h2ConnHealth) observeWrite(p []byte) {
	cause := h.scanWrite(p)
	if cause != nil {
		h.reportFailure(cause)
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
	if ev.LocalEnded() {
		h.removeActiveLocked(id)
		return true
	}
	h.streams[id] = ev
	if binder, ok := ev.(connpool.ProtocolEvidenceBinder); ok {
		if old := h.bindings[id]; old != nil {
			old.End()
		}
		if binding := binder.BindProtocol(h.tok); binding != nil {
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
	if binding := h.bindings[id]; binding != nil {
		binding.End()
		delete(h.bindings, id)
	}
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

// classifyReadError 登记入站 I/O 错误并返回已确认的故障原因，不触发通知。interrupted
// 表示关闭在这笔 I/O 开始后发出过中断；此时 deadline 错误是本地打断的结果，不构成
// 连接证据。其他错误（reset/EOF 等）即使关闭并发也仍是真实结果。
func (h *h2ConnHealth) classifyReadError(err error, interrupted bool) error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err == nil || (interrupted && errors.Is(err, os.ErrDeadlineExceeded)) {
		return h.failure
	}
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
	return h.failure
}

func (h *h2ConnHealth) readError(err error) {
	if err == nil {
		return
	}
	if cause := h.classifyReadError(err, false); cause != nil {
		h.reportFailure(cause)
	}
}

// classifyWriteError 登记出站 I/O 错误；被关闭中断的 deadline 以及可重试的部分写超时
// （已有成功字节的 deadline）都不构成连接证据。
func (h *h2ConnHealth) classifyWriteError(err error, n int, interrupted bool) error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err == nil {
		return h.failure
	}
	induced := interrupted && errors.Is(err, os.ErrDeadlineExceeded)
	retryablePartial := n > 0 && errors.Is(err, os.ErrDeadlineExceeded)
	if !induced && !retryablePartial && !h.localClose && !h.failed &&
		(h.unregisteredOutboundHeaders() || h.activeEvidenceLocked() > 0) {
		h.failed = true
		switch {
		case h.unregisteredOutboundHeaders():
			h.failure = fmt.Errorf("http2: connection write lost inside outbound HEADERS: %w", err)
		case h.activeEvidenceLocked() > 0:
			h.failure = fmt.Errorf("http2: connection write lost with %d active streams: %w", h.activeEvidenceLocked(), err)
		}
	}
	return h.failure
}

func (h *h2ConnHealth) writeError(err error) {
	if err == nil {
		return
	}
	if cause := h.classifyWriteError(err, 0, false); cause != nil {
		h.reportFailure(cause)
	}
}

func (h *h2ConnHealth) localCloseRequested() {
	h.mu.Lock()
	h.localClose = true
	h.mu.Unlock()
}

// closeVerdict 在健康器锁内形成关闭终态并返回故障原因；nil 表示正常结束。它只形成
// 结论不通知，调用方必须先发布关闭结果再投递，保证通知里的重入 Close 不会自等待。
func (h *h2ConnHealth) closeVerdict() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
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
	if h.failed {
		return h.failure
	}
	return nil
}

// pendingForIdleClose 报告连接仍带有尚未形成终态的流证据或未完成的出站头。这种连接
// 不能走普通空闲关闭：关闭方会把它当成故障归因，而空闲回收不是故障来源。
func (h *h2ConnHealth) pendingForIdleClose() bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.localClose || h.failed {
		return false
	}
	return h.unregisteredOutboundHeaders() || h.activeEvidenceLocked() > 0
}

// closing 由 trackedConn.Close 调用。h2 在协议错误、PING 超时和空闲清理时都会走到这里；
// 只有仍有未完成或半截入站帧的连接才把关闭当作故障。
func (h *h2ConnHealth) closing() {
	if h == nil {
		return
	}
	cause := h.closeVerdict()
	if h.tok == nil {
		return
	}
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
}

func (h *h2ConnHealth) inboundEnded(id uint32) {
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
		h.active[f.stream] = struct{}{}
		if binding := h.pendingHeaders; binding != nil {
			h.pendingHeaders = nil
			if h.bindEvidenceLocked(f.stream, binding.ev) {
				binding.bound.Store(true)
			}
		}
	case h2FrameRSTStream:
		if ev := h.streams[f.stream]; ev != nil && ev.LocalEnded() {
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
