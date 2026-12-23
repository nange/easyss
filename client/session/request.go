package session

import (
	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/protocol"
)

// Request 是一条逻辑会话的不可变请求。Endpoint 由 Proto 唯一派生（见 Endpoint），
// 调用方无法传入不匹配的组合；Frames 是合并进引导记录的首批帧。
type Request struct {
	Proto         protocol.Proto
	Target        string
	Method        protocol.Method
	Frames        []protocol.Frame
	BatchWindowMS int
}

func NewRequest(proto protocol.Proto, target string, method protocol.Method) Request {
	return Request{Proto: proto, Target: target, Method: method}
}

func (r Request) WithFrames(frames ...protocol.Frame) Request {
	r.Frames = frames
	return r
}

func (r Request) WithBatchWindow(ms int) Request {
	r.BatchWindowMS = ms
	return r
}

func (r Request) FirstPayloadBytes() int {
	if len(r.Frames) == 0 {
		return 0
	}
	return len(r.Frames[0].Payload)
}

// Endpoint 由 Proto 唯一派生；未知协议返回空串。
func (r Request) Endpoint() string {
	switch r.Proto {
	case protocol.ProtoTCP:
		return config.EndpointTCP
	case protocol.ProtoUDP:
		return config.EndpointUDP
	case protocol.ProtoICMP:
		return config.EndpointICMP
	}
	return ""
}
