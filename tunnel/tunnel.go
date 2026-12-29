package tunnel

import (
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/nange/easyss/v3/crypto"
	"github.com/nange/easyss/v3/protocol"
	"github.com/nange/easyss/v3/shaper"
)

var (
	// ErrInvalidFrame 表示调用方试图在握手之后收发控制帧或未知帧。
	ErrInvalidFrame = errors.New("tunnel: invalid application frame")
)

// Config 是会话阶段应用帧流的构造参数。
type Config struct {
	Method   protocol.Method
	Proto    protocol.Proto
	Shaper   shaper.Config
	Leftover []protocol.Frame
	// BootstrapAuthenticated 表示调用方已认证握手记录；Leftover 非空时同样视为已认证。
	BootstrapAuthenticated bool
}

// Stream 是握手完成后的应用帧流：加密记录、整形和清理顺序由它独占。
type Stream struct {
	reader *crypto.DecryptedReader
	writer shaper.Shaper
	proto  protocol.Proto

	authenticated atomic.Bool

	closeOnce sync.Once
	closeErr  error
}

// ClientStream 额外持有客户端底层流的关闭能力；服务端响应由 HTTP 栈收尾。
type ClientStream struct {
	*Stream
	closer io.Closer

	transportOnce sync.Once
	transportErr  error
}

// NewServer 用服务端方向构造应用帧流。Leftover 在首次读之前装入。
func NewServer(reader io.Reader, writer io.Writer, keys *crypto.StreamKeys, cfg Config) (*Stream, error) {
	if keys == nil {
		return nil, errors.New("tunnel: nil stream keys")
	}
	if reader == nil || writer == nil {
		return nil, errors.New("tunnel: nil reader or writer")
	}
	if !validProto(cfg.Proto) {
		return nil, fmt.Errorf("tunnel: invalid protocol %d", cfg.Proto)
	}

	s2cWriter, err := keys.NewWriter(writer, crypto.DirS2C, cfg.Method)
	if err != nil {
		return nil, fmt.Errorf("tunnel: s2c writer: %w", err)
	}
	tx := shaper.New(s2cWriter, cfg.Shaper)

	c2sReader, err := keys.NewReader(reader, crypto.DirC2S, cfg.Method)
	if err != nil {
		_ = tx.Close()
		return nil, fmt.Errorf("tunnel: c2s reader: %w", err)
	}
	c2sReader.SetLeftoverFrames(append([]protocol.Frame(nil), cfg.Leftover...))

	stream := &Stream{reader: c2sReader, writer: tx, proto: cfg.Proto}
	if cfg.BootstrapAuthenticated || len(cfg.Leftover) > 0 {
		stream.authenticated.Store(true)
	}
	return stream, nil
}

// NewClient 用客户端方向构造应用帧流。
func NewClient(stream io.ReadWriteCloser, keys *crypto.StreamKeys, cfg Config) (*ClientStream, error) {
	if keys == nil {
		return nil, errors.New("tunnel: nil stream keys")
	}
	if stream == nil {
		return nil, errors.New("tunnel: nil transport stream")
	}
	if !validProto(cfg.Proto) {
		return nil, fmt.Errorf("tunnel: invalid protocol %d", cfg.Proto)
	}

	c2sWriter, err := keys.NewWriter(stream, crypto.DirC2S, cfg.Method)
	if err != nil {
		return nil, fmt.Errorf("tunnel: c2s writer: %w", err)
	}
	tx := shaper.New(c2sWriter, cfg.Shaper)

	s2cReader, err := keys.NewReader(stream, crypto.DirS2C, cfg.Method)
	if err != nil {
		_ = tx.Close()
		return nil, fmt.Errorf("tunnel: s2c reader: %w", err)
	}
	s2cReader.SetLeftoverFrames(append([]protocol.Frame(nil), cfg.Leftover...))

	app := &Stream{reader: s2cReader, writer: tx, proto: cfg.Proto}
	if cfg.BootstrapAuthenticated || len(cfg.Leftover) > 0 {
		app.authenticated.Store(true)
	}
	return &ClientStream{Stream: app, closer: stream}, nil
}

func validProto(proto protocol.Proto) bool {
	switch proto {
	case protocol.ProtoTCP, protocol.ProtoUDP, protocol.ProtoICMP:
		return true
	default:
		return false
	}
}

// ReadFrame 返回业务帧，跳过整形器生成的填充与 cover 帧。
func (s *Stream) ReadFrame() (protocol.Frame, error) {
	for {
		frame, err := s.reader.ReadFrame()
		if s.reader.Authenticated() {
			s.authenticated.Store(true)
		}
		if err != nil {
			return protocol.Frame{}, err
		}
		switch frame.Type {
		case protocol.FramePADDING, protocol.FrameCOVER:
			continue
		case protocol.FrameDATA, protocol.FrameDATAGRAM, protocol.FrameFIN, protocol.FrameRST:
			if err := s.validateFrame(frame); err != nil {
				return protocol.Frame{}, err
			}
			return frame, nil
		default:
			return protocol.Frame{}, fmt.Errorf("%w: type %d", ErrInvalidFrame, frame.Type)
		}
	}
}

// PushFrame 只接受业务帧；PADDING/COVER 由整形器内部产生。
func (s *Stream) PushFrame(frame protocol.Frame) error {
	switch frame.Type {
	case protocol.FrameDATA, protocol.FrameDATAGRAM, protocol.FrameFIN, protocol.FrameRST:
		if err := s.validateFrame(frame); err != nil {
			return err
		}
		return s.writer.PushFrame(frame)
	default:
		return fmt.Errorf("%w: type %d", ErrInvalidFrame, frame.Type)
	}
}

func (s *Stream) validateFrame(frame protocol.Frame) error {
	switch frame.Type {
	case protocol.FrameDATA:
		if s.proto == protocol.ProtoUDP {
			return fmt.Errorf("%w: DATA is not valid for udp", ErrInvalidFrame)
		}
	case protocol.FrameDATAGRAM:
		if s.proto != protocol.ProtoUDP {
			return fmt.Errorf("%w: DATAGRAM is only valid for udp", ErrInvalidFrame)
		}
	}
	return nil
}

// Authenticated 报告是否已成功认证至少一条记录；控制帧被过滤也算已认证。
func (s *Stream) Authenticated() bool {
	return s.authenticated.Load()
}

func (s *Stream) PushData(data []byte) error {
	if err := s.validateFrame(protocol.Frame{Type: protocol.FrameDATA}); err != nil {
		return err
	}
	return s.writer.PushData(data)
}

func (s *Stream) Flush() error {
	return s.writer.Flush()
}

// CloseWriter 拒绝新帧、flush 并等待已分配写入，可能阻塞；需要取消阻塞时由调用方并发
// 调用 CloseTransport。重复调用返回首次结果。
func (s *Stream) CloseWriter() error {
	s.closeOnce.Do(func() {
		if s.writer != nil {
			s.closeErr = s.writer.Close()
		}
	})
	return s.closeErr
}

// CloseTransport 强制关闭客户端底层流，用于解除阻塞中的读/写或超时收尾。
func (s *ClientStream) CloseTransport() error {
	s.transportOnce.Do(func() {
		if s.closer != nil {
			s.transportErr = s.closer.Close()
		}
	})
	return s.transportErr
}
