package handler

import (
	"io"
	"testing"

	"github.com/nange/easyss/v3/crypto"
	"github.com/nange/easyss/v3/protocol"
	"github.com/nange/easyss/v3/shaper"
	"github.com/stretchr/testify/require"
)

// testFrameStream 让现有服务端测试继续用真实 crypto/shaper 构造帧流，同时让生产
// handler 只依赖 frameStream。
type testFrameStream struct {
	reader *crypto.DecryptedReader
	writer shaper.Shaper
}

func (s *testFrameStream) ReadFrame() (protocol.Frame, error) {
	return s.reader.ReadFrame()
}

func (s *testFrameStream) PushFrame(frame protocol.Frame) error {
	return s.writer.PushFrame(frame)
}

func (s *testFrameStream) PushData(data []byte) error {
	return s.writer.PushData(data)
}

func (s *testFrameStream) Flush() error {
	return s.writer.Flush()
}

func (s *testFrameStream) CloseWriter() error {
	return s.writer.Close()
}

func newTestFrameStream(t *testing.T, sk *crypto.StreamKeys, body io.Reader, sink io.Writer) *testFrameStream {
	t.Helper()
	dr, err := sk.NewReader(body, crypto.DirC2S, protocol.MethodAES256GCM)
	require.NoError(t, err)
	writer, err := sk.NewWriter(sink, crypto.DirS2C, protocol.MethodAES256GCM)
	require.NoError(t, err)
	return &testFrameStream{
		reader: dr,
		writer: shaper.New(writer, shaper.Config{BatchWindowMS: 1}),
	}
}
