package tunnel

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/nange/easyss/v3/crypto"
	"github.com/nange/easyss/v3/protocol"
	"github.com/nange/easyss/v3/shaper"
	"github.com/stretchr/testify/require"
)

func testTunnelConfig() Config {
	return Config{
		Method: protocol.MethodAES256GCM,
		Proto:  protocol.ProtoTCP,
		Shaper: shaper.Config{
			BatchWindowMS: 1,
			Cover: shaper.Cover{
				BudgetRatio: 0.03,
				BudgetCap:   1,
				IdleTimeout: 10000,
				MinSize:     128,
				MaxSize:     1500,
			},
		},
	}
}

func testStreamKeys(t *testing.T, masterKey, salt []byte) *crypto.StreamKeys {
	t.Helper()
	keys, err := crypto.NewStreamKeys(masterKey, salt, "/v3/tcp")
	require.NoError(t, err)
	return keys
}

func TestClientServerRoundTrip(t *testing.T) {
	masterKey, err := crypto.DeriveMasterKey("tunnel-test")
	require.NoError(t, err)
	salt, err := crypto.GenerateSalt()
	require.NoError(t, err)

	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()

	client, err := NewClient(clientConn, testStreamKeys(t, masterKey, salt), testTunnelConfig())
	require.NoError(t, err)
	server, err := NewServer(serverConn, serverConn, testStreamKeys(t, masterKey, salt), testTunnelConfig())
	require.NoError(t, err)
	defer func() { _ = client.CloseTransport() }()
	defer func() { _ = server.CloseWriter() }()

	done := make(chan error, 1)
	go func() {
		if err := client.PushFrame(protocol.NewFrameDATA([]byte("hello"))); err != nil {
			done <- err
			return
		}
		if err := client.PushFrame(protocol.NewFrameFIN()); err != nil {
			done <- err
			return
		}
		done <- client.Flush()
	}()

	frame, err := server.ReadFrame()
	require.NoError(t, err)
	require.Equal(t, protocol.FrameDATA, frame.Type)
	require.Equal(t, "hello", string(frame.Payload))

	frame, err = server.ReadFrame()
	require.NoError(t, err)
	require.Equal(t, protocol.FrameFIN, frame.Type)
	require.NoError(t, <-done)
}

func TestReadFrameSkipsPaddingAndCover(t *testing.T) {
	masterKey, err := crypto.DeriveMasterKey("tunnel-filter-test")
	require.NoError(t, err)
	salt, err := crypto.GenerateSalt()
	require.NoError(t, err)

	var wire bytes.Buffer
	writerKeys := testStreamKeys(t, masterKey, salt)
	writer, err := writerKeys.NewWriter(&wire, crypto.DirC2S, protocol.MethodAES256GCM)
	require.NoError(t, err)
	payload := protocol.EncodeFrames([]protocol.Frame{
		protocol.NewFramePADDING(8),
		protocol.NewFrameDATA([]byte("data")),
		protocol.NewFrame(protocol.FrameCOVER, []byte("cover")),
		protocol.NewFrameRST(),
	})
	require.NoError(t, writer.WriteRecord(payload))

	server, err := NewServer(&wire, io.Discard, testStreamKeys(t, masterKey, salt), Config{
		Method: protocol.MethodAES256GCM,
		Proto:  protocol.ProtoTCP,
		Shaper: testTunnelConfig().Shaper,
	})
	require.NoError(t, err)
	defer func() { _ = server.CloseWriter() }()

	frame, err := server.ReadFrame()
	require.NoError(t, err)
	require.Equal(t, protocol.FrameDATA, frame.Type)
	require.Equal(t, "data", string(frame.Payload))

	frame, err = server.ReadFrame()
	require.NoError(t, err)
	require.Equal(t, protocol.FrameRST, frame.Type)
}

func TestPushFrameRejectsControlAndHandshakeFrames(t *testing.T) {
	masterKey, err := crypto.DeriveMasterKey("tunnel-reject-test")
	require.NoError(t, err)
	salt, err := crypto.GenerateSalt()
	require.NoError(t, err)

	client, err := NewClient(&nopReadWriteCloser{Writer: io.Discard}, testStreamKeys(t, masterKey, salt), testTunnelConfig())
	require.NoError(t, err)
	defer func() { _ = client.CloseTransport() }()
	defer func() { _ = client.CloseWriter() }()

	for _, frame := range []protocol.Frame{
		protocol.NewFramePADDING(1),
		protocol.NewFrame(protocol.FrameCOVER, []byte("x")),
		protocol.NewFrameHANDSHAKE(protocol.Handshake{Version: protocol.Version3}),
	} {
		err := client.PushFrame(frame)
		require.ErrorIs(t, err, ErrInvalidFrame)
	}
}

func TestPushFrameRejectsWrongProtocolFrame(t *testing.T) {
	masterKey, err := crypto.DeriveMasterKey("tunnel-proto-test")
	require.NoError(t, err)
	salt, err := crypto.GenerateSalt()
	require.NoError(t, err)

	cfg := testTunnelConfig()
	cfg.Proto = protocol.ProtoUDP
	client, err := NewClient(&nopReadWriteCloser{Writer: io.Discard}, testStreamKeys(t, masterKey, salt), cfg)
	require.NoError(t, err)
	defer func() { _ = client.CloseTransport() }()
	defer func() { _ = client.CloseWriter() }()

	require.ErrorIs(t, client.PushFrame(protocol.NewFrameDATA([]byte("x"))), ErrInvalidFrame)
	require.NoError(t, client.PushFrame(protocol.NewFrameDATAGRAM([]byte("x"))))
	require.ErrorIs(t, client.PushData([]byte("x")), ErrInvalidFrame)
}

func TestReadFrameMarksAuthenticationBeforeFiltering(t *testing.T) {
	masterKey, err := crypto.DeriveMasterKey("tunnel-auth-test")
	require.NoError(t, err)
	salt, err := crypto.GenerateSalt()
	require.NoError(t, err)

	var wire bytes.Buffer
	writer, err := testStreamKeys(t, masterKey, salt).NewWriter(&wire, crypto.DirC2S, protocol.MethodAES256GCM)
	require.NoError(t, err)
	require.NoError(t, writer.WriteRecord(protocol.EncodeFrames([]protocol.Frame{protocol.NewFramePADDING(8)})))
	wire.Write([]byte{0, 0, 8, 1, 2}) // 下一条记录声明 8 字节密文但只给 2 字节。

	server, err := NewServer(bytes.NewReader(wire.Bytes()), io.Discard, testStreamKeys(t, masterKey, salt), testTunnelConfig())
	require.NoError(t, err)
	defer func() { _ = server.CloseWriter() }()

	_, err = server.ReadFrame()
	require.Error(t, err)
	require.True(t, server.Authenticated(), "a decoded control record must count as authenticated")
}

func TestReadFrameMarksAuthenticationWhenFrameDecodeFails(t *testing.T) {
	masterKey, err := crypto.DeriveMasterKey("tunnel-auth-frame-test")
	require.NoError(t, err)
	salt, err := crypto.GenerateSalt()
	require.NoError(t, err)

	var wire bytes.Buffer
	writer, err := testStreamKeys(t, masterKey, salt).NewWriter(&wire, crypto.DirC2S, protocol.MethodAES256GCM)
	require.NoError(t, err)
	require.NoError(t, writer.WriteRecord([]byte{byte(protocol.FrameDATA), 0, 8, 1}))

	server, err := NewServer(bytes.NewReader(wire.Bytes()), io.Discard, testStreamKeys(t, masterKey, salt), testTunnelConfig())
	require.NoError(t, err)
	defer func() { _ = server.CloseWriter() }()

	_, err = server.ReadFrame()
	require.Error(t, err)
	require.True(t, server.Authenticated(), "a decrypted record must count as authenticated even if frame decoding fails")
}

func TestServerInstallsLeftoverFrames(t *testing.T) {
	masterKey, err := crypto.DeriveMasterKey("tunnel-leftover-test")
	require.NoError(t, err)
	salt, err := crypto.GenerateSalt()
	require.NoError(t, err)

	var wire bytes.Buffer
	writerKeys := testStreamKeys(t, masterKey, salt)
	writer, err := writerKeys.BootstrapWriter(&wire)
	require.NoError(t, err)
	plaintext := protocol.EncodeFrames([]protocol.Frame{
		protocol.NewFrameHANDSHAKE(protocol.Handshake{
			Version: protocol.Version3,
			Proto:   protocol.ProtoTCP,
			Method:  protocol.MethodAES256GCM,
			Target:  "example.com:443",
		}),
		protocol.NewFrameDATA([]byte("first")),
	})
	require.NoError(t, writer.WriteRecord(plaintext))

	readerKeys := testStreamKeys(t, masterKey, salt)
	first, err := readerKeys.ReadFirstRecord(&wire)
	require.NoError(t, err)
	require.Len(t, first.Leftover, 1)

	cfg := testTunnelConfig()
	cfg.Leftover = first.Leftover
	server, err := NewServer(bytes.NewReader(nil), io.Discard, readerKeys, cfg)
	require.NoError(t, err)
	defer func() { _ = server.CloseWriter() }()

	frame, err := server.ReadFrame()
	require.NoError(t, err)
	require.Equal(t, protocol.FrameDATA, frame.Type)
	require.Equal(t, "first", string(frame.Payload))
}

func TestNewClientMarksLeftoverAsAuthenticated(t *testing.T) {
	masterKey, err := crypto.DeriveMasterKey("tunnel-client-leftover-test")
	require.NoError(t, err)
	salt, err := crypto.GenerateSalt()
	require.NoError(t, err)

	cfg := testTunnelConfig()
	cfg.Leftover = []protocol.Frame{protocol.NewFrameDATA([]byte("first"))}
	client, err := NewClient(&nopReadWriteCloser{Writer: io.Discard}, testStreamKeys(t, masterKey, salt), cfg)
	require.NoError(t, err)
	defer func() {
		_ = client.CloseWriter()
		_ = client.CloseTransport()
	}()
	require.True(t, client.Authenticated(), "leftover frames come from an authenticated bootstrap record")
}

func TestCloseWriterIsIdempotent(t *testing.T) {
	masterKey, err := crypto.DeriveMasterKey("tunnel-close-test")
	require.NoError(t, err)
	salt, err := crypto.GenerateSalt()
	require.NoError(t, err)

	client, err := NewClient(&nopReadWriteCloser{Writer: io.Discard}, testStreamKeys(t, masterKey, salt), testTunnelConfig())
	require.NoError(t, err)
	defer func() { _ = client.CloseTransport() }()

	require.NoError(t, client.CloseWriter())
	require.NoError(t, client.CloseWriter())
}

type nopReadWriteCloser struct {
	io.Writer
	mu     sync.Mutex
	closed bool
}

func (n *nopReadWriteCloser) Read([]byte) (int, error) { return 0, io.EOF }

func (n *nopReadWriteCloser) Close() error {
	n.mu.Lock()
	n.closed = true
	n.mu.Unlock()
	return nil
}
