package http3

import (
	"context"
	"crypto/tls"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/transport"
)

func insecureTestTLSConfig() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // 测试服务器自签证书
		NextProtos:         []string{"h3"},
	}
}

// TestH3StatsReportExpiringTargets 钉住 h3 只对已封存代列出未结束业务流的目标：
// OpenRequest.Target 经传输层传入，代封存后出现，流结束后清空；状态摘要不带连接对端地址。
func TestH3StatsReportExpiringTargets(t *testing.T) {
	port, release := startStreamingH3Server(t)
	t.Cleanup(release)
	remote := fmt.Sprintf("127.0.0.1:%d", port)
	tr, err := New(Config{
		ServerURL: "https://" + remote,
		TLSConfig: insecureTestTLSConfig(),
		Timeouts:  config.Timeouts{Base: 3 * time.Second},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	stream, err := tr.Open(context.Background(), transport.OpenRequest{
		Endpoint:     config.EndpointTCP,
		Salt:         "dGVzdHNhbHR0ZXN0c2FsdA",
		HighPriority: true,
		Target:       "example.com:443",
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = stream.Close() })
	_, err = stream.Write([]byte("ping"))
	require.NoError(t, err, "write")
	waitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, stream.AwaitResponse(waitCtx), "await response")

	require.Equal(t, "[0:1:active]", tr.Stats().H3ConnsStatus, "status must stay <index>:<active>:<status>")
	require.Empty(t, tr.Stats().H3ExpiringTargets, "an active generation must not report expiring targets")

	stream.Abort(transport.AbortUnresponsive)
	require.Equal(t, "[0:1:expiring]", tr.Stats().H3ConnsStatus)
	require.Equal(t, "[0:example.com:443]", tr.Stats().H3ExpiringTargets,
		"a sealed generation must report the target of its lingering stream")

	release()
	require.Equal(t, "pongtail", string(readWithinTimeout(t, stream, len("pongtail"))))
	require.NoError(t, stream.Close())
	require.Eventually(t, func() bool { return tr.Stats().H3ConnsStatus == "[]" },
		5*time.Second, 10*time.Millisecond, "the drained generation must leave the status summary")
	require.Eventually(t, func() bool { return tr.Stats().H3ExpiringTargets == "" },
		5*time.Second, 10*time.Millisecond, "the drained generation must drop its expiring targets")
}
