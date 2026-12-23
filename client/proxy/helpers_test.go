package proxy

import (
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/protocol"
	"github.com/nange/easyss/v3/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsLocalConnClosedError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil error", nil, false},
		{"net.ErrClosed", net.ErrClosed, true},
		{"io.ErrClosedPipe", io.ErrClosedPipe, true},
		{"use of closed network connection", errors.New("use of closed network connection"), true},
		{"Use Of Closed Network Connection", errors.New("Use Of Closed Network Connection"), true}, // 大小写不敏感
		// "connection reset by peer" 属于 isTransientStreamError：它是流级别的失败，
		// 而不是本地连接关闭。把它同时归类到两处，正是同一个错误会因先执行哪个检查
		// 而被报告成两种不同结果的原因。
		{"connection reset by peer", errors.New("connection reset by peer"), false},
		{"forcibly closed by the remote host", errors.New("forcibly closed by the remote host"), true},
		{"software caused connection abort", errors.New("software caused connection abort"), true},
		{"connection was aborted", errors.New("connection was aborted"), true},
		{"broken pipe", errors.New("broken pipe"), true},
		{"normal error", errors.New("some other error"), false},
		{"io.EOF", io.EOF, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isLocalConnClosedError(tt.err)
			assert.Equal(t, tt.want, got, "isLocalConnClosedError(%v) = %v, want %v", tt.err, got, tt.want)
		})
	}

	// reset 情形是瞬态的，且仅此而已。
	assert.True(t, isTransientStreamError(errors.New("connection reset by peer")), "isTransientStreamError(connection reset by peer) = false, want true")
}

func TestParseBasicAuth(t *testing.T) {
	tests := []struct {
		name     string
		auth     string
		wantUser string
		wantPass string
		wantOK   bool
	}{
		{"有效认证", "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass")), "user", "pass", true},
		{"仅用户名", "Basic " + base64.StdEncoding.EncodeToString([]byte("user:")), "user", "", true},
		{"含冒号的密码", "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass:extra")), "user", "pass:extra", true},
		{"空认证头", "", "", "", false},
		{"无 Basic 前缀", "Bearer token", "", "", false},
		{"前缀过短", "Bas", "", "", false},
		{"无效 Base64", "Basic invalid!!base64", "", "", false},
		{"大小写不敏感前缀", "basic " + base64.StdEncoding.EncodeToString([]byte("user:pass")), "user", "pass", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user, pass, ok := parseBasicAuth(tt.auth)
			assert.Equal(t, tt.wantOK, ok, "ok = %v, want %v", ok, tt.wantOK)
			assert.Equal(t, tt.wantUser, user, "user = %q, want %q", user, tt.wantUser)
			assert.Equal(t, tt.wantPass, pass, "pass = %q, want %q", pass, tt.wantPass)
		})
	}
}

func TestConnectTarget(t *testing.T) {
	tests := []struct {
		name    string
		urlHost string
		reqHost string
		want    string
	}{
		{"URL.Host 有端口", "example.com:443", "", "example.com:443"},
		{"URL.Host 无端口", "example.com", "", "example.com:443"},
		{"使用 r.Host", "", "example.com:8080", "example.com:8080"},
		{"r.Host 无端口", "", "example.com", "example.com:443"},
		{"IPv4", "1.2.3.4", "", "1.2.3.4:443"},
		{"带端口的 URL", "example.com:8443", "", "example.com:8443"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &http.Request{
				URL:  &url.URL{Host: tt.urlHost},
				Host: tt.reqHost,
			}
			got := connectTarget(r)
			assert.Equal(t, tt.want, got, "connectTarget() = %q, want %q", got, tt.want)
		})
	}
}

func TestIsDNSRequest(t *testing.T) {
	makeMsg := func(qtype uint16, isResponse bool) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetQuestion("example.com.", qtype)
		msg.Response = isResponse
		return msg
	}

	tests := []struct {
		name string
		msg  *dns.Msg
		want bool
	}{
		{"A 查询", makeMsg(dns.TypeA, false), true},
		{"AAAA 查询", makeMsg(dns.TypeAAAA, false), true},
		{"MX 查询", makeMsg(dns.TypeMX, false), true},
		{"HTTPS 查询", makeMsg(dns.TypeHTTPS, false), true},
		{"A 响应", makeMsg(dns.TypeA, true), false},
		{"AAAA 响应", makeMsg(dns.TypeAAAA, true), false},
		{"无 Question", &dns.Msg{}, false},
		{"nil", nil, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := util.IsDNSRequest(tt.msg)
			assert.Equal(t, tt.want, got, "IsDNSRequest() = %v, want %v", got, tt.want)
		})
	}
}

func TestIsDNSResponse(t *testing.T) {
	makeMsg := func(isResponse bool) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetQuestion("example.com.", dns.TypeA)
		msg.Response = isResponse
		return msg
	}

	tests := []struct {
		name string
		msg  *dns.Msg
		want bool
	}{
		{"Response=true", makeMsg(true), true},
		{"Response=false", makeMsg(false), false},
		{"无 Question", &dns.Msg{Response: true}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := util.IsDNSResponse(tt.msg)
			assert.Equal(t, tt.want, got, "IsDNSResponse() = %v, want %v", got, tt.want)
		})
	}
}

func TestIsServerDomain(t *testing.T) {
	s := &dnsInterceptor{serverDomain: "mysite.net"}
	tests := []struct {
		name   string
		domain string
		want   bool
	}{
		{"完全匹配", "mysite.net", true},
		{"大小写不敏感", "MySite.NET", true},
		{"带尾点", "mysite.net.", false}, // handleDNS 已 TrimSuffix
		{"其他域名", "example.com", false},
		{"子域名", "sub.mysite.net", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			{
				got := s.isServerDomain(tt.domain)
				assert.Equal(t, tt.want, got, "isServerDomain(%q) = %v, want %v", tt.domain, got, tt.want)
			}
		})
	}

	empty := &dnsInterceptor{serverDomain: ""}
	assert.False(t, empty.isServerDomain("mysite.net"), "isServerDomain should be false when serverDomain is empty")
}

// newTestSocks5Server 构造关闭/启动生命周期测试共用的最小 SOCKS5 服务器：
// AES-256-GCM 方法、mock 隧道流处理器与同一套派生超时。ListenAddr 由调用方
// 给出（通常是 freeLoopbackAddr 的结果）；需要额外字段（Router、
// DirectDialContext 等）的用例仍直接使用 NewSocks5Server。
func newTestSocks5Server(t *testing.T, addr string) *Socks5Server {
	t.Helper()

	srv, err := NewSocks5Server(Socks5Options{
		ListenAddr: addr,
		Handler:    newTestStreamHandler(&mockTransport{}),
		Method:     protocol.MethodAES256GCM,
		Timeouts: config.Timeouts{
			Base:       30 * time.Second,
			Dial:       10 * time.Second,
			StreamIdle: 30 * time.Second,
		},
	})
	require.NoError(t, err, "NewSocks5Server")
	return srv
}
