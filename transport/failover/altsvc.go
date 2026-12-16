package failover

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nange/easyss/v3/log"
)

const (
	// altSvcDefaultMaxAge 是 Alt-Svc 未带 ma 参数时的默认有效期（RFC 7838）。
	altSvcDefaultMaxAge = 24 * time.Hour
	// altSvcMaxAgeCap 限制服务端宣告的最长有效期，避免一次宣告在长时间空闲后仍被当真。
	altSvcMaxAgeCap = 7 * 24 * time.Hour
)

// AltSvc 记录服务端 TCP 响应里的 Alt-Svc（RFC 7838）宣告，用来判断服务端是否提供与配置端口
// 相同的 h3。Observe 可直接作为 h2 传输的 OnResponse 回调；并发安全。
type AltSvc struct {
	port int
	// now 是时钟来源（测试可注入）；nil 表示 time.Now。
	now func() time.Time

	mu      sync.Mutex
	expires time.Time // 本端口 h3 宣告的过期时刻；零值表示未宣告
}

// NewAltSvc 创建只认 port 这一端口的 Alt-Svc 记录器；其他端口、其他协议或带主机的条目
// 一律忽略（客户端只用配置的地址拨 h3）。
func NewAltSvc(port int) *AltSvc {
	return &AltSvc{port: port}
}

// Observe 解析一个响应的 Alt-Svc 头并更新记录。
func (a *AltSvc) Observe(resp *http.Response) {
	if a == nil || resp == nil {
		return
	}
	values := resp.Header.Values("Alt-Svc")
	if len(values) == 0 {
		return
	}
	now := a.nowFunc()
	expires := a.parseExpires(values, now)

	a.mu.Lock()
	was := a.advertisedLocked(now)
	a.expires = expires
	is := a.advertisedLocked(now)
	a.mu.Unlock()

	switch {
	case !was && is:
		log.Info("[TRANSPORT] server advertises h3 via Alt-Svc", "port", a.port)
	case was && !is:
		log.Info("[TRANSPORT] Alt-Svc no longer advertises h3", "port", a.port)
	}
}

// AdvertisedH3 报告 now 时刻服务端是否宣告了与配置端口相同的 h3，且宣告尚未过期。
func (a *AltSvc) AdvertisedH3(now time.Time) bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.advertisedLocked(now)
}

func (a *AltSvc) advertisedLocked(now time.Time) bool {
	return !a.expires.IsZero() && now.Before(a.expires)
}

func (a *AltSvc) nowFunc() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

// parseExpires 从一组 Alt-Svc 头里取出本端口 h3 条目的过期时刻；没有有效条目返回零值。
// 按 RFC 7838，一次响应里的 Alt-Svc 整体替换当前备选集合：头存在但没有本端口 h3（例如
// 服务端关闭 h3 后只剩其他备选，或显式 clear）就清掉之前的宣告；头不存在不改动。
func (a *AltSvc) parseExpires(values []string, now time.Time) time.Time {
	var expires time.Time
	for _, value := range values {
		for _, entry := range splitAltSvc(value, ',') {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			if strings.EqualFold(entry, "clear") {
				expires = time.Time{}
				continue
			}
			proto, param, ok := strings.Cut(entry, "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(proto), "h3") {
				continue
			}
			port, ma, ok := parseAltSvcValue(param)
			if !ok || port != a.port {
				continue
			}
			if ma <= 0 {
				expires = time.Time{}
				continue
			}
			if at := now.Add(ma); at.After(expires) {
				expires = at
			}
		}
	}
	return expires
}

// parseAltSvcValue 解析 h3 条目的值（alt-authority 与参数）。只接受省略主机的 ":port"
// 形式；ma 缺省为 24h，非法参数丢弃该条目，ma=0 表示移除。
func parseAltSvcValue(s string) (port int, maxAge time.Duration, ok bool) {
	parts := splitAltSvc(s, ';')
	authority, err := strconv.Unquote(strings.TrimSpace(parts[0]))
	if err != nil || !strings.HasPrefix(authority, ":") {
		return 0, 0, false
	}
	port, err = strconv.Atoi(authority[1:])
	if err != nil || port < 1 || port > 65535 {
		return 0, 0, false
	}
	maxAge = altSvcDefaultMaxAge
	for _, param := range parts[1:] {
		name, value, ok := strings.Cut(strings.TrimSpace(param), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "ma") {
			continue
		}
		seconds, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil || seconds < 0 {
			return 0, 0, false
		}
		maxAge = time.Duration(min(seconds, int64(altSvcMaxAgeCap/time.Second))) * time.Second
	}
	return port, maxAge, true
}

// splitAltSvc 按 sep 切分 Alt-Svc 头，引号与反斜杠转义内的分隔符不切。
func splitAltSvc(s string, sep byte) []string {
	var parts []string
	start := 0
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if inQuote && i+1 < len(s) {
				i++
			}
		case '"':
			inQuote = !inQuote
		default:
			if s[i] == sep && !inQuote {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, s[start:])
}
