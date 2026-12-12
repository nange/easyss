package router

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/nange/easyss/v3/rule"
	"github.com/nange/easyss/v3/util"
)

func TestParseProxyRule(t *testing.T) {
	tests := []struct {
		input string
		want  ProxyRule
	}{
		{"auto", ProxyRuleAuto},
		{"reverse_auto", ProxyRuleReverseAuto},
		{"proxy", ProxyRuleProxy},
		{"direct", ProxyRuleDirect},
		{"auto_block", ProxyRuleAutoBlock},
		{"", ProxyRuleAuto},        // 空字符串默认 auto
		{"unknown", ProxyRuleAuto}, // 未知规则默认 auto
		{"Auto", ProxyRuleAuto},    // 大小写敏感 → 默认 auto
		{"PROXY", ProxyRuleAuto},   // 大小写敏感 → 默认 auto
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := ParseProxyRule(tt.input)
			if got != tt.want {
				t.Errorf("ParseProxyRule(%q) = %d, want %d", tt.input, got, tt.want)
			}
		})
	}
}

func TestParseIPV6Rule(t *testing.T) {
	tests := []struct {
		input string
		want  IPV6Rule
	}{
		{"enable", IPV6RuleEnable},
		{"auto", IPV6RuleAuto},
		{"disable", IPV6RuleDisable}, // 显式 disable
		{"", IPV6RuleDisable},        // 空字符串默认 disable
		{"unknown", IPV6RuleDisable}, // 未知规则默认 disable
		{"Disable", IPV6RuleDisable}, // 大小写敏感 → 默认 disable
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := ParseIPV6Rule(tt.input)
			if got != tt.want {
				t.Errorf("ParseIPV6Rule(%q) = %d, want %d", tt.input, got, tt.want)
			}
		})
	}
}

func TestSubDomains(t *testing.T) {
	tests := []struct {
		domain string
		want   []string
	}{
		{"", nil},
		{"com", nil},
		{"example.com", nil}, // 只有一层子域名，排除顶级
		{"a.example.com", []string{"example.com"}}, // subs=[example.com, com] → len>1 → 去掉最后一个com
		{"b.a.example.com", []string{"a.example.com", "example.com"}},
		{"c.b.a.example.com", []string{"b.a.example.com", "a.example.com", "example.com"}},
	}

	for _, tt := range tests {
		t.Run(tt.domain, func(t *testing.T) {
			got := util.SubDomains(tt.domain)
			if len(got) != len(tt.want) {
				t.Errorf("subDomains(%q) = %v, want %v", tt.domain, got, tt.want)
				return
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("subDomains(%q)[%d] = %q, want %q", tt.domain, i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestNewGeoSite(t *testing.T) {
	data := []byte(`
example.com
full:www.example.com
regexp:^.*\.test\.com$
`)

	gs := NewGeoSite(data)
	if gs == nil {
		t.Fatal("NewGeoSite returned nil")
	}

	// 三类条目各自的匹配语义（具体表示由 rule.DomainSet 持有，不再断言内部
	// map：那是共享包的实现细节）。
	if !gs.Match("example.com", false) {
		t.Error("expected example.com to match")
	}
	if !gs.Match("www.example.com", false) {
		t.Error("expected full:www.example.com to match")
	}
	if !gs.Match("a.test.com", true) {
		t.Error("expected the regexp entry to match")
	}
	// 验证空行被跳过、且条目总数符合预期（1 domain + 1 full + 1 regexp）
	if got := gs.Len(); got != 3 {
		t.Errorf("Len() = %d, want 3", got)
	}
}

func TestNewGeoSite_InvalidRegexp(t *testing.T) {
	// 无效正则表达式被跳过（并计入 skipped），其余条目照常生效。
	data := []byte("example.com\nregexp:[invalid\n")
	gs := NewGeoSite(data)
	if !gs.Match("example.com", false) {
		t.Error("valid entries should survive an unparsable regexp")
	}
	if gs.Match("invalid", true) {
		t.Error("unparsable regexp must not match")
	}
}

func TestGeoSite_Match(t *testing.T) {
	gs := NewGeoSite([]byte(`
example.com
full:exact.match.com
`))

	tests := []struct {
		name     string
		domain   string
		matchSub bool
		want     bool
	}{
		{"精确匹配 domain", "example.com", false, true},
		{"精确匹配 fullDomain", "exact.match.com", false, true},
		{"无匹配", "other.com", false, false},
		{"子域名匹配开启", "sub.example.com", true, true},
		{"子域名匹配关闭", "sub.example.com", false, false},
		{"仅子域名不匹配顶级", "example.com", true, true}, // 已精确匹配
		{"空域名", "", false, false},
		{"空域名+子域名匹配", "", true, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := gs.Match(tt.domain, tt.matchSub)
			if got != tt.want {
				t.Errorf("Match(%q, %v) = %v, want %v", tt.domain, tt.matchSub, got, tt.want)
			}
		})
	}
}

func TestGeoSite_MatchWithPatterns(t *testing.T) {
	gs := NewGeoSite([]byte(`
example.com
full:exact.match.com
regexp:^sub\d+\.test\.com$
`))

	tests := []struct {
		name   string
		domain string
		want   bool
	}{
		{"子域名匹配", "sub.example.com", true},
		{"fullDomain 匹配", "exact.match.com", true},
		{"regexp 匹配", "sub123.test.com", true},
		{"regexp 不匹配", "other.test.com", false},
		{"完全无匹配", "google.com", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := gs.Match(tt.domain, true)
			if got != tt.want {
				t.Errorf("Match(%q, true) = %v, want %v", tt.domain, got, tt.want)
			}
		})
	}
}

// TestGeoSite_MatchIsCaseInsensitive 固定本次合并修掉的语义差异：内置列表里
// 混有大小写混杂的条目（例如 AUSpolice.com），而 DNS 名不区分大小写。
func TestGeoSite_MatchIsCaseInsensitive(t *testing.T) {
	gs := NewGeoSite([]byte("Example.COM\nfull:Exact.Match.Com\n"))
	for _, domain := range []string{"example.com", "EXAMPLE.COM", "exact.match.com", "EXACT.MATCH.COM"} {
		if !gs.Match(domain, false) {
			t.Errorf("Match(%q, false) = false, want true", domain)
		}
	}
}

func TestNewRouter(t *testing.T) {
	// 验证 Router 可以用默认配置成功构造（使用嵌入式 GeoIP 数据）
	cfg := Config{
		ProxyRule:  ProxyRuleAuto,
		IPV6Rule:   IPV6RuleAuto,
		DirectFile: "",
		ProxyFile:  "",
	}

	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	if r == nil {
		t.Fatal("New() returned nil")
	}
	if r.ProxyRule() != ProxyRuleAuto {
		t.Errorf("ProxyRule = %d, want %d", r.ProxyRule(), ProxyRuleAuto)
	}
}

// TestCustomFileError 验证自定义直连/代理规则文件缺失不会导致路由器构造失败
// （内置规则仍可正常工作），但会通过 CustomFileError 记录为启动警告。
func TestCustomFileError(t *testing.T) {
	r, err := New(Config{
		ProxyRule:  ProxyRuleAuto,
		IPV6Rule:   IPV6RuleAuto,
		DirectFile: "missing-direct.txt",
	})
	if err != nil {
		t.Fatalf("New() with a missing direct file should stay non-fatal, got error: %v", err)
	}
	if r.CustomFileError() == nil {
		t.Fatal("expected a custom-file warning for a missing direct file")
	}

	r2, err := New(Config{
		ProxyRule: ProxyRuleAuto,
		IPV6Rule:  IPV6RuleAuto,
	})
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	if r2.CustomFileError() != nil {
		t.Fatalf("unexpected custom-file warning: %v", r2.CustomFileError())
	}
}

func TestRouter_ShouldIPV6Disable(t *testing.T) {
	tests := []struct {
		name           string
		ipv6Rule       IPV6Rule
		ipv6Networking bool
		serverIPV6     string
		want           bool
	}{
		{"Enable 规则 → 不禁用", IPV6RuleEnable, false, "", false},
		{"Auto + 网络支持 + 服务端支持 → 不禁用", IPV6RuleAuto, true, "::1", false},
		{"Auto + 网络不支持 → 禁用", IPV6RuleAuto, false, "::1", true},
		{"Auto + 服务端不支持 → 禁用", IPV6RuleAuto, true, "", true},
		{"Disable 规则 → 禁用", IPV6RuleDisable, true, "::1", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &Router{}
			r.ipv6Rule.Store(int32(tt.ipv6Rule))
			r.SetIPV6Info(tt.ipv6Networking, tt.serverIPV6)

			got := r.ShouldIPV6Disable()
			if got != tt.want {
				t.Errorf("ShouldIPV6Disable() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRouter_SetProxyRule(t *testing.T) {
	r := &Router{}
	r.proxyRule.Store(int32(ProxyRuleAuto))

	r.SetProxyRule(ProxyRuleDirect)
	if r.ProxyRule() != ProxyRuleDirect {
		t.Errorf("ProxyRule = %d, want %d", r.ProxyRule(), ProxyRuleDirect)
	}
}

func TestRouter_SetIPV6Info(t *testing.T) {
	r := &Router{}
	r.SetIPV6Info(true, "2001:db8::1")

	if info := r.ipv6.Load(); info == nil || !info.networking {
		t.Error("ipv6Networking should be true")
	}
	if r.ServerIPV6() != "2001:db8::1" {
		t.Errorf("ServerIPV6() = %q", r.ServerIPV6())
	}

	// Auto 规则：只有网络和服务器地址都可用时 IPv6 才启用。
	r.ipv6Rule.Store(int32(IPV6RuleAuto))
	if r.ShouldIPV6Disable() {
		t.Error("IPV6RuleAuto with networking and server ipv6 should not disable ipv6")
	}
	r.SetIPV6Info(true, "")
	if !r.ShouldIPV6Disable() {
		t.Error("IPV6RuleAuto without a server ipv6 should disable ipv6")
	}
}

// TestRouter_SetIPV6InfoPublishesOneSnapshot 固定"两个字段同一个快照"：读者永远看到
// (false,"") 或 (true,"2001:db8::1")，看不到只有一项更新过的中间态。分类与 DNS 策略
// 门在任意 goroutine 上读，撕裂就会瞬时误拒 IPv6 目标。
func TestRouter_SetIPV6InfoPublishesOneSnapshot(t *testing.T) {
	r := &Router{}
	var done atomic.Bool
	var wg sync.WaitGroup

	wg.Go(func() {
		defer done.Store(true)
		for i := range 10000 {
			if i%2 == 0 {
				r.SetIPV6Info(false, "")
			} else {
				r.SetIPV6Info(true, "2001:db8::1")
			}
		}
	})
	wg.Go(func() {
		for !done.Load() {
			info := r.ipv6.Load()
			if info == nil {
				continue
			}
			// 两种合法组合都满足 networking == (server != "")。
			if info.networking != (info.server != "") {
				t.Errorf("torn ipv6 snapshot: networking=%v server=%q", info.networking, info.server)
				return
			}
		}
	})
	wg.Wait()
}

func TestRouter_isLANHost(t *testing.T) {
	r := &Router{}

	tests := []struct {
		host string
		want bool
	}{
		{"localhost", true},
		{"127.0.0.1", true},
		{"192.168.1.1", true},
		{"10.0.0.1", true},
		{"172.16.0.1", true},
		{"8.8.8.8", false},
		{"example.com", false},
		{"", false},
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			got := r.isLANHost(tt.host)
			if got != tt.want {
				t.Errorf("isLANHost(%q) = %v, want %v", tt.host, got, tt.want)
			}
		})
	}
}

func TestRouter_AddDirectIP(t *testing.T) {
	r := &Router{customDirect: rule.New()}

	r.AddDirectIP("1.2.3.4")
	r.AddDirectIP("::1")

	if !r.customDirect.MatchHost("1.2.3.4") {
		t.Error("expected 1.2.3.4 in the direct set")
	}
	if !r.customDirect.MatchHost("::1") {
		t.Error("expected ::1 in the direct set")
	}
	if got := r.customDirect.Len(); got != 2 {
		t.Errorf("expected 2 entries, got %d", got)
	}
}

func TestRouter_AddProxyIP(t *testing.T) {
	r := &Router{customProxy: rule.New()}

	r.AddProxyIP("10.0.0.1")
	r.AddProxyIP("fd00::1")

	if !r.customProxy.MatchHost("10.0.0.1") {
		t.Error("expected 10.0.0.1 in the proxy set")
	}
	if !r.customProxy.MatchHost("fd00::1") {
		t.Error("expected fd00::1 in the proxy set")
	}
	if got := r.customProxy.Len(); got != 2 {
		t.Errorf("expected 2 entries, got %d", got)
	}
}

func TestRouter_AddDirectDomain(t *testing.T) {
	r := &Router{customDirect: rule.New()}

	r.AddDirectDomain("cdn.example.com")
	r.AddDirectDomain("cdn2.example.com")

	for _, domain := range []string{"cdn.example.com", "cdn2.example.com"} {
		if !r.customDirect.HasDomain(domain) {
			t.Errorf("expected %s in the direct set", domain)
		}
	}
	if got := r.customDirect.Len(); got != 2 {
		t.Errorf("expected 2 entries, got %d", got)
	}
}

func TestRouter_AddProxyDomain(t *testing.T) {
	r := &Router{customProxy: rule.New()}

	r.AddProxyDomain("google.com")
	r.AddProxyDomain("youtube.com")

	for _, domain := range []string{"google.com", "youtube.com"} {
		if !r.customProxy.HasDomain(domain) {
			t.Errorf("expected %s in the proxy set", domain)
		}
	}
	if got := r.customProxy.Len(); got != 2 {
		t.Errorf("expected 2 entries, got %d", got)
	}
}

func newRouterWithSets(t *testing.T, direct, proxy []string) *Router {
	t.Helper()
	directSet, directErrs := rule.ParseLines(direct)
	proxySet, proxyErrs := rule.ParseLines(proxy)
	if len(directErrs)+len(proxyErrs) != 0 {
		t.Fatalf("unexpected rule parse errors: %v %v", directErrs, proxyErrs)
	}
	r := &Router{customDirect: directSet, customProxy: proxySet}
	r.proxyRule.Store(int32(ProxyRuleAuto))
	return r
}

func TestRouter_IsCustomDirectDomain(t *testing.T) {
	r := newRouterWithSets(t, []string{"example.com", "test.cn"}, nil)

	tests := []struct {
		name   string
		domain string
		want   bool
	}{
		{"精确匹配", "example.com", true},
		{"精确匹配 .cn", "test.cn", true},
		{"子域名匹配", "sub.example.com", true},
		{"多层子域名匹配", "a.b.example.com", true},
		{"不匹配的域名", "other.com", false},
		{"部分匹配不算", "xample.com", false},
		{"空域名", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := r.IsCustomDirectDomain(tt.domain)
			if got != tt.want {
				t.Errorf("IsCustomDirectDomain(%q) = %v, want %v", tt.domain, got, tt.want)
			}
		})
	}
}

func TestRouter_IsCustomProxyDomain(t *testing.T) {
	r := newRouterWithSets(t, nil, []string{"google.com", "youtube.com"})

	tests := []struct {
		name   string
		domain string
		want   bool
	}{
		{"精确匹配 google.com", "google.com", true},
		{"精确匹配 youtube.com", "youtube.com", true},
		{"子域名匹配", "mail.google.com", true},
		{"多层子域名匹配", "a.b.c.youtube.com", true},
		{"不匹配的域名", "facebook.com", false},
		{"空域名", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := r.IsCustomProxyDomain(tt.domain)
			if got != tt.want {
				t.Errorf("IsCustomProxyDomain(%q) = %v, want %v", tt.domain, got, tt.want)
			}
		})
	}
}

func TestRouter_AddIPAfterMatch(t *testing.T) {
	// 验证动态添加 IP 后，后续 MatchHostRule 可以基于 IP 匹配
	r := newRouterWithSets(t, nil, nil)

	// 初始状态：IP 不在列表中
	if ok, _ := r.hostMatchCustom(r.customDirect, "1.2.3.4"); ok {
		t.Error("1.2.3.4 should not match before AddDirectIP")
	}
	if ok, _ := r.hostMatchCustom(r.customProxy, "5.6.7.8"); ok {
		t.Error("5.6.7.8 should not match before AddProxyIP")
	}

	// 动态添加
	r.AddDirectIP("1.2.3.4")
	r.AddProxyIP("5.6.7.8")

	// 添加后应匹配
	if ok, _ := r.hostMatchCustom(r.customDirect, "1.2.3.4"); !ok {
		t.Error("1.2.3.4 should match after AddDirectIP")
	}
	if ok, _ := r.hostMatchCustom(r.customProxy, "5.6.7.8"); !ok {
		t.Error("5.6.7.8 should match after AddProxyIP")
	}
}

func TestRouter_hostAtCN(t *testing.T) {
	// 构造带有内部 GeoIP 数据库的 Router（域名和 IP 判断）
	r, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		host string
		want bool
	}{
		{"www.baidu.cn", true},    // .cn 后缀
		{"example.cn", true},      // .cn 后缀
		{"www.baidu.com", true},   // geosite direct 列表匹配（如存在）
		{"www.google.com", false}, // 国外域名
		{"", false},
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			got := r.hostAtCN(tt.host)
			if got != tt.want {
				t.Errorf("hostAtCN(%q) = %v, want %v", tt.host, got, tt.want)
			}
		})
	}
}

func TestGlobToRegexp(t *testing.T) {
	tests := []struct {
		pattern string
		domain  string
		want    bool
	}{
		// *google* — 包含 google 的域名
		{"*google*", "google.com", true},
		{"*google*", "www.google.com", true},
		{"*google*", "mail.googleapis.com", true},
		{"*google*", "mygoogleapp.com", true},
		{"*google*", "facebook.com", false},
		// *.example.com — 子域名匹配
		{"*.example.com", "www.example.com", true},
		{"*.example.com", "mail.example.com", true},
		{"*.example.com", "a.b.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "notexample.com", false},
		// google* — 以 google 开头
		{"google*", "google.com", true},
		{"google*", "googleapis.com", true},
		{"google*", "mygoogle.com", false},
		// *.google.* — 包含 google 且两边有点
		{"*.google.*", "www.google.com", true},
		{"*.google.*", "api.google.hk", true},
		{"*.google.*", "google.com", false},
		{"*.google.*", "mygoogle.com", false},
	}

	for _, tt := range tests {
		t.Run(tt.pattern+"/"+tt.domain, func(t *testing.T) {
			re, err := util.GlobToRegexp(tt.pattern)
			if err != nil {
				t.Fatalf("util.GlobToRegexp(%q) error: %v", tt.pattern, err)
			}
			got := re.MatchString(tt.domain)
			if got != tt.want {
				t.Errorf("util.GlobToRegexp(%q).MatchString(%q) = %v, want %v", tt.pattern, tt.domain, got, tt.want)
			}
		})
	}
}

func TestRouter_RegexpAndGlobCustomDomain(t *testing.T) {
	// 规则来自"文件行"而不是手工构造的 *regexp.Regexp：解析（regexp:/glob）现在
	// 由 rule 包统一负责，测试因此改成走同一条路径。
	r := newRouterWithSets(t,
		[]string{`regexp:^.*\.baidu\.com$`, "*taobao*"},
		[]string{"*google*", `regexp:^.*\.youtube\..*$`},
	)

	// === 测试自定义直连匹配 ===
	directTests := []struct {
		host string
		want bool
	}{
		{"www.baidu.com", true},
		{"tieba.baidu.com", true},
		{"api.taobao.com", true},
		{"www.taobao.com", true},
		{"mytaobaoapp.com", true},
		{"www.google.com", false},
		{"example.com", false},
	}
	for _, tt := range directTests {
		t.Run("direct/"+tt.host, func(t *testing.T) {
			got, _ := r.hostMatchCustom(r.customDirect, tt.host)
			if got != tt.want {
				t.Errorf("direct match(%q) = %v, want %v", tt.host, got, tt.want)
			}
		})
	}

	// === 测试自定义代理匹配 ===
	proxyTests := []struct {
		host string
		want bool
	}{
		{"www.google.com", true},
		{"mail.googleapis.com", true},
		{"mygoogleapp.com", true},
		{"www.youtube.com", true},
		{"music.youtube.com", true},
		{"www.baidu.com", false},
		{"example.com", false},
	}
	for _, tt := range proxyTests {
		t.Run("proxy/"+tt.host, func(t *testing.T) {
			got, _ := r.hostMatchCustom(r.customProxy, tt.host)
			if got != tt.want {
				t.Errorf("proxy match(%q) = %v, want %v", tt.host, got, tt.want)
			}
		})
	}

	// === 测试 IsCustomDirectDomain ===
	isDirectTests := []struct {
		domain string
		want   bool
	}{
		{"www.baidu.com", true},
		{"api.taobao.com", true},
		{"www.google.com", false},
		{"", false},
	}
	for _, tt := range isDirectTests {
		t.Run("IsDirect/"+tt.domain, func(t *testing.T) {
			got := r.IsCustomDirectDomain(tt.domain)
			if got != tt.want {
				t.Errorf("IsCustomDirectDomain(%q) = %v, want %v", tt.domain, got, tt.want)
			}
		})
	}

	// === 测试 IsCustomProxyDomain ===
	isProxyTests := []struct {
		domain string
		want   bool
	}{
		{"www.google.com", true},
		{"www.youtube.com", true},
		{"www.baidu.com", false},
		{"", false},
	}
	for _, tt := range isProxyTests {
		t.Run("IsProxy/"+tt.domain, func(t *testing.T) {
			got := r.IsCustomProxyDomain(tt.domain)
			if got != tt.want {
				t.Errorf("IsCustomProxyDomain(%q) = %v, want %v", tt.domain, got, tt.want)
			}
		})
	}

	// === 测试 MatchHostRule 正确集成 ===
	matchTests := []struct {
		host string
		want HostRule
	}{
		{"www.baidu.com", HostRuleDirect}, // 匹配 direct regexp
		{"www.google.com", HostRuleProxy}, // 匹配 proxy glob
	}
	for _, tt := range matchTests {
		t.Run("Match/"+tt.host, func(t *testing.T) {
			got := r.MatchHostRule(tt.host)
			if got != tt.want {
				t.Errorf("MatchHostRule(%q) = %d, want %d", tt.host, got, tt.want)
			}
		})
	}
}

// TestRouter_InvalidRulesAreReported 固定本次合并修掉的第二个语义差异：写错的
// 规则不再被静默丢弃，而是作为规则文件错误暴露给启动告警（跳过注释不影响这条）。
func TestRouter_InvalidRulesAreReported(t *testing.T) {
	directFile := filepath.Join(t.TempDir(), "direct.txt")
	if err := os.WriteFile(directFile, []byte("# 注释行\ngood.example\nregexp:[broken\n"), 0o600); err != nil {
		t.Fatalf("write direct file: %v", err)
	}

	r, err := New(Config{ProxyRule: ProxyRuleAuto, IPV6Rule: IPV6RuleAuto, DirectFile: directFile})
	if err != nil {
		t.Fatalf("New() with a bad rule line should stay non-fatal: %v", err)
	}
	if r.CustomFileError() == nil {
		t.Fatal("expected the unparsable regexp to be reported")
	}
	// 好的规则仍然生效。
	if !r.IsCustomDirectDomain("good.example") {
		t.Error("valid rules should still be loaded next to the broken one")
	}
}

// TestRouter_CustomFileSkipsCommentLines 固定客户端规则文件的注释契约：'#' 开头的整行被
// 跳过——既不是行级错误（不会出现在启动告警里），也不会变成规则。
func TestRouter_CustomFileSkipsCommentLines(t *testing.T) {
	dir := t.TempDir()
	directFile := filepath.Join(dir, "direct.txt")
	proxyFile := filepath.Join(dir, "proxy.txt")
	if err := os.WriteFile(directFile, []byte("# 直连\n\n   # commented-off.example\ndirect.example\n"), 0o600); err != nil {
		t.Fatalf("write direct file: %v", err)
	}
	if err := os.WriteFile(proxyFile, []byte("# 强制代理\n   # forced-off.example\nproxy.example\n"), 0o600); err != nil {
		t.Fatalf("write proxy file: %v", err)
	}

	r, err := New(Config{ProxyRule: ProxyRuleAuto, IPV6Rule: IPV6RuleAuto, DirectFile: directFile, ProxyFile: proxyFile})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	if r.CustomFileError() != nil {
		t.Fatalf("comment lines must not be reported as rule errors: %v", r.CustomFileError())
	}

	if !r.IsCustomDirectDomain("direct.example") {
		t.Error("the rule next to the comments should be loaded")
	}
	if !r.IsCustomProxyDomain("proxy.example") {
		t.Error("the proxy rule next to the comments should be loaded")
	}
	for _, domain := range []string{"commented-off.example", "forced-off.example"} {
		if r.IsCustomDirectDomain(domain) || r.IsCustomProxyDomain(domain) {
			t.Errorf("commented-out domain %q must not become a rule", domain)
		}
	}
	if got := r.MatchHostRule("direct.example"); got != HostRuleDirect {
		t.Errorf("MatchHostRule(direct.example) = %d, want HostRuleDirect", got)
	}
	if got := r.MatchHostRule("proxy.example"); got != HostRuleProxy {
		t.Errorf("MatchHostRule(proxy.example) = %d, want HostRuleProxy", got)
	}
}

// TestRouter_MatchHostRuleIsCaseInsensitive 固定路由匹配与 DNS 缓存一致的大小写
// 语义：同一个域名按不同大小写必须得到同一个路由结论。
func TestRouter_MatchHostRuleIsCaseInsensitive(t *testing.T) {
	r := newRouterWithSets(t, []string{"Example.COM"}, nil)

	for _, host := range []string{"example.com", "EXAMPLE.COM", "WWW.Example.Com", "example.com:443", "example.com."} {
		if got := r.MatchHostRule(host); got != HostRuleDirect {
			t.Errorf("MatchHostRule(%q) = %d, want HostRuleDirect", host, got)
		}
	}
}
