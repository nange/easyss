package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nange/easyss/v3/config"
	"github.com/nange/easyss/v3/log"
	"github.com/nange/easyss/v3/shaper"
	"github.com/nange/easyss/v3/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testDefaultConfig 构造一份已归一化的默认配置。生产加载路径不经过它：
// 完整模式走 LoadConfig/ParseConfigJSON，简化模式走 BuildSimpleConfig。
func testDefaultConfig() *ClientConfig {
	cfg := &ClientConfig{
		ConfigVersion: 3,
		Local:         LocalConfig{SocksPort: config.DefaultSocksPort},
	}
	applyDefaults(cfg)
	return cfg
}

func TestApplyDefaultsLocalPorts(t *testing.T) {
	cfg := testDefaultConfig()
	assert.Equal(t, 3, cfg.ConfigVersion, "ConfigVersion = %d, want 3", cfg.ConfigVersion)
	assert.Equal(t, 4080, cfg.Local.SocksPort, "SocksPort = %d, want 4080", cfg.Local.SocksPort)
	assert.Equal(t, 5080, cfg.Local.HTTPPort, "HTTPPort = %d, want 5080", cfg.Local.HTTPPort)
	assert.Equal(t, config.DefaultTimeout, cfg.Timeout, "Timeout = %d, want %d", cfg.Timeout, config.DefaultTimeout)
	assert.Equal(t, config.DefaultProtocol, cfg.Transport.Protocol, "Protocol = %q, want %q", cfg.Transport.Protocol, config.DefaultProtocol)
	assert.Equal(t, "auto", cfg.Routing.ProxyRule, "ProxyRule = %q, want auto", cfg.Routing.ProxyRule)
	assert.Equal(t, "auto", cfg.Routing.IPV6Rule, "IPV6Rule = %q, want auto", cfg.Routing.IPV6Rule)
}

func TestClone(t *testing.T) {
	cfg := testDefaultConfig()
	cfg.Servers = []*ServerProfile{
		{Host: "example.com", Port: 443, Password: "secret", Default: true},
	}

	clone := cfg.Clone()
	require.NotNil(t, clone, "Clone returned nil")
	assert.NotSame(t, cfg, clone, "Clone returned same pointer")
	assert.Equal(t, cfg.ConfigVersion, clone.ConfigVersion, "ConfigVersion mismatch")
	assert.Equal(t, cfg.Servers[0].Host, clone.Servers[0].Host, "Server host mismatch")

	// 验证深拷贝：修改 clone 不影响原对象
	clone.Servers[0].Port = 8443
	assert.NotEqual(t, 8443, cfg.Servers[0].Port, "Clone did not deep copy servers")

	// json:"-" 字段不在线格式里，但属于快照的一部分：JSON 往返会把它清零。
	cfg.Shaper.IdleTimeout = 500
	cfg.Local.TunConfig = json.RawMessage(`{"device":"utun9"}`)
	clone = cfg.Clone()
	assert.Equal(t, 500, clone.Shaper.IdleTimeout, "Clone lost json:\"-\" field: IdleTimeout = %d, want 500", clone.Shaper.IdleTimeout)
	clone.Local.TunConfig[0] = 'x'
	assert.NotEqual(t, byte('x'), cfg.Local.TunConfig[0], "Clone shares the Local.TunConfig backing array")
}

// TestCloneSharesNoMutableState 先把所有可达的 nil 引用字段填成非 nil，再按类型遍历：
// 新增 slice/map/指针字段却忘了在 Clone 里复制时，这里必然失败。
func TestCloneSharesNoMutableState(t *testing.T) {
	src := testDefaultConfig()
	src.Servers = []*ServerProfile{
		{Host: "example.com", Port: 443, Password: "secret", Default: true},
		{Host: "192.0.2.1", Port: 443},
	}
	src.Local.TunConfig = json.RawMessage(`{"device":"utun9"}`)
	src.Shaper.IdleTimeout = 500

	fillReferences(t, reflect.ValueOf(src).Elem(), map[uintptr]bool{})

	clone := src.Clone()
	assertNoSharedRefs(t, "ClientConfig", reflect.ValueOf(*src), reflect.ValueOf(*clone))
}

// fillReferences 把所有可达的 nil slice/map/pointer 填成非 nil：nil 与 nil 的比较永远
// 通过，不填就等于没测新增字段（它们默认就是 nil）。
func fillReferences(t *testing.T, v reflect.Value, seen map[uintptr]bool) {
	t.Helper()
	switch v.Kind() {
	case reflect.Struct:
		for _, f := range v.Fields() {
			if f.CanSet() {
				fillReferences(t, f, seen)
			}
		}
	case reflect.Array:
		for i := range v.Len() {
			fillReferences(t, v.Index(i), seen)
		}
	case reflect.Slice:
		if v.IsNil() {
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		}
		if p := v.Pointer(); p != 0 {
			if seen[p] {
				return
			}
			seen[p] = true
		}
		for i := range v.Len() {
			fillReferences(t, v.Index(i), seen)
		}
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		if p := v.Pointer(); p != 0 {
			if seen[p] {
				return
			}
			seen[p] = true
		}
		fillReferences(t, v.Elem(), seen)
	case reflect.Map:
		if v.IsNil() {
			v.Set(reflect.MakeMap(v.Type()))
		}
	}
}

// assertNoSharedRefs 报告 clone 与 src 之间仍然共享的可变引用。字符串与函数值按值语义
// 共享，不在此列。
func assertNoSharedRefs(t *testing.T, path string, src, clone reflect.Value) {
	t.Helper()
	require.Equal(t, src.Type(), clone.Type(), "%s: type mismatch: %s vs %s", path, src.Type(), clone.Type())
	switch src.Kind() {
	case reflect.Struct:
		for i := range src.NumField() {
			assertNoSharedRefs(t, path+"."+src.Type().Field(i).Name, src.Field(i), clone.Field(i))
		}
	case reflect.Array:
		for i := range src.Len() {
			assertNoSharedRefs(t, fmt.Sprintf("%s[%d]", path, i), src.Index(i), clone.Index(i))
		}
	case reflect.Slice:
		if src.IsNil() != clone.IsNil() {
			assert.Fail(t, fmt.Sprintf("%s: Clone changed nil-ness", path))
			return
		}
		if src.Len() > 0 && src.Pointer() == clone.Pointer() {
			assert.Fail(t, fmt.Sprintf("%s: Clone shares the backing array", path))
			return
		}
		for i := range src.Len() {
			assertNoSharedRefs(t, fmt.Sprintf("%s[%d]", path, i), src.Index(i), clone.Index(i))
		}
	case reflect.Pointer, reflect.Map:
		if src.IsNil() != clone.IsNil() {
			assert.Fail(t, fmt.Sprintf("%s: Clone changed nil-ness", path))
			return
		}
		if src.IsNil() {
			return
		}
		if src.Pointer() == clone.Pointer() {
			what := "pointer"
			if src.Kind() == reflect.Map {
				what = "map"
			}
			assert.Fail(t, fmt.Sprintf("%s: Clone shares the %s", path, what))
			return
		}
		if src.Kind() == reflect.Pointer {
			assertNoSharedRefs(t, path, src.Elem(), clone.Elem())
		}
	case reflect.Interface:
		if src.IsNil() != clone.IsNil() {
			assert.Fail(t, fmt.Sprintf("%s: Clone changed nil-ness", path))
			return
		}
		if !src.IsNil() {
			assertNoSharedRefs(t, path, src.Elem(), clone.Elem())
		}
	}
}

func TestDefaultServer(t *testing.T) {
	tests := []struct {
		name    string
		servers []*ServerProfile
		want    string // 期望返回的 Host，空表示 nil
	}{
		{
			name:    "空服务器列表",
			servers: nil,
			want:    "",
		},
		{
			name: "有默认标记的服务器",
			servers: []*ServerProfile{
				{Host: "s1.example.com", Default: false},
				{Host: "s2.example.com", Default: true},
				{Host: "s3.example.com", Default: false},
			},
			want: "s2.example.com",
		},
		{
			name: "无默认标记时返回第一个",
			servers: []*ServerProfile{
				{Host: "s1.example.com", Default: false},
				{Host: "s2.example.com", Default: false},
			},
			want: "s1.example.com",
		},
		{
			name: "多个默认标记时返回第一个",
			servers: []*ServerProfile{
				{Host: "s1.example.com", Default: true},
				{Host: "s2.example.com", Default: true},
			},
			want: "s1.example.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &ClientConfig{Servers: tt.servers}
			srv := cfg.DefaultServer()
			if tt.want == "" {
				assert.Nil(t, srv, "got %v, want nil", srv)
			} else {
				require.NotNil(t, srv, "got nil, want non-nil")
				assert.Equal(t, tt.want, srv.Host, "Host = %q, want %q", srv.Host, tt.want)
			}
		})
	}
}

func TestServerURL(t *testing.T) {
	t.Run("有默认服务器", func(t *testing.T) {
		cfg := &ClientConfig{
			Servers: []*ServerProfile{
				{Host: "example.com", Port: 443, Default: true},
			},
		}
		{
			url := cfg.ServerURL()
			assert.Equal(t, "https://example.com:443", url, "ServerURL = %q, want https://example.com:443", url)
		}
	})

	t.Run("IPv6 字面量自动加方括号", func(t *testing.T) {
		cfg := &ClientConfig{
			Servers: []*ServerProfile{
				{Host: "2001:db8::1", Port: 443, Default: true},
			},
		}
		{
			url := cfg.ServerURL()
			assert.Equal(t, "https://[2001:db8::1]:443", url, "ServerURL = %q, want bracketed IPv6", url)
		}
	})

	t.Run("无服务器", func(t *testing.T) {
		cfg := &ClientConfig{}
		{
			url := cfg.ServerURL()
			assert.Empty(t, url, "ServerURL = %q, want empty", url)
		}
	})
}

func TestTimeoutDuration(t *testing.T) {
	t.Run("正值", func(t *testing.T) {
		cfg := &ClientConfig{Timeout: 60}
		{
			d := cfg.TimeoutDuration()
			assert.Equal(t, 60*time.Second, d, "TimeoutDuration = %v, want 60s", d)
		}
	})

	t.Run("零值使用默认", func(t *testing.T) {
		cfg := &ClientConfig{Timeout: 0}
		{
			d := cfg.TimeoutDuration()
			assert.Equal(t, time.Duration(config.DefaultTimeout)*time.Second, d, "TimeoutDuration = %v, want %ds", d, config.DefaultTimeout)
		}
	})

	t.Run("负值使用默认", func(t *testing.T) {
		cfg := &ClientConfig{Timeout: -1}
		{
			d := cfg.TimeoutDuration()
			assert.Equal(t, time.Duration(config.DefaultTimeout)*time.Second, d, "TimeoutDuration = %v, want %ds", d, config.DefaultTimeout)
		}
	})

	t.Run("低于下限钳制", func(t *testing.T) {
		cfg := &ClientConfig{Timeout: 1}
		{
			d := cfg.TimeoutDuration()
			assert.Equal(t, time.Duration(config.MinTimeout)*time.Second, d, "TimeoutDuration = %v, want %ds", d, config.MinTimeout)
		}
	})

	t.Run("高于上限钳制", func(t *testing.T) {
		cfg := &ClientConfig{Timeout: 3600}
		{
			d := cfg.TimeoutDuration()
			assert.Equal(t, time.Duration(config.MaxTimeout)*time.Second, d, "TimeoutDuration = %v, want %ds", d, config.MaxTimeout)
		}
	})
}

// TestConnLifetimeDuration 固定连接轮换生命周期的派生：它不再可配置，
// 完全跟随基础超时（12 倍 timeout）。
func TestConnLifetimeDuration(t *testing.T) {
	t.Run("默认基础超时", func(t *testing.T) {
		cfg := &ClientConfig{Timeout: 30}
		{
			d := cfg.ConnLifetimeDuration()
			assert.Equal(t, 6*time.Minute, d, "ConnLifetimeDuration = %v, want 6m", d)
		}
	})

	t.Run("随 timeout 缩放", func(t *testing.T) {
		cfg := &ClientConfig{Timeout: 60}
		{
			d := cfg.ConnLifetimeDuration()
			assert.Equal(t, 12*time.Minute, d, "ConnLifetimeDuration = %v, want 12m", d)
		}
	})

	t.Run("timeout 非法时用默认基础超时", func(t *testing.T) {
		want := config.ConnLifetime(time.Duration(config.DefaultTimeout) * time.Second)
		for _, timeout := range []int{0, -1} {
			cfg := &ClientConfig{Timeout: timeout}
			{
				d := cfg.ConnLifetimeDuration()
				assert.Equal(t, want, d, "ConnLifetimeDuration(timeout=%d) = %v, want %v", timeout, d, want)
			}
		}
	})

	t.Run("h3 寿命为 h2 的 2 倍", func(t *testing.T) {
		cfg := &ClientConfig{Timeout: 30}
		assert.Equal(t, 12*time.Minute, cfg.HTTP3ConnLifetimeDuration(), "HTTP3ConnLifetimeDuration = %v, want 12m", cfg.HTTP3ConnLifetimeDuration())
		assert.Equal(t, 2*cfg.ConnLifetimeDuration(), cfg.HTTP3ConnLifetimeDuration(), "h3 lifetime must be twice h2")
	})
}

func TestSetDefaultServerIndex(t *testing.T) {
	cfg := &ClientConfig{
		Servers: []*ServerProfile{
			{Host: "s1.example.com"},
			{Host: "s2.example.com"},
			{Host: "s3.example.com"},
		},
	}

	cfg.SetDefaultServerIndex(1)
	assert.True(t, cfg.Servers[1].Default, "server 1 should be default")
	assert.False(t, cfg.Servers[0].Default || cfg.Servers[2].Default, "only server 1 should be default")

	// 切换到另一个索引
	cfg.SetDefaultServerIndex(2)
	assert.True(t, cfg.Servers[2].Default, "server 2 should be default")
	assert.False(t, cfg.Servers[1].Default, "server 1 should no longer be default")
}

func TestServerListNames(t *testing.T) {
	cfg := &ClientConfig{
		Servers: []*ServerProfile{
			{Host: "s1.example.com", Port: 443, Name: "香港节点"},
			{Host: "s2.example.com", Port: 8443},
			{Host: "s3.example.com", Port: 443, Name: "  "},
			{Host: "2001:db8::1", Port: 443, Name: "  IPv6 节点  "},
		},
	}
	want := []string{"香港节点", "s2.example.com:8443", "s3.example.com:443", "IPv6 节点"}
	names := cfg.ServerListNames()
	require.Len(t, names, len(want), "len = %d, want %d: %v", len(names), len(want), names)
	for i := range want {
		assert.Equal(t, want[i], names[i], "names[%d] = %q, want %q", i, names[i], want[i])
	}
}

// name 是纯展示字段：JSON 解析不能丢，也不能改变默认服务器地址。
func TestServerListNamesFromJSON(t *testing.T) {
	cfg, err := ParseConfigJSON(`{"version":3,"servers":[{"host":"example.com","name":"香港节点","default":true}]}`)
	require.NoError(t, err)
	{
		names := cfg.ServerListNames()
		assert.False(t, len(names) != 1 || names[0] != "香港节点", "names = %v, want [香港节点]", names)
	}
	{
		addr := cfg.DefaultServerAddr()
		assert.Equal(t, "example.com:443", addr, "default server = %q, want example.com:443", addr)
	}
}

func TestServerListAddrs(t *testing.T) {
	t.Run("多服务器", func(t *testing.T) {
		cfg := &ClientConfig{
			Servers: []*ServerProfile{
				{Host: "s1.example.com", Port: 443},
				{Host: "s2.example.com", Port: 8443},
			},
		}
		addrs := cfg.ServerListAddrs()
		require.Len(t, addrs, 2, "len = %d, want 2", len(addrs))
		assert.Equal(t, "s1.example.com:443", addrs[0], "addrs[0] = %q", addrs[0])
		assert.Equal(t, "s2.example.com:8443", addrs[1], "addrs[1] = %q", addrs[1])
	})

	t.Run("IPv6 字面量自动加方括号", func(t *testing.T) {
		cfg := &ClientConfig{
			Servers: []*ServerProfile{{Host: "2001:db8::1", Port: 443}},
		}
		addrs := cfg.ServerListAddrs()
		assert.False(t, len(addrs) != 1 || addrs[0] != "[2001:db8::1]:443", "addrs = %v", addrs)
	})

	t.Run("空列表", func(t *testing.T) {
		cfg := &ClientConfig{}
		addrs := cfg.ServerListAddrs()
		assert.Empty(t, addrs, "len = %d, want 0", len(addrs))
	})
}

func TestDefaultServerAddr(t *testing.T) {
	t.Run("有默认服务器", func(t *testing.T) {
		cfg := &ClientConfig{
			Servers: []*ServerProfile{
				{Host: "example.com", Port: 443, Default: true},
			},
		}
		{
			addr := cfg.DefaultServerAddr()
			assert.Equal(t, "example.com:443", addr, "DefaultServerAddr = %q", addr)
		}
	})

	t.Run("IPv6 字面量自动加方括号", func(t *testing.T) {
		cfg := &ClientConfig{
			Servers: []*ServerProfile{
				{Host: "2001:db8::1", Port: 443, Default: true},
			},
		}
		{
			addr := cfg.DefaultServerAddr()
			assert.Equal(t, "[2001:db8::1]:443", addr, "DefaultServerAddr = %q, want bracketed IPv6", addr)
		}
	})

	t.Run("无服务器", func(t *testing.T) {
		cfg := &ClientConfig{}
		{
			addr := cfg.DefaultServerAddr()
			assert.Empty(t, addr, "DefaultServerAddr = %q, want empty", addr)
		}
	})
}

func TestDefaultServerIndex(t *testing.T) {
	t.Run("有默认标记", func(t *testing.T) {
		cfg := &ClientConfig{
			Servers: []*ServerProfile{
				{Host: "s1.example.com"},
				{Host: "s2.example.com", Default: true},
			},
		}
		{
			idx := cfg.DefaultServerIndex()
			assert.Equal(t, 1, idx, "DefaultServerIndex = %d, want 1", idx)
		}
	})

	t.Run("无默认标记返回0", func(t *testing.T) {
		cfg := &ClientConfig{
			Servers: []*ServerProfile{
				{Host: "s1.example.com"},
				{Host: "s2.example.com"},
			},
		}
		{
			idx := cfg.DefaultServerIndex()
			assert.Equal(t, 0, idx, "DefaultServerIndex = %d, want 0", idx)
		}
	})

	t.Run("空列表返回0", func(t *testing.T) {
		cfg := &ClientConfig{}
		{
			idx := cfg.DefaultServerIndex()
			assert.Equal(t, 0, idx, "DefaultServerIndex = %d, want 0", idx)
		}
	})
}

func TestBuildSimpleConfig(t *testing.T) {
	t.Run("完整简化配置构建", func(t *testing.T) {
		v2 := config.SimpleConfig{
			Server:           "example.com",
			ServerPort:       443,
			Password:         "secret",
			Method:           "aes-256-gcm",
			SN:               "sni.example.com",
			LocalPort:        1080,
			HTTPPort:         2080,
			BindAll:          true,
			AuthUsername:     "user",
			AuthPassword:     "pass",
			DisableSysProxy:  true,
			EnableForwardDNS: true,
			ProxyRule:        "proxy",
			IPV6Rule:         "enable",
			DirectFile:       "/etc/direct.txt",
			ProxyFile:        "/etc/proxy.txt",
			Timeout:          60,
			LogLevel:         "debug",
			LogFilePath:      "/var/log/easyss.log",
			OutboundProto:    "h2",
		}

		v3, err := BuildSimpleConfig(&v2)
		require.NoError(t, err, "unexpected error")

		assert.Equal(t, 3, v3.ConfigVersion, "ConfigVersion = %d", v3.ConfigVersion)
		assert.Equal(t, "example.com", v3.Servers[0].Host, "Host = %q", v3.Servers[0].Host)
		assert.Equal(t, 443, v3.Servers[0].Port, "Port = %d", v3.Servers[0].Port)
		assert.Equal(t, "sni.example.com", v3.Servers[0].SNI, "SNI = %q", v3.Servers[0].SNI)
		assert.Equal(t, 1080, v3.Local.SocksPort, "SocksPort = %d", v3.Local.SocksPort)
		assert.True(t, v3.Local.BindAll, "BindAll should be true")
		assert.False(t, v3.AuthUsername != "user" || v3.AuthPassword != "pass", "auth = %q/%q, want user/pass", v3.AuthUsername, v3.AuthPassword)
		assert.Equal(t, "h2", v3.Transport.Protocol, "Protocol = %q", v3.Transport.Protocol)
		assert.Equal(t, "proxy", v3.Routing.ProxyRule, "ProxyRule = %q", v3.Routing.ProxyRule)
		assert.Equal(t, "enable", v3.Routing.IPV6Rule, "IPV6Rule = %q", v3.Routing.IPV6Rule)
		assert.Equal(t, 60, v3.Timeout, "Timeout = %d", v3.Timeout)
		assert.Equal(t, "debug", v3.Log.Level, "LogLevel = %q", v3.Log.Level)
	})

	t.Run("简化配置默认值填充", func(t *testing.T) {
		v2 := config.SimpleConfig{
			Server:   "example.com",
			Password: "secret",
		}

		v3, err := BuildSimpleConfig(&v2)
		require.NoError(t, err, "unexpected error")

		assert.Equal(t, 443, v3.Servers[0].Port, "Port = %d, want 443", v3.Servers[0].Port)
		assert.Equal(t, "aes-256-gcm", v3.Servers[0].Method, "Method = %q, want aes-256-gcm", v3.Servers[0].Method)
		assert.Equal(t, 30, v3.Timeout, "Timeout = %d, want 30", v3.Timeout)
		assert.Equal(t, "info", v3.Log.Level, "LogLevel = %q, want info", v3.Log.Level)
		assert.Equal(t, "auto", v3.Routing.ProxyRule, "ProxyRule = %q, want auto", v3.Routing.ProxyRule)
	})

	t.Run("简化配置 HTTPPort 自动计算", func(t *testing.T) {
		v2 := config.SimpleConfig{
			Server:    "example.com",
			Password:  "secret",
			LocalPort: 1080,
			// HTTPPort 未设置
		}

		v3, err := BuildSimpleConfig(&v2)
		require.NoError(t, err, "unexpected error")

		assert.Equal(t, 2080, v3.Local.HTTPPort, "HTTPPort = %d, want 2080 (SocksPort + 1000)", v3.Local.HTTPPort)
	})

	t.Run("简化配置 OutboundProto 校验", func(t *testing.T) {
		v2 := config.SimpleConfig{
			Server:        "example.com",
			Password:      "secret",
			OutboundProto: "invalid",
		}

		_, err := BuildSimpleConfig(&v2)
		require.Error(t, err, "expected error for invalid outbound_proto")
	})

	t.Run("简化配置 tun_config 校验", func(t *testing.T) {
		valid := config.SimpleConfig{Server: "example.com", Password: "secret", TunConfig: `{"device":"utun9"}`}
		v3, err := BuildSimpleConfig(&valid)
		require.NoError(t, err, "unexpected error")
		assert.JSONEq(t, `{"device":"utun9"}`, string(v3.Local.TunConfig), "TunConfig = %q", v3.Local.TunConfig)

		// 拼写错误、非对象与类型不匹配都必须在加载期失败：消费点只读 device，其余形状
		// 会静默退回默认设备名。
		for _, raw := range []string{`{invalid`, `{"devce":"utun9"}`, `[1,2]`, `"utun9"`, `{"device":123}`} {
			invalid := config.SimpleConfig{Server: "example.com", Password: "secret", TunConfig: raw}
			{
				_, err := BuildSimpleConfig(&invalid)
				require.Error(t, err, "expected error for tun_config %s", raw)
			}
		}
	})
}

// TestParseConfigJSONValidatesTunConfig 固定完整模式也走同一个形状校验：那里的
// tun_config 是 RawMessage，形状不对不会在 Unmarshal 阶段暴露。
func TestParseConfigJSONValidatesTunConfig(t *testing.T) {
	const tmpl = `{"version":3,"servers":[{"host":"example.com"}],"local":{"tun_config":%s}}`

	cfg, err := ParseConfigJSON(fmt.Sprintf(tmpl, `{"device":"utun9"}`))
	require.NoError(t, err, "unexpected error")
	assert.JSONEq(t, `{"device":"utun9"}`, string(cfg.Local.TunConfig), "TunConfig = %q", cfg.Local.TunConfig)

	for _, raw := range []string{`"utun9"`, `[1,2]`, `{"devce":"utun9"}`} {
		{
			_, err := ParseConfigJSON(fmt.Sprintf(tmpl, raw))
			require.Error(t, err, "expected error for tun_config %s", raw)
		}
	}
}

// TestParseTunConfig 固定唯一解析入口的契约：只接受消费点认识的形状。
func TestParseTunConfig(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{"空", "", "", false},
		{"空对象", `{}`, "", false},
		{"合法", `{"device":"utun9"}`, "utun9", false},
		{"null", `null`, "", false},
		{"未知键", `{"devce":"utun9"}`, "", true},
		{"非对象", `[1,2]`, "", true},
		{"字符串", `"utun9"`, "", true},
		{"类型不匹配", `{"device":123}`, "", true},
		{"尾随数据", `{"device":"utun9"} {}`, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseTunConfig(json.RawMessage(tc.raw))
			require.Equal(t, tc.wantErr, (err != nil), "ParseTunConfig(%q) err = %v, wantErr %v", tc.raw, err, tc.wantErr)
			assert.Equal(t, tc.want, got.Device, "Device = %q, want %q", got.Device, tc.want)
		})
	}
}

// TestSimpleOverridesUseHost 固定简化模式覆盖写入的是 Host（而不是旧的
// Address 字段），与 BuildSimpleConfig 的构建路径保持一致。
func TestSimpleOverridesUseHost(t *testing.T) {
	cfg := &ClientConfig{
		Servers: []*ServerProfile{{Host: "old.example", Port: 443}},
	}
	{
		err := ApplySimpleOverrides(cfg, &config.SimpleConfig{Server: "new.example", ServerPort: 8443})
		require.NoError(t, err)
	}
	assert.Equal(t, "new.example", cfg.Servers[0].Host, "Host = %q, want new.example", cfg.Servers[0].Host)
	assert.Equal(t, 8443, cfg.Servers[0].Port, "Port = %d, want 8443", cfg.Servers[0].Port)
}

// TestApplySimpleOverridesAuth 固定简化模式也能覆盖本地代理鉴权，且未给出的字段
// 保持原值：命令行只传密码时不能把用户名清掉。
func TestApplySimpleOverridesAuth(t *testing.T) {
	cfg := &ClientConfig{
		Servers:      []*ServerProfile{{Host: "old.example", Port: 443}},
		AuthUsername: "keep",
		AuthPassword: "oldpass",
	}
	{
		err := ApplySimpleOverrides(cfg, &config.SimpleConfig{AuthPassword: "newpass"})
		require.NoError(t, err)
	}
	assert.Equal(t, "newpass", cfg.AuthPassword, "AuthPassword = %q, want newpass", cfg.AuthPassword)
	assert.Equal(t, "keep", cfg.AuthUsername, "AuthUsername = %q, want keep", cfg.AuthUsername)
}

// TestApplySimpleOverridesRejectsHostWithPort 固定命令行覆盖也要过与文件加载
// 相同的 host 校验：-s 里带端口不能留到拨号时才以 "too many colons" 暴露。
func TestApplySimpleOverridesRejectsHostWithPort(t *testing.T) {
	cfg := &ClientConfig{Servers: []*ServerProfile{{Host: "old.example", Port: 443}}}
	err := ApplySimpleOverrides(cfg, &config.SimpleConfig{Server: "new.example:443"})
	require.Error(t, err, "expected error for host with port")
	assert.Contains(t, err.Error(), "must not include a port", "error = %v, want port hint", err)
}

// TestApplySimpleOverridesRejectsInvalidTunConfig 与 tun_config 的加载路径同一条判据：
// 非法形状会在消费点静默失效，必须在覆盖阶段就报错。
func TestApplySimpleOverridesRejectsInvalidTunConfig(t *testing.T) {
	for _, raw := range []string{`{invalid`, `{"devce":"utun9"}`} {
		cfg := &ClientConfig{Servers: []*ServerProfile{{Host: "old.example", Port: 443}}}
		err := ApplySimpleOverrides(cfg, &config.SimpleConfig{TunConfig: raw})
		require.Error(t, err, "expected error for tun_config %s", raw)
		assert.Contains(t, err.Error(), "tun_config", "error = %v, want tun_config hint", err)
	}
}

// TestValidateServers 固定 host 的基本契约：必填、允许 IPv6 字面量，但不得把
// 端口写进 host（否则 ServerURL 会拼出 https://host:port:port）。
func TestValidateServers(t *testing.T) {
	cases := []struct {
		name    string
		host    string
		wantErr bool
	}{
		{"域名", "example.com", false},
		{"IPv4", "1.2.3.4", false},
		{"IPv6 字面量", "2001:db8::1", false},
		{"域名带端口", "example.com:443", true},
		{"IPv4 带端口", "1.2.3.4:443", true},
		{"IPv6 带端口", "[2001:db8::1]:443", true},
		{"空 host", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &ClientConfig{Servers: []*ServerProfile{{Host: tc.host}}}
			err := cfg.validateServers()
			assert.False(t, tc.wantErr && err == nil, "expected error for host %q", tc.host)
			assert.False(t, !tc.wantErr && err != nil, "host %q: unexpected error: %v", tc.host, err)
		})
	}

	{
		err := (&ClientConfig{Servers: []*ServerProfile{nil}}).validateServers()
		require.Error(t, err, "expected error for nil server entry")
	}
}

// TestBuildSimpleConfigRejectsHostWithPort 固定简化模式也不会把 host:port 当成
// 合法主机名，避免迁移时在运行期才拼出错误地址。
func TestBuildSimpleConfigRejectsHostWithPort(t *testing.T) {
	{
		_, err := BuildSimpleConfig(&config.SimpleConfig{Server: "example.com:443", Password: "secret"})
		require.Error(t, err, "expected error for host with port")
	}
}

func TestOutboundProtoToProtocol(t *testing.T) {
	tests := []struct {
		proto   string
		want    string
		wantErr bool
	}{
		{"", config.ProtocolAuto, false},
		{"native", config.ProtocolAuto, false},
		{"auto", config.ProtocolAuto, false},
		{"h2", config.ProtocolH2, false},
		{"h3", config.ProtocolH3, false},
		{"quic", config.ProtocolH3, false},
		{"invalid", "", true},
		{"H2", "", true}, // 大小写敏感
	}

	for _, tt := range tests {
		t.Run(tt.proto, func(t *testing.T) {
			got, err := OutboundProtoToProtocol(tt.proto)
			if tt.wantErr {
				require.Error(t, err, "expected error, got nil")
			} else {
				require.NoError(t, err, "unexpected error")
				assert.Equal(t, tt.want, got, "got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLoadConfig(t *testing.T) {
	t.Run("加载 v3 配置", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")

		v3JSON := `{
			"version": 3,
			"servers": [{"host": "example.com", "port": 443, "password": "secret", "default": true}],
			"local": {"socks_port": 1080},
			"routing": {"proxy_rule": "proxy"},
			"transport": {},
			"shaper": {},
			"log": {"level": "debug"},
			"timeout": 60
		}`
		{
			err := os.WriteFile(path, []byte(v3JSON), 0644)
			require.NoError(t, err)
		}

		cfg, err := LoadConfig(path)
		require.NoError(t, err, "unexpected error")
		assert.Equal(t, "example.com", cfg.Servers[0].Host, "Host = %q", cfg.Servers[0].Host)
		assert.Equal(t, "proxy", cfg.Routing.ProxyRule, "ProxyRule = %q", cfg.Routing.ProxyRule)
		assert.Equal(t, "debug", cfg.Log.Level, "LogLevel = %q", cfg.Log.Level)
	})

	t.Run("旧 address 兼容", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		body := `{
			"version": 3,
			"servers": [{"address": "example.com", "port": 8443, "password": "secret"}]
		}`
		{
			err := os.WriteFile(path, []byte(body), 0644)
			require.NoError(t, err)
		}
		cfg, err := LoadConfig(path)
		require.NoError(t, err, "unexpected error")
		assert.Equal(t, "example.com", cfg.Servers[0].Host, "Host = %q", cfg.Servers[0].Host)
		assert.Equal(t, 8443, cfg.Servers[0].Port, "Port = %d", cfg.Servers[0].Port)
	})

	t.Run("host 与 address 冲突", func(t *testing.T) {
		_, err := ParseConfigJSON(`{"servers":[{"host":"a.example","address":"b.example"}]}`)
		require.Error(t, err, "expected error for host+address")
	})

	t.Run("host 带端口启动失败", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		body := `{"version":3,"servers":[{"host":"example.com:443","port":443,"password":"secret"}]}`
		{
			err := os.WriteFile(path, []byte(body), 0644)
			require.NoError(t, err)
		}
		_, err := LoadConfig(path)
		require.Error(t, err, "expected error for host with port")
	})

	t.Run("host 为空启动失败", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		body := `{"version":3,"servers":[{"port":443,"password":"secret"}]}`
		{
			err := os.WriteFile(path, []byte(body), 0644)
			require.NoError(t, err)
		}
		_, err := LoadConfig(path)
		require.Error(t, err, "expected error for empty host")
	})

	t.Run("序列化只输出 host", func(t *testing.T) {
		cfg := &ClientConfig{
			ConfigVersion: 3,
			Servers:       []*ServerProfile{{Host: "example.com", Port: 443}},
		}
		data, err := json.Marshal(cfg)
		require.NoError(t, err)
		var raw struct {
			Servers []map[string]json.RawMessage `json:"servers"`
		}
		{
			err := json.Unmarshal(data, &raw)
			require.NoError(t, err)
		}
		{
			_, ok := raw.Servers[0]["host"]
			assert.True(t, ok, "serialized config missing host: %s", data)
		}
		{
			_, ok := raw.Servers[0]["address"]
			assert.False(t, ok, "serialized config must not contain address: %s", data)
		}
	})

	// http_port 的推导（socks_port + 1000）在简化模式与完整模式下必须一致：
	// 只在简化模式推导会让完整模式"少一个本地端口"。
	t.Run("http_port 由 socks_port 推导", func(t *testing.T) {
		tests := []struct {
			name      string
			localJSON string
			wantSocks int
			wantHTTP  int
		}{
			{"完整模式未配置 http_port", `{"socks_port": 1080}`, 1080, 2080},
			{"完整模式显式 http_port 优先", `{"socks_port": 1080, "http_port": 3128}`, 1080, 3128},
			{"socks_port 为 0 时不推导", `{"socks_port": 0}`, 0, 0},
			{"未配置 local 时不推导", `{}`, 0, 0},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				dir := t.TempDir()
				path := filepath.Join(dir, "config.json")
				v3JSON := `{
					"version": 3,
					"servers": [{"host": "example.com", "port": 443, "password": "secret"}],
					"local": ` + tt.localJSON + `
				}`
				{
					err := os.WriteFile(path, []byte(v3JSON), 0644)
					require.NoError(t, err)
				}

				cfg, err := LoadConfig(path)
				require.NoError(t, err, "unexpected error")
				assert.Equal(t, tt.wantSocks, cfg.Local.SocksPort, "SocksPort = %d, want %d", cfg.Local.SocksPort, tt.wantSocks)
				assert.Equal(t, tt.wantHTTP, cfg.Local.HTTPPort, "HTTPPort = %d, want %d", cfg.Local.HTTPPort, tt.wantHTTP)
			})
		}
	})

	t.Run("加载 v2 配置自动转换", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")

		v2JSON := `{
			"server": "example.com",
			"server_port": 8443,
			"password": "secret",
			"local_port": 1080,
			"bind_all": true,
			"auth_username": "user",
			"auth_password": "pass",
			"proxy_rule": "auto"
		}`
		{
			err := os.WriteFile(path, []byte(v2JSON), 0644)
			require.NoError(t, err)
		}

		cfg, err := LoadConfig(path)
		require.NoError(t, err, "unexpected error")
		assert.Equal(t, 3, cfg.ConfigVersion, "ConfigVersion = %d, want 3", cfg.ConfigVersion)
		assert.Equal(t, "example.com", cfg.Servers[0].Host, "Host = %q", cfg.Servers[0].Host)
		assert.Equal(t, 8443, cfg.Servers[0].Port, "Port = %d", cfg.Servers[0].Port)
		assert.False(t, cfg.AuthUsername != "user" || cfg.AuthPassword != "pass", "auth = %q/%q, want user/pass", cfg.AuthUsername, cfg.AuthPassword)
	})

	t.Run("加载无效 JSON", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		{
			err := os.WriteFile(path, []byte("not json"), 0644)
			require.NoError(t, err)
		}

		_, err := LoadConfig(path)
		require.Error(t, err, "expected error for invalid JSON")
	})

	t.Run("文件不存在", func(t *testing.T) {
		_, err := LoadConfig("/nonexistent/config.json")
		require.Error(t, err, "expected error for missing file")
	})
}

func TestApplyDefaults(t *testing.T) {
	t.Run("填充所有默认值", func(t *testing.T) {
		cfg := &ClientConfig{
			Servers: []*ServerProfile{
				{Host: "example.com"},
				{Host: "example2.com"},
			},
		}
		applyDefaults(cfg)

		assert.Equal(t, config.DefaultTimeout, cfg.Timeout, "Timeout = %d", cfg.Timeout)
		assert.Equal(t, config.DefaultProtocol, cfg.Transport.Protocol, "Protocol = %q", cfg.Transport.Protocol)
		assert.Equal(t, config.DefaultConnCountMax, cfg.Transport.ConnCountMax, "ConnCountMax = %d", cfg.Transport.ConnCountMax)
		assert.Equal(t, config.DefaultStreamThreshold, cfg.Transport.StreamThreshold, "StreamThreshold = %d", cfg.Transport.StreamThreshold)
		assert.Equal(t, int64(config.DefaultConnMaxBytes), cfg.Transport.ConnMaxBytes, "ConnMaxBytes = %d", cfg.Transport.ConnMaxBytes)
		// 此处保持 shaper 取值原样：其默认值与边界由 shaper.Config.Normalize
		// 负责（在 shaper/shaper_test.go 中固定）。
		assert.Equal(t, 0, cfg.Shaper.BatchWindowMS, "BatchWindowMS = %d, want 0 (normalized at the shaper)", cfg.Shaper.BatchWindowMS)
		assert.Equal(t, "auto", cfg.Routing.ProxyRule, "ProxyRule = %q", cfg.Routing.ProxyRule)
		assert.Equal(t, "auto", cfg.Routing.IPV6Rule, "IPV6Rule = %q", cfg.Routing.IPV6Rule)
		assert.Equal(t, "info", cfg.Log.Level, "LogLevel = %q", cfg.Log.Level)
		for _, srv := range cfg.Servers {
			assert.Equal(t, 443, srv.Port, "Port = %d", srv.Port)
			assert.Equal(t, "aes-256-gcm", srv.Method, "Method = %q", srv.Method)
		}
	})

	t.Run("Shaper 取值原样保留，归一化在 shaper 层", func(t *testing.T) {
		cfg := &ClientConfig{Shaper: shaper.Config{BatchWindowMS: 100}}
		applyDefaults(cfg)
		assert.Equal(t, 100, cfg.Shaper.BatchWindowMS, "BatchWindowMS = %d, want 100 (untouched)", cfg.Shaper.BatchWindowMS)
	})

	t.Run("已有值不被覆盖", func(t *testing.T) {
		cfg := &ClientConfig{
			Timeout: 45,
			Transport: TransportConfig{
				Protocol: "h3",
			},
			Routing: RoutingConfig{
				ProxyRule: "direct",
				IPV6Rule:  "disable",
			},
			Log: log.Config{Level: "error"},
		}
		applyDefaults(cfg)

		assert.Equal(t, 45, cfg.Timeout, "Timeout = %d, want 45 (not overwritten)", cfg.Timeout)
		assert.Equal(t, "h3", cfg.Transport.Protocol, "Protocol = %q, want h3 (not overwritten)", cfg.Transport.Protocol)
		assert.Equal(t, "direct", cfg.Routing.ProxyRule, "ProxyRule = %q, want direct (not overwritten)", cfg.Routing.ProxyRule)
		assert.Equal(t, "disable", cfg.Routing.IPV6Rule, "IPV6Rule = %q, want disable (not overwritten)", cfg.Routing.IPV6Rule)
		assert.Equal(t, "error", cfg.Log.Level, "LogLevel = %q, want error (not overwritten)", cfg.Log.Level)
	})

	t.Run("钳制退化配置到合法范围", func(t *testing.T) {
		cfg := &ClientConfig{
			Servers: []*ServerProfile{
				{Host: "example.com"},
			},
			Transport: TransportConfig{
				// conn_count_max=1 会让调度器 panic（空的 bulk 池）；
				// 过大的值则绝不能触发巨大的前置分配。
				ConnCountMax:    1,
				StreamThreshold: 1 << 30,
			},
		}
		applyDefaults(cfg)

		assert.Equal(t, config.MinConnCountMax, cfg.Transport.ConnCountMax, "ConnCountMax = %d, want clamped to %d", cfg.Transport.ConnCountMax, config.MinConnCountMax)

		cfg2 := &ClientConfig{
			Servers: []*ServerProfile{
				{Host: "example.com"},
			},
			Transport: TransportConfig{
				ConnCountMax:    1 << 20,
				StreamThreshold: 1 << 20,
			},
		}
		applyDefaults(cfg2)

		assert.Equal(t, config.MaxConnCountMax, cfg2.Transport.ConnCountMax, "ConnCountMax = %d, want clamped to %d", cfg2.Transport.ConnCountMax, config.MaxConnCountMax)
		assert.Equal(t, config.MaxStreamThreshold, cfg2.Transport.StreamThreshold, "StreamThreshold = %d, want clamped to %d", cfg2.Transport.StreamThreshold, config.MaxStreamThreshold)
	})

	t.Run("timeout 越界钳制到合法区间", func(t *testing.T) {
		// timeout 派生出流空闲、UDP 空闲、拨号、DNS 响应与连接轮换，
		// 因此它必须落在 [MinTimeout, MaxTimeout] 内；非正值仍是"取默认值"。
		tests := []struct {
			name string
			in   int
			want int
		}{
			{"低于下限", 1, config.MinTimeout},
			{"上限内保持", 45, 45},
			{"高于上限", 3600, config.MaxTimeout},
			{"未配置", 0, config.DefaultTimeout},
			{"负值", -3, config.DefaultTimeout},
		}
		for _, tt := range tests {
			cfg := &ClientConfig{Timeout: tt.in}
			applyDefaults(cfg)
			assert.Equal(t, tt.want, cfg.Timeout, "%s: Timeout = %d, want %d", tt.name, cfg.Timeout, tt.want)
		}
	})
}

// TestTimeoutClampedOnEveryEntry 覆盖 timeout 的三条入口都做同一套归一化：
// 简化模式构建（含 v2 迁移）、命令行/简单模式覆盖、以及 JSON 加载后的 applyDefaults
// （后者由 TestApplyDefaults 覆盖）。任何一条漏掉钳制，派生超时就会越界。
func TestTimeoutClampedOnEveryEntry(t *testing.T) {
	t.Run("简化模式构建", func(t *testing.T) {
		cfg, err := BuildSimpleConfig(&config.SimpleConfig{Server: "example.com", Password: "secret", Timeout: 600})
		require.NoError(t, err)
		assert.Equal(t, config.MaxTimeout, cfg.Timeout, "Timeout = %d, want clamped to %d", cfg.Timeout, config.MaxTimeout)

		cfg, err = BuildSimpleConfig(&config.SimpleConfig{Server: "example.com", Password: "secret"})
		require.NoError(t, err)
		assert.Equal(t, config.DefaultTimeout, cfg.Timeout, "Timeout = %d, want default %d", cfg.Timeout, config.DefaultTimeout)
	})

	t.Run("简单模式覆盖", func(t *testing.T) {
		cfg := &ClientConfig{Timeout: config.DefaultTimeout}
		{
			err := ApplySimpleOverrides(cfg, &config.SimpleConfig{Timeout: 1})
			require.NoError(t, err)
		}
		assert.Equal(t, config.MinTimeout, cfg.Timeout, "Timeout = %d, want clamped to %d", cfg.Timeout, config.MinTimeout)

		// 未提供覆盖（0）时保持配置中的值，不会被当成"钳制到下限"。
		{
			err := ApplySimpleOverrides(cfg, &config.SimpleConfig{})
			require.NoError(t, err)
		}
		assert.Equal(t, config.MinTimeout, cfg.Timeout, "Timeout = %d, want unchanged %d", cfg.Timeout, config.MinTimeout)
	})
}

func TestResolveFilePaths(t *testing.T) {
	relDirect := "direct.txt"
	relCA := "ca.pem"
	relLog := filepath.Join("logs", "easyss.log")
	abs, err := filepath.Abs("proxy.txt")
	require.NoError(t, err)

	cfg := &ClientConfig{
		Routing: RoutingConfig{
			DirectFile: relDirect,
			ProxyFile:  abs,
		},
		Servers: []*ServerProfile{
			{CAPath: relCA},
			{CAPath: ""},
		},
	}
	cfg.Log.FilePath = relLog

	cfg.ResolveFilePaths()

	{
		want := filepath.Join(util.CurrentDir(), relDirect)
		assert.Equal(t, want, cfg.Routing.DirectFile, "DirectFile = %q, want %q", cfg.Routing.DirectFile, want)
	}
	assert.Equal(t, abs, cfg.Routing.ProxyFile, "ProxyFile = %q, want %q (absolute unchanged)", cfg.Routing.ProxyFile, abs)
	{
		want := filepath.Join(util.CurrentDir(), relCA)
		assert.Equal(t, want, cfg.Servers[0].CAPath, "Servers[0].CAPath = %q, want %q", cfg.Servers[0].CAPath, want)
	}
	assert.Empty(t, cfg.Servers[1].CAPath, "Servers[1].CAPath = %q, want empty (unchanged)", cfg.Servers[1].CAPath)
	{
		want := filepath.Join(util.CurrentDir(), relLog)
		assert.Equal(t, want, cfg.Log.FilePath, "Log.FilePath = %q, want %q", cfg.Log.FilePath, want)
	}
}

// TestTunMTU 固定 TUN MTU 旋钮的取值路径：越界值必须在加载时就钳制、默认值必须
// 来自 config.DefaultTunMTU（而不是散落的字面量），简单模式与命令行覆盖也必须
// 走同一个归一化入口——它同时决定 TUN 设备的真实 MTU 与 tun2socks netstack 的
// MTU，两侧一旦偏离就会静默丢包（见 client/tun.Manager.engineMTU）。
func TestTunMTU(t *testing.T) {
	t.Run("未配置取默认值", func(t *testing.T) {
		cfg := testDefaultConfig()
		{
			got := cfg.TunMTU()
			assert.Equal(t, config.DefaultTunMTU, got, "TunMTU() = %d, want %d", got, config.DefaultTunMTU)
		}
		assert.Equal(t, config.DefaultTunMTU, cfg.Local.TunMTU, "Local.TunMTU = %d, want %d (applyDefaults must write it back)", cfg.Local.TunMTU, config.DefaultTunMTU)
	})

	t.Run("越界值在加载时钳制", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")

		v3JSON := `{
			"version": 3,
			"servers": [{"host": "example.com", "port": 443, "password": "secret", "default": true}],
			"local": {"socks_port": 1080, "tun_mtu": 64000}
		}`
		{
			err := os.WriteFile(path, []byte(v3JSON), 0644)
			require.NoError(t, err)
		}

		cfg, err := LoadConfig(path)
		require.NoError(t, err, "unexpected error")
		assert.Equal(t, config.MaxTunMTU, cfg.Local.TunMTU, "Local.TunMTU = %d, want %d (clamped at load time)", cfg.Local.TunMTU, config.MaxTunMTU)
		{
			got := cfg.TunMTU()
			assert.Equal(t, config.MaxTunMTU, got, "TunMTU() = %d, want %d", got, config.MaxTunMTU)
		}
	})

	t.Run("区间内的值原样保留", func(t *testing.T) {
		cfg := &ClientConfig{Local: LocalConfig{TunMTU: 8500}}
		applyDefaults(cfg)
		{
			got := cfg.TunMTU()
			assert.Equal(t, 8500, got, "TunMTU() = %d, want 8500 (a valid value must survive normalization)", got)
		}
	})

	t.Run("简单模式构建与覆盖", func(t *testing.T) {
		// BuildSimpleConfig 末尾会调用 applyDefaults，因此越界值同样在构建时就
		// 被钳制（与 TestTimeoutClampedOnEveryEntry 对 timeout 的要求一致）。
		built, err := BuildSimpleConfig(&config.SimpleConfig{
			Server: "example.com", Password: "secret", TunMTU: 60000,
		})
		require.NoError(t, err, "unexpected error")
		assert.Equal(t, config.MaxTunMTU, built.Local.TunMTU, "built Local.TunMTU = %d, want %d (clamped)", built.Local.TunMTU, config.MaxTunMTU)

		valid, err := BuildSimpleConfig(&config.SimpleConfig{
			Server: "example.com", Password: "secret", TunMTU: 8500,
		})
		require.NoError(t, err, "unexpected error")
		{
			got := valid.TunMTU()
			assert.Equal(t, 8500, got, "built TunMTU() = %d, want 8500 (a valid value must survive normalization)", got)
		}

		overridden := testDefaultConfig()
		{
			err := ApplySimpleOverrides(overridden, &config.SimpleConfig{TunMTU: 100})
			require.NoError(t, err)
		}
		assert.Equal(t, config.MinTunMTU, overridden.Local.TunMTU, "overridden Local.TunMTU = %d, want %d (clamped)", overridden.Local.TunMTU, config.MinTunMTU)

		// 未提供覆盖值时不得改动已有配置：0 表示"未配置"，而不是"设成默认值"。
		untouched := &ClientConfig{Local: LocalConfig{TunMTU: 8500}}
		{
			err := ApplySimpleOverrides(untouched, &config.SimpleConfig{})
			require.NoError(t, err)
		}
		{
			got := untouched.TunMTU()
			assert.Equal(t, 8500, got, "TunMTU() = %d, want 8500 (an empty override must not reset it)", got)
		}
	})
}
