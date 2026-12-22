package config

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestExampleConfigUsesHost 固定 -show-config-example 的完整模式示例输出
// 新键 host；旧键 address 不应再出现在示例里。
func TestExampleConfigUsesHost(t *testing.T) {
	t.Parallel()

	b, err := json.Marshal(ExampleConfig())
	require.NoError(t, err, "marshal example config")
	out := string(b)
	assert.Contains(t, out, `"host"`, "full config example should contain host: %s", out)
	assert.NotContains(t, out, `"address"`, "full config example must not contain address: %s", out)
}

// TestExampleConfigRoundTrips 固定示例本身能被正式解析路径接受，字段漂移会让这里失败；
// 与 server 侧“示例本身已归一化”的测试对称。
func TestExampleConfigRoundTrips(t *testing.T) {
	t.Parallel()

	example := ExampleConfig()
	b, err := json.Marshal(example)
	require.NoError(t, err, "marshal example config")
	cfg, err := ParseConfigJSON(string(b))
	require.NoError(t, err, "example config must parse")
	{
		got, want := cfg.DefaultServerAddr(), example.DefaultServerAddr()
		assert.Equal(t, want, got, "default server = %q, want %q", got, want)
	}
	{
		got, want := cfg.Local.HTTPPort, example.Local.HTTPPort
		assert.Equal(t, want, got, "http port = %d, want %d", got, want)
	}

	// 示例故意不填口令：照抄公开示例等于把部署口令公开，而口令是客户端与服务端
	// 唯一的共享凭据，只能由用户自己生成后两边都填。
	assert.Empty(t, example.Servers[0].Password, "full example must not carry a password, got %q", example.Servers[0].Password)
	simple := ExampleSimpleConfig()
	assert.Empty(t, simple.Password, "simple example must not carry a password, got %q", simple.Password)
	{
		_, err := BuildSimpleConfig(&simple)
		require.Error(t, err, "simple example must not build before the password is filled in")
	}
}
