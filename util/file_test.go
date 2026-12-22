package util

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFileExists(t *testing.T) {
	e, err := FileExists("./file.go")
	require.NoError(t, err)
	assert.True(t, e)
}

func TestCurrentDir(t *testing.T) {
	d := CurrentDir()
	assert.NotEmpty(t, d)
}

func TestWriteToTemp(t *testing.T) {
	filePath, err := WriteToTemp("test.dat", []byte("Hello world!"))
	require.NoError(t, err)

	e, err := FileExists(filePath)
	require.NoError(t, err)
	assert.True(t, e)
}

func TestReadFileLinesMissingFile(t *testing.T) {
	// 缺失的文件必须作为错误上报，而不是被静默当作空行列表处理
	// （配置错误的规则文件路径不能被调用方忽视）。rule.ParseFile 直接依赖
	// 这条语义把"路径写错"升级为启动错误。
	_, err := ReadFileLines("definitely-not-exists.txt")
	require.Error(t, err)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestResolvePath(t *testing.T) {
	// 空字符串原样返回。
	assert.Empty(t, ResolvePath(""))

	// 绝对路径原样返回。
	abs, err := filepath.Abs("direct.txt")
	require.NoError(t, err)
	assert.True(t, filepath.IsAbs(abs))
	assert.Equal(t, abs, ResolvePath(abs))

	// 存在于当前工作目录中的相对路径保持原样。
	relExisting := "file.go"
	e, err := FileExists(relExisting)
	require.NoError(t, err)
	assert.True(t, e)
	assert.Equal(t, relExisting, ResolvePath(relExisting))

	// 当前工作目录中不存在的相对路径回退到可执行文件所在目录。
	relMissing := "direct.txt"
	want := filepath.Join(CurrentDir(), relMissing)
	assert.Equal(t, want, ResolvePath(relMissing))
}

func TestResolvePathInExeDir(t *testing.T) {
	// 空字符串与绝对路径原样返回。
	assert.Empty(t, ResolvePathInExeDir(""))
	abs, err := filepath.Abs("direct.txt")
	require.NoError(t, err)
	assert.Equal(t, abs, ResolvePathInExeDir(abs))

	// 与 ResolvePath 不同：当前工作目录存在同名文件时也按可执行文件目录解析。
	existing := "file.go"
	e, err := FileExists(existing)
	require.NoError(t, err)
	assert.True(t, e)
	assert.Equal(t, filepath.Join(CurrentDir(), existing), ResolvePathInExeDir(existing))
}
