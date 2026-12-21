package browser

import (
	"runtime"

	utls "github.com/refraction-networking/utls"
)

// ChromeUserAgent 返回与 uTLS Chrome 指纹同版本的桌面/移动浏览器标识。
// h2 与 h3 必须共用这一处，避免同一台机器两条路径自报不同平台。
func ChromeUserAgent() string { return ChromeUserAgentFor(runtime.GOOS) }

func ChromeUserAgentFor(goos string) string {
	ver := utls.HelloChrome_Auto.Version
	switch goos {
	case "windows":
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + ver + ".0.0.0 Safari/537.36"
	case "darwin":
		return "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + ver + ".0.0.0 Safari/537.36"
	case "android":
		return "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + ver + ".0.0.0 Mobile Safari/537.36"
	default:
		return "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + ver + ".0.0.0 Safari/537.36"
	}
}
