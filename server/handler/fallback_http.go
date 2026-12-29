package handler

import (
	"bytes"
	"mime"
	"net/http"
	"path"
	"strconv"
	"time"
)

// caddyStaticResource 是一份交给标准库发送的文件型资源。name 只用于 MIME 判定，
// 不参与公开路径、重定向或页面链接。
type caddyStaticResource struct {
	name    string
	body    []byte
	modTime time.Time
}

// serveCaddyStatic 按 Caddy file_server 的顺序设置文件头后交给 http.ServeContent。
// 条件请求、Range 与 multipart 的细节因此与使用同一 Go 版本的 Caddy 保持一致。
func serveCaddyStatic(w http.ResponseWriter, r *http.Request, res caddyStaticResource) {
	w.Header().Add("Vary", "Accept-Encoding")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	modTime := res.modTime
	if !caddyUsefulModTime(modTime) {
		modTime = time.Time{}
	}
	if etag := caddyETag(res.modTime, int64(len(res.body))); etag != "" {
		w.Header().Set("Etag", etag)
	}
	if ct := mime.TypeByExtension(path.Ext(res.name)); ct == "" {
		// Caddy 用显式空值禁止标准库根据内容嗅探 Content-Type。
		w.Header()["Content-Type"] = nil
	} else {
		w.Header().Set("Content-Type", ct)
	}
	http.ServeContent(w, r, res.name, modTime, bytes.NewReader(res.body))
}

func caddyUsefulModTime(t time.Time) bool {
	unix := t.Unix()
	return unix != 0 && unix != 1
}

// caddyETag 复刻 Caddy 对静态文件生成的强验证器："<纳秒时间戳 base36>-<长度 base36>"。
func caddyETag(modTime time.Time, size int64) string {
	if !caddyUsefulModTime(modTime) {
		return ""
	}
	return `"` + strconv.FormatInt(modTime.UnixNano(), 36) + "-" +
		strconv.FormatInt(size, 36) + `"`
}
