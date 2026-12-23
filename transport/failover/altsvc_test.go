package failover

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func altSvcResponse(values ...string) *http.Response {
	header := make(http.Header)
	for _, v := range values {
		header.Add("Alt-Svc", v)
	}
	return &http.Response{Header: header}
}

func TestAltSvcObserve(t *testing.T) {
	base := time.Unix(1700000000, 0)
	now := base
	tracker := NewAltSvc(443)
	tracker.now = func() time.Time { return now }

	require.False(t, tracker.AdvertisedH3(base), "a fresh tracker must not advertise h3")

	// 典型的服务端宣告：同端口、带 ma。
	tracker.Observe(altSvcResponse(`h3=":443"; ma=60`))
	require.True(t, tracker.AdvertisedH3(base), "h3 should be advertised right after observation")
	require.False(t, tracker.AdvertisedH3(base.Add(61*time.Second)), "an expired advertisement must not count")

	// 一次响应里的 Alt-Svc 整体替换备选集合：只剩别的协议就清掉 h3。
	tracker.Observe(altSvcResponse(`h3-29=":443"; ma=60`))
	require.False(t, tracker.AdvertisedH3(base), "replacing the header without h3 must clear the advertisement")

	// 其它端口、带主机的条目都不适用于配置的地址。
	tracker.Observe(altSvcResponse(`h3=":8443"; ma=60`, `h3="example.com:443"; ma=60`))
	require.False(t, tracker.AdvertisedH3(base), "other ports and explicit hosts must be ignored")

	// clear 显式移除。
	tracker.Observe(altSvcResponse(`h3=":443"; ma=3600`))
	tracker.Observe(altSvcResponse(`clear`))
	require.False(t, tracker.AdvertisedH3(base), "clear must drop the advertisement")

	// 没有 Alt-Svc 头的响应不改动已有宣告（RFC 7838：只有 clear 或过期会移除）。
	tracker.Observe(altSvcResponse(`h3=":443"; ma=3600`))
	tracker.Observe(&http.Response{Header: http.Header{}})
	require.True(t, tracker.AdvertisedH3(base), "a response without Alt-Svc must keep the previous advertisement")

	// ma=0 表示移除。
	tracker.Observe(altSvcResponse(`h3=":443"; ma=0`))
	require.False(t, tracker.AdvertisedH3(base), "ma=0 must remove the advertisement")
}

func TestAltSvcObserveDetails(t *testing.T) {
	base := time.Unix(1700000000, 0)

	t.Run("default max age", func(t *testing.T) {
		tracker := NewAltSvc(443)
		tracker.now = func() time.Time { return base }
		tracker.Observe(altSvcResponse(`h3=":443"`))
		require.True(t, tracker.AdvertisedH3(base.Add(23*time.Hour)), "missing ma must default to 24h")
		require.False(t, tracker.AdvertisedH3(base.Add(25*time.Hour)), "default max age must expire after 24h")
	})

	t.Run("multiple entries and values", func(t *testing.T) {
		tracker := NewAltSvc(443)
		tracker.now = func() time.Time { return base }
		// 多个 Alt-Svc 头 + 一个头里的多个条目：取有效条目的最晚过期时刻。
		tracker.Observe(altSvcResponse(`h3=":8443"; ma=60`, `h3=":443"; ma=100`))
		tracker.Observe(altSvcResponse(`h3=":443"; ma=200`))
		require.True(t, tracker.AdvertisedH3(base.Add(199*time.Second)), "the latest expiry among entries must be used")
		require.False(t, tracker.AdvertisedH3(base.Add(201*time.Second)), "expiry must follow the longest ma")
	})

	t.Run("malformed entries are ignored", func(t *testing.T) {
		tracker := NewAltSvc(443)
		tracker.now = func() time.Time { return base }
		tracker.Observe(altSvcResponse(`h3=:443; ma=60`, `h3=":443"; ma=abc`, `h3=":0"`, `"`))
		require.False(t, tracker.AdvertisedH3(base), "malformed entries must not advertise h3")
	})

	t.Run("nil safety", func(t *testing.T) {
		var tracker *AltSvc
		tracker.Observe(nil)
		tracker.Observe(altSvcResponse(`h3=":443"`))
		require.False(t, tracker.AdvertisedH3(base), "a nil tracker must not advertise h3")
		NewAltSvc(443).Observe(nil)
	})
}
