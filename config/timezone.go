package config

import "time"

// chinaZone 是中国标准时间（UTC+8）。中国现行规则不使用夏令时，固定偏移不依赖运行平台的
// tzdata；Go 在 Android/iOS 上把 time.Local 固定为 UTC，对外时间不能直接依赖它。
var chinaZone = time.FixedZone("Asia/Shanghai", 8*60*60)

// ChinaLocation 返回中国标准时间的时区；对外输出时间必须显式使用它。
func ChinaLocation() *time.Location {
	return chinaZone
}
