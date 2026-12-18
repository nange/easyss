package config

type SimpleConfig struct {
	Server     string `json:"server"`
	ServerPort int    `json:"server_port"`
	Password   string `json:"password"`
	Method     string `json:"method"`
	SN         string `json:"sn"`
	CAPath     string `json:"ca_path"`

	LocalPort int  `json:"local_port"`
	HTTPPort  int  `json:"http_port"`
	BindAll   bool `json:"bind_all"`
	// 与 AuthPassword 同时非空才启用本地代理鉴权；bind_all 下未启用会在启动时告警。
	AuthUsername     string `json:"auth_username"`
	AuthPassword     string `json:"auth_password"`
	DisableSysProxy  bool   `json:"disable_sys_proxy"`
	EnableForwardDNS bool   `json:"enable_forward_dns"`
	EnableTun2socks  bool   `json:"enable_tun2socks"`
	EnableQUIC       bool   `json:"enable_quic"`
	TunMTU           int    `json:"tun_mtu,omitempty"`

	ProxyRule  string `json:"proxy_rule"`
	IPV6Rule   string `json:"ipv6_rule"`
	DirectFile string `json:"direct_file"`
	ProxyFile  string `json:"proxy_file"`

	Timeout     int    `json:"timeout"`
	LogLevel    string `json:"log_level"`
	LogFilePath string `json:"log_file_path"`

	TunConfig     string `json:"tun_config,omitempty"`
	OutboundProto string `json:"outbound_proto"`
	// gomobile 的 Java 绑定会跳过 uint64 字段，带宽字段保持 int64 才能在 AAR 中生成 long getter/setter。
	H3Congestion string `json:"h3_congestion"`
	H3MaxTxMbps  int64  `json:"h3_max_tx_mbps"`
	H3MaxRxMbps  int64  `json:"h3_max_rx_mbps"`
}
