package config

import "time"

// NextProtos 必须与真实 Chrome 的 ALPN 列表和顺序一致。
// h3 只走 UDP，ALPN 由 quic-go 的 http3 设为 "h3"，绝不能混进这条 TCP 列表。
var NextProtos = []string{"h2", "http/1.1"}

// H3ProbeBackoff 是 auto 模式下 h2 判死后探测它恢复的退避序列：序列用完后停在最后一项。
var H3ProbeBackoff = []time.Duration{
	5 * time.Second,
	10 * time.Second,
	20 * time.Second,
	30 * time.Second,
	60 * time.Second,
}

// H3PathHealBackoff 是质量探针确认 h2/h3 同时失败后，轻量存活探测的退避序列：
// 序列用完后停在最后一项。
var H3PathHealBackoff = []time.Duration{
	5 * time.Second,
	10 * time.Second,
	20 * time.Second,
	40 * time.Second,
	80 * time.Second,
	120 * time.Second,
}

const (
	DefaultTimeout         = 30
	DefaultConnCountMax    = 15
	DefaultStreamThreshold = 4
	// DefaultBatchWindowMS 是客户端上行（c2s）的批量窗口：把同一突发的记录合成一条加密记录，
	// 3ms 是"少一次系统调用"与"不引入可感知延迟"的折中。下行由服务端整形，见下一个常量。
	DefaultBatchWindowMS = 3
	// DefaultServerBatchWindowMS 是服务端下行（占带宽的那一侧）的批量窗口，与 UDP 路径同取 1ms。
	// 吞吐上它与 3ms 实测持平（窗口放大后 h2/h3 单流与 4 并发都在 20–22MB/s，CPU 无差异）；保留
	// 1ms 是为了流式响应的尾部——半批数据最多等一个窗口就冲刷，尾延迟上限从 3ms 降到 1ms。只有
	// 在 QUIC 接收窗口还卡着时它才有吞吐意义（单流 9 → 13MB/s）。
	DefaultServerBatchWindowMS = 1
	DefaultCoverBudgetCap      = 16 * 1024 // 16KB

	// MinTimeout/MaxTimeout 界定基础超时（秒）区间，所有派生超时共享它，越界取最近边界。
	MinTimeout = 15
	MaxTimeout = 60

	// MinConnCountMax 至少为 2：双池调度要给 bulk 池留一个尾部槽位，其余上限防住配置错值
	// 触发的大规模一次性分配与算术溢出。
	MinConnCountMax = 2
	MaxConnCountMax = 64

	MaxStreamThreshold = 64

	// 长期存活的连接会被中间设备限速，超过上限的槽位停止接受新流并关闭空闲连接。
	DefaultConnMaxBytes = 256 * 1024 * 1024 // 256MB，双向累计

	// ExpiringStreamDrainIdle 是即将被淘汰的槽位上一条流可保持空闲的最长时间，超过即提前
	// 关闭：否则 keep-alive 与半关闭流会钉住活跃计数，把轮换推迟到整个中继空闲超时。
	ExpiringStreamDrainIdle = 30 * time.Second

	// HTTP3 相关取值。客户端接收窗口的初始值、流数与空闲/包长由 ChromeParrot 固定（见
	// transport/http3），这里只保留 parrot 不覆盖的项与服务端自己的上限。
	// 服务端 QUIC/HTTP3 参数对齐 Caddy（quic-go 默认）：初始接收窗口 512KiB/768KiB、单向流 100、
	// 空闲超时 30s、初始包长 1200。本仓 quic-go 零值默认不同（2MB/3MB、1280），必须显式传入。
	// initial_max_streams_bidi 例外保留 512：Caddy 默认 100 会把两代 H3 总并发从 1024 压到 200。
	HTTP3ServerInitialStreamRecvWindow = 512 << 10
	HTTP3ServerInitialConnRecvWindow   = 768 << 10
	HTTP3ServerMaxConcurrentStreams    = 512
	HTTP3MaxGenerations                = 2
	HTTP3TotalConcurrentStreams        = HTTP3ServerMaxConcurrentStreams * HTTP3MaxGenerations
	HTTP3ServerMaxIncomingUniStreams   = 100
	HTTP3ServerMaxIdleTimeout          = 30 * time.Second
	HTTP3ServerInitialPacketSize       = 1200
	// 服务端连接级接收窗口上限，只影响**上传**方向；下载方向由客户端的同一组上限决定（见下）。
	// 15MB 的库默认上限在高 BDP 链路上偏小，自动调窗上限抬到 32MB；服务端单流接收上限仍是
	// 库默认 6MB（上行不是带宽主方向）。
	HTTP3ServerMaxConnRecvWindow = 32 << 20
	// HTTP3ClientMaxStreamRecvWindow/HTTP3ClientMaxConnRecvWindow 是客户端 h3 接收窗口的自动调窗
	// 上限，也是服务端下行的在途额度：ChromeParrot 只钉初始值 6MB/15MB，上限留默认时单流实测
	// 只有 10–13MB/s（RTT ~140ms），抬到 32MB 后与 h2 持平（~21MB/s）。64MB 的连接上限刻意留出
	// 余量：h3 常态只有 1 条连接，BDP 只能由这一条窗口吸收；两代共存最坏 ~128MB，仅客户端进程。
	HTTP3ClientMaxStreamRecvWindow = 32 << 20
	HTTP3ClientMaxConnRecvWindow   = 64 << 20
	HTTP3KeepAlivePeriod           = 15 * time.Second // = Chrome kPingTimeoutSecs
	HTTP3HandshakeTimeoutMax       = 5 * time.Second  // 握手判定上限，决定 auto 救援的判定延迟
	// HTTP3ConnMaxBytes 是 h3 每条连接的字节轮换预算（双向累计）。远大于 h2 的
	// DefaultConnMaxBytes：h3 常态只有一条连接，每次轮换都要重握手并让新连接重新爬坡，
	// 摊到同一字节预算上的代价比 h2 的单槽位高得多。
	HTTP3ConnMaxBytes = 768 << 20
	// HTTP3ConnLifetimeFactor 是 h3 连接轮换寿命相对 h2 的倍数：空闲回收仍与 h2 一致，
	// 只放宽寿命以减少重握手和重新爬坡。
	HTTP3ConnLifetimeFactor = 2
	// HTTP3PerConnStreamBaseline 是 h3 单连接的在飞流基准：到它才为容量拨第二条连接。
	// 服务端单连接上限 512；取 128 留 384 条余量，绝大多数并发由单连接承载，避免多条连接
	// 各自按完整目标带宽运行拥塞控制而叠加。纯客户端调度参数，不上握手线；两代连接的总容量
	// 由 HTTP3TotalConcurrentStreams 单独钉住。
	HTTP3PerConnStreamBaseline = 128
	HTTP3RescueTimeout         = 6 * time.Second // auto 救援时等待首个响应头的上限

	// auto 救援失败的负反馈：连续失败达到阈值后暂停 h3，避免 h2 判死期间每个请求都白付
	// 握手超时。救援冷却从 Base 翻倍到 CooldownMax；Cooldown 是质量探针暂停的上限，
	// 不能让救援恢复也被它拖到一分钟。成功一次即清零。
	HTTP3RescueFailThreshold = 2
	HTTP3RescueCooldownBase  = 5 * time.Second
	HTTP3RescueCooldownMax   = 10 * time.Second
	HTTP3RescueCooldown      = 60 * time.Second

	DefaultServerPort = 443
	DefaultSocksPort  = 4080

	// DefaultHTTPPortOffset 是 http_port 缺省（0）时相对 socks_port 的偏移（+1000），推导只有
	// client/config.normalizeHTTPPort 一处实现。
	DefaultHTTPPortOffset = 1000

	// DefaultProtocol 是客户端出站协议的默认值。auto 以 h2 为主，启动时按路径质量判定一次；
	// 之后仅 h2 慢于 256KiB/s 或失败时探测 h3，h2 不可用时用 h3 救援。可选值为 auto / h2 / h3。
	DefaultProtocol = "auto"
	// ProtocolAuto/ProtocolH2/ProtocolH3 是 config.Transport.Protocol 的全部合法取值。
	ProtocolAuto             = "auto"
	ProtocolH2               = "h2"
	ProtocolH3               = "h3"
	DefaultMethod            = "aes-256-gcm"
	DefaultPrioritySlotRatio = 0.4
	DefaultCoverBudgetRatio  = 0.03
	DefaultProxyRule         = "auto"
	DefaultIPV6Rule          = "auto"
	DefaultLogLevel          = "info"

	// 满足任一条件即把所在 h2 代标记为 heavy：新流优先避开，容量不足时仍可软回退复用。
	// 慢速阈值只有配合最小存活时间才成立，劣质链路上的小传输也会持续很久。
	HeavyStreamThresholdBytes     = 1 * 1024 * 1024 // 1MB
	HeavyStreamSlowThresholdBytes = 300 * 1024      // 300KB
	HeavyStreamMinAge             = 5 * time.Second

	// h2 简化降级：只对承载 heavy 流的代按应用层读取事件采样下行吞吐，连续若干有效健康周期
	// 低于阈值只产生怀疑；随后必须在同一代连接上用 /v3/probe 主动确认后才封存该代。
	// 收到合法响应后超时或未读完载荷按 slow，完整载荷才按 goodput 判 fast/slow；读取长间隔
	// 不累计慢周期，无读事件的停滞由定时检查触发确认；fast 探测后暂停停滞检查直到新的读取。
	// 探测不可用或服务端不支持时不自动降级，只保留 heavy 隔离。
	HealthCheckInterval         = 5 * time.Second
	DegradedThroughputThreshold = 80 * 1024 // 80KB/s
	DegradedPersistCycles       = 3
	DegradedProbeConfirmCycles  = 2
	DegradedProbeCooldown       = 15 * time.Second
	DegradedProbeHoldWindow     = 60 * time.Second

	// 越界的 RTT 样本额外记 Warn，阈值只影响日志可见性，样本照常进入 EWMA。
	SlowRTTWarnThreshold = 500 * time.Millisecond

	// /v3/probe 的质量与救援探测载荷；服务端启动时预生成。
	ProbePayloadSize = 128 * 1024
	ProbeTimeout     = 3 * time.Second
	// ProbeMultiplierQueryParam 是 /v3/probe 的载荷倍率参数：缺省/非法为 1，上限 ProbeMaxMultiplier。
	ProbeMultiplierQueryParam = "mult"
	ProbeMaxMultiplier        = 8

	// ProbeMaxBackoff 是"探测得不出结论"时的最大重试间隔（按连续次数翻倍退避）。
	ProbeMaxBackoff = 10 * time.Minute

	// 质量驱动的 h3 升级（auto 模式）：启动时做一次成对判定；之后 off 常态只测 h2，
	// h2 慢于 256KiB/s 或失败时追加 h3（边界带先补测一轮确认）；upgraded 不再周期复核。吞吐/RTT 质量判据只信
	// 成对探针。启动首轮、trial 确认、冷却重试与故障恢复复核豁免空闲门控；其余 h2 周期
	// 探测只在路径相对空闲时发起。真实流失败只触发及时探针，不直接改变相位。
	H3UpgradeCheckInterval         = HealthCheckInterval
	H3UpgradeProbeInterval         = 60 * time.Minute // off 相位 h2 常态测速节奏；首次出现 Alt-Svc 立即做一次成对判定，h2 慢疑似或同代慢证据可提前触发复测
	H3UpgradeReviewInterval        = 2 * time.Hour    // upgraded 期故障归因退避的基准，不再做周期复核
	H3UpgradeTrialProbeInterval    = 15 * time.Second
	H3UpgradeProbeMultiplier       = 4 // 质量测量统一用 4×128KB，降低首块占比
	H3UpgradeProbeWarmupMultiplier = 1 // 周期探针先以基础载荷预热建连，不计入结果
	// H3UpgradeProbeTimeout 是单次探针请求（含预热）的预算：512KiB 在 80KiB/s 下需 6.4s，
	// 12s 为抖动与建连/首 RTT 留出余量；不要按 6s 缩，否则 80KiB/s 的路径会被判超时。
	H3UpgradeProbeTimeout           = ProbeTimeout * H3UpgradeProbeMultiplier // 载荷放大后同比例放大，保持 80KB/s 可测
	H3UpgradeProbeMinBody           = 64 << 10
	H3UpgradeProbeMaxBody           = ProbePayloadSize * ProbeMaxMultiplier
	H3UpgradeProbeTTL               = 5 * time.Minute
	H3UpgradeProbeMaxBackoff        = 2 * H3UpgradeProbeInterval
	H3UpgradeSpeedupFactor          = 1.15
	H3UpgradeRTTFactor              = 1.2
	H3UpgradeRTTMargin              = 20 * time.Millisecond
	H3UpgradeLatencyFactor          = 0.85
	H3UpgradeLatencyGoodputFactor   = 0.95
	H3UpgradeRepairRTTFactor        = 2.0
	H3UpgradeRepairRTTFloor         = 600 * time.Millisecond
	H3UpgradeRevertSamples          = 2 // trial 最多两轮未达标确认，任一轮达标立即升级
	H3UpgradeTrialTimeout           = 2 * time.Minute
	H3UpgradeCooldown               = 5 * time.Minute
	H3UpgradeStreamFailThreshold    = 2                // 升级流首响应传输失败连续阈值，达到后请求即时探针
	H3UpgradeStreamProbeMinInterval = 30 * time.Second // 真实流失败触发即时探针的最小间隔
	// H3UpgradeSlowEvidenceCooldown 是慢证据触发即时质量探针后的独立固定冷却，避免快探针清除 ack 后被同段慢证据反复抢占。
	H3UpgradeSlowEvidenceCooldown = 5 * time.Minute
	H3UpgradeCanaryDivisor        = 4
	// 质量判定的空闲与绝对下限：h2/h3 活跃流、隧道上下行速度都在阈值内才发起常态探针
	//（启动首轮、trial 确认、冷却重试与故障恢复复核除外）；目标路径 goodput 低于下限时不做质量驱动的切换，故障路径不受此限。
	H3UpgradeIdleMaxStreams     = 64
	H3UpgradeIdleMaxUploadBPS   = 64 << 10
	H3UpgradeIdleMaxDownloadBPS = 256 << 10
	H3UpgradeMinGoodput         = 256 << 10
	// H3UpgradeH2SlowThreshold 是 auto 在 h2 模式下触发 h3 条件探测的 h2 goodput 下限。
	H3UpgradeH2SlowThreshold = 256 << 10
	// H2SlowSuspectThreshold/H2SlowSuspectPersistCycles 控制 h2 被动采样向 failover 上报
	// slow 疑似证据：连续若干个采样周期低于与 h3 条件探测相同的门槛即通知上层做成对质量
	// 复测。它只触发上层复测，不改变 DegradedThroughputThreshold 的 degraded 封存判定。
	H2SlowSuspectThreshold     = H3UpgradeH2SlowThreshold
	H2SlowSuspectPersistCycles = 2
	// H2SlowConfirmFloorBPS 是 h2 质量探针的抖动确认带下限：单轮结果落在
	// [H2SlowConfirmFloorBPS, H3UpgradeH2SlowThreshold) 时，再补测一轮单次 512KiB 的 h2
	// 质量探针；两轮都低于 256KiB/s 才按慢处理。带外结果不补测，常态流量不变。
	H2SlowConfirmFloorBPS             = 180 << 10
	H3UpgradeProbeUnsupportedCooldown = 30 * time.Minute
	// off 相位 h2 成功而 h3 探针无有效结果时的短退避重试；预算用尽后回常态探针间隔。
	H3UpgradeProbeRetryBase  = 30 * time.Second
	H3UpgradeProbeRetryMax   = 5 * time.Minute
	H3UpgradeProbeRetryLimit = 4
	// urgent 故障归因探针遇到 429 时的短退避上限，不能跟随 upgraded 的复核退避放大。
	H3UpgradeProbeUrgentMaxBackoff = 60 * time.Second

	// 挂起复核：墙上时钟推进与单调钟推进之差即挂起时长。超阈值对在飞连接只标记待复核；
	// 空闲且已越过 net/http 空闲阈值的连接直接退役（h2 的墙钟 tooIdle 不会再复用）。
	// 判据有假阳性，在飞连接的判死权留给开流前的一次真实往返。
	SuspendDivergenceThreshold = 30 * time.Second
	SuspendReverifyTimeout     = 2 * time.Second

	// 服务端上行流量控制：窗口取 net/http 文档允许的上界（原文 "less than 4MiB"，4<<20 恰好越界），
	// 每字节同时扣减连接与流窗口，所以每连接未读走的请求体不超过连接级窗口。连接级窗口 ≥ 流级窗口。
	HTTP2ServerMaxReadFrameSize           = 1<<24 - 1 // 16MB-1，nginx/Cloudflare 主流值
	HTTP2ServerReceiveBufferPerConnection = 4<<20 - 1 // 4MiB-1，连接级上行窗口
	HTTP2ServerReceiveBufferPerStream     = 4<<20 - 1 // 4MiB-1，流级上行窗口

	// ServerMaxHeaderBytes 同时是 HTTP/1 头缓冲上限与 HTTP/2 的 SETTINGS_MAX_HEADER_LIST_SIZE
	// （net/http 由 MaxHeaderBytes 派生）：对齐 Caddy 默认的 16KiB。
	ServerMaxHeaderBytes = 16 << 10

	// HTTP3ServerMaxHeaderBytes 只用于 http3.Server.MaxHeaderBytes（即 HTTP/3 的
	// SETTINGS_MAX_FIELD_SECTION_SIZE）。与 H1/H2 独立配置：两个上限分别出现在各自的
	// SETTINGS 里，是独立的指纹。
	HTTP3ServerMaxHeaderBytes = 16 << 10

	// HTTP2ServerMaxConcurrentStreams 不开放配置：它是 SETTINGS 里可被动的指纹，而客户端用
	// 该值判断连接是否已满，调小会让客户端在池内再拨一条连接，破坏"一个槽位一条连接"。
	HTTP2ServerMaxConcurrentStreams = 128

	// 镜像 Chrome 的接收窗口，使传输层在审查下表现得像真实浏览器。
	HTTP2ClientMaxReadFrameSize           = 1 * 1024 * 1024  // 1MB，Chrome MAX_FRAME_SIZE
	HTTP2ClientReceiveBufferPerConnection = 15 * 1024 * 1024 // ~15MB，Chrome 连接级窗口
	HTTP2ClientReceiveBufferPerStream     = 6 * 1024 * 1024  // 6MB，Chrome INITIAL_WINDOW_SIZE
	HTTP2ClientMaxDecoderHeaderTableSize  = 65536            // Chrome HEADER_TABLE_SIZE
	HTTP2ClientMaxResponseHeaderBytes     = 262144           // 256KB，Chrome MAX_HEADER_LIST_SIZE

	// 读缓冲上限会被 netbuf 向上取到池的 2 的幂档位（15360→16384，31744→32768），
	// "每个记录几帧"由取整后的档位决定。
	TCPStreamBufferSize       = 15 * 1024 // 客户端，满档 3 帧/record
	ServerTCPStreamBufferSize = 31 * 1024 // 服务端，满档 1 帧/record

	// 端点路径：代理只认这四个，其余路径返回 fallback HTML。
	EndpointTCP   = "/v3/tcp"
	EndpointUDP   = "/v3/udp"
	EndpointICMP  = "/v3/icmp"
	EndpointProbe = "/v3/probe"
	// HeaderXES 承载代理握手 salt 与探针 token，服务端凭它区分真实客户端与回退页面。
	HeaderXES = "x-es"

	// TUN 设备名的唯一来源：client/tun.New 与 util.IsTunIface 都必须引用，后者靠它识别
	// easyss 的 TUN 设备，使直连拨号器永不绑定到它。
	DefaultTunDeviceName       = "tun-easyss"
	DefaultTunDeviceNameDarwin = "utun9"
)
