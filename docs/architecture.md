# Easyss 架构与配置不变量

本文件与 [platform.md](platform.md) 只记录读代码不易看出、写错会静默出错的跨包契约；目录与构建/测试命令见 [AGENTS.md](../AGENTS.md)。改动传输、协议、加密、fallback、DNS 或配置前，读对应小节。

## 配置相关

- 默认配置 `config.json`，位于二进制同目录；简化模式/旧版配置由 `LoadConfig` 在内存中经 `BuildSimpleConfig` 转成 v3，不回写文件、不生成 `.bak`；完整模式 JSON 统一走 `ParseConfigJSON`。
- 入口：客户端 `client/config.ClientConfig`，服务端 `server/config.FileConfig`/`ServerConfig`。
- **线格式与运行时类型是同一份**：`shaper.Config` 与 `log.Config` 被客户端/服务端直接复用，`log.Init` 是日志配置唯一应用入口；不要再定义同形的 `ShaperConfig`/`LogConfig`。`Cover` 的 `IdleTimeout`/`MinSize`/`MaxSize` 是伪装层固定属性，保持 `json:"-"`。
- 字段命名：服务端 `server.host`（ACME 标识符：域名或公网 IPv4）、`server.port`（默认 443）、可选 `server.bind`；客户端完整模式 `servers[].host`。旧键由各自 `UnmarshalJSON` 兼容映射，新旧键同时出现报错。`ServerConfig.ListenAddr()` 是监听地址唯一格式化入口（`Port == 0` 回退 443）；`host` 不含端口的校验先于证书模式判定，手工证书模式同样适用；客户端由 `validateServers` 拒绝空/带端口的 `host`，地址拼装统一走 `net.JoinHostPort`（IPv6 自动加方括号）。
- `servers[].name` 只作托盘菜单与切换失败通知里的展示名（空白回退 `host:port`，见 `ClientConfig.ServerListNames`）；服务器身份与切换匹配始终是地址，`ServerMenu.IndexOf`/`DefaultServerAddr` 都不读 name，不要让展示名参与寻址。
- 服务端加载与归一化统一走 `config.LoadConfig`（读文件 → 版本校验 → `applyDefaults` → `Validate` → `ResolveFilePaths`）；`applyDefaults` 负责没有其他 owner 的 0 值策略（`timeout`、`log.level`、`server.port`、`transport.h2_max_frame_size`/`h2_recv_buf_*`），`server.New` 也会调用 `FileConfig.Validate`。`transport.h3_enabled` 是 `*bool`：未配置（nil）默认开启、显式 `false` 关闭；`H3ExplicitlyEnabled` 只对显式 `true` 为真，用于决定 h3 初始化失败时中止启动还是仅 WARN 降级为仅 TCP，且只在 UDP 绑定成功后才挂 `Alt-Svc`。`buildHTTPServer` 只读归一化后的值；每连接并发流上限固定 128（`HTTP2ServerMaxConcurrentStreams`，不可配）；`shaper.*` 由 `shaper.Config.Normalize`（客户端 3ms）/`NormalizeServer`（服务端 1ms，下行占带宽方向）负责，不要出现第二份默认值。`LoadConfig` 失败时 `cmd/easyss-server` 必须先按 `LoadLogConfig`（只读 log 段，与 `applyDefaults` 共用同一份级别默认值）初始化日志器再报错，否则配置错误只写 stdout，以服务方式启动时无从查看。客户端与服务端的日志文件路径统一走 `util.ResolvePathInExeDir`：一律按可执行文件目录解析、不先看当前工作目录，不要在内联代码里重复这段规则。
- **证书来源只有一个判定入口**：`UsesManualCertificate`（手工 vs ACME）、`ACMESubjectIsIP`（IP 标识符）与 `validateTLS`（证书成对、ACME 下 `host` 必填、IP 只接受公网 IPv4 字面量）。公网性用 `util.IsLANIP`，故意比 certmagic 更严，不要放宽；IPv6/IPv4-mapped 被拒是因为地址都是 `IP:port` 形态（见要点 6）。
- `timeout` 是全部派生超时的唯一旋钮，范围 [15, 60] 秒（非正取 30，越界取最近边界），归一化只在 `config.NormalizeTimeout`/`TimeoutDuration`。
- **派生超时只在一处填零值**：`config.Timeouts` 由 `config.NewTimeouts` 派生，`Timeouts.Normalize` 只按 `Base` 补零值字段；每个公开构造器入口调用一次，其余地方直接读字段，不要再写 `if x <= 0`。SOCKS5 与 HTTP 两个入口必须拿到同一份 `Timeouts`（否则同一目标超时不一致）。
- 两处零值判断是语义不是默认值：`ProxyHandlerConfig.HandshakeTimeout <= 0` 表示沿用 `Timeouts.Base`；`udpPool.receiveLoop` 的 `respTimeout <= 0` 表示关闭读空闲。
- `http_port` 未配置时由 `socks_port` 推导（`+1000`），完整/简单模式同语义，只有 `client/config.normalizeHTTPPort` 一处实现；`socks_port=0` 不推导，`socks_port=0` + `http_port>0` 仍是启动错误（`runner.ErrSocksRequired`）。
- `local.enable_forward_dns` 只服务路由器透明代理部署：启动期要求 `socks_port>0`（`runner.ErrForwardDNSRequiresSocks`），TUN 不参与启动校验（托盘重启核心会临时把 `enable_tun2socks` 置 false），引擎未开始转发时由 `dns.ForwardServer` 读 `client.Client.TunForwardingEnabled` 在运行期拒答（与拨号器用的 `TunModeEnabled` 是两个状态），见「关键架构要点」第 19 节。
- **本地代理端点地址只有一个来源**：监听用 `util.LocalProxyListenAddr`，本机消费方（HTTP 反向代理、TUN/helper、系统代理、托盘 `/stats`）用 `util.LocalProxyDialAddr`，`Socks5URI` 只是包装；`bind_all` 时分别是 `[::]` 与同族回环。不要再手拼 `127.0.0.1:<port>`（监听可能只接受 IPv6 回环）。`sysproxy.State.Enable`/`Disable` 接收完整地址，由 `sysproxy.Addr(cfg)` 推导。
- **本地代理鉴权只作用于非回环来源**：`auth_username`/`auth_password` 同时非空才启用（`proxy.AuthEnabled`，SOCKS5 选 Authenticator、HTTP 入口 `authOK` 与 runner 的 `bind_all` 告警共用；只配一项等同未启用），回环来源免认证——系统代理、托盘 `/stats`、TUN 都不带凭据，让它们也过认证会把这些本机路径一起弄坏（鉴权本身不覆盖本机进程与 DNS rebinding 页面，控制端点另由 Host 校验保护）。SOCKS5 的 `authMethods` 顺序是协议契约：`UserPass` 必须排在只放行回环的 no-auth 分支之前，否则同时声明两种方法的远程客户端会被无鉴权放行。`bind_all` 下未启用鉴权由 `runner.localProxyExposureWarning` 写入 `Core.StartupWarn`：只告警不中止启动，headless 记 WARN 日志，托盘版弹系统通知。
- **控制端点（`/tun`、`/stats`）要求回环来源且 `Host` 是回环 IP 字面量**（`HTTPProxyServer.isControlEndpointHost`，端口须与监听端口一致）：DNS rebinding 请求在 TCP 层就是回环，`RemoteAddr` 区分不出来，而页面改不了 `Host`。不要放宽成按域名匹配或去掉端口校验；监听地址不可用（零值构造、临时端口）时直接拒绝，`NewHTTPProxyServer` 也要求具体的 host:port。
- **口令强度是配置层契约，分档只在 `config.CheckPassword`/`PasswordWeak` 一处实现**（`MinPasswordLen=8`、`WarnPasswordLen=16`，按字符数而非字节数计）：服务端 `FileConfig.validatePassword` 拒绝 <8 字符（空口令仍由 `DeriveMasterKey` 的 `ErrPasswordEmpty` 拒绝，客户端托盘按它做本地化提示），8-15 字符只在 `cmd/easyss-server` 启动时告警；客户端（`cmd/easyss`，mobile 未覆盖）同分档但只告警，闸门始终在服务端。服务端每次猜测只付 HKDF + 一次 AEAD（约 4µs），PBKDF2 只在启动时算一次，不要指望迭代数能节流在线猜测——长度是唯一长期有效的防线。示例（`ExampleConfig` 与 README）的 `password` 故意留空，任何能直接启动的占位值都会变成所有部署共用的公开口令。
- **握手限流与失败惩罚**：每 IP 50/s（burst 100）只限制白耗解密 CPU 的暴力握手；失败惩罚只认 AEAD 失败（`crypto.ErrRecordAuthFailed`），超时与帧格式错误不计——它们在没有密钥时同样发生。惩罚降到 5/s（burst 10）、窗口 5 分钟且失败续期；成功握手无条件清零失败计数并立即解除惩罚（`RecordSuccess`），否则用户改对口令后会被自己的历史失败拖住。惩罚只作用于能代表单个客户端的公网来源（`defaultPenaltyEligible` 排除回环/私网/CGNAT，反代与运营商 NAT 后面整片用户共用一个 IP），CDN 回源的公网地址靠 `server.disable_failure_penalty` 关掉；`Penalize` 不得绕过 `ipHardCap` 建条目。
- **握手失败的可见性**：服务端不能给未认证请求可区分的响应（见「回落对抗」），所以"口令配错"只能由客户端从响应形状推断：`transport/connpool` 把 200 + `text/html` 转成 `ServerAnsweredWithPageError`（h2/h3 共用），代理层把它与 404/405/408/429 一起归成 `proxy.HandshakeRejectKind`，按窗口限频记 Warn（首次失败与恢复各回调托盘一次，tooltip 优先于更新提示）。服务端只在来源刚进入惩罚期时记一条限频 Warn，响应本身不变。只按 `text/html` 判定是刻意的：头缺失或 `text/plain` 继续走原来的首读路径，避免把不转发 Content-Type 的中间设备当成配置错误。
- `tun_mtu`（完整 `local.tun_mtu`/简单同名，默认 1500，范围 [1280, 9000]）是设备与 netstack MTU 的唯一来源，归一化只在 `config.NormalizeTunMTU`。设备侧由创建脚本写入（第 9 个位置参数）；wintun 的 MTU 无法由 tun2socks 设置，只能靠 netsh；netstack MTU 小于设备 MTU 会静默丢弃超限包（UDP/ICMP/分片，TCP 因 MSS 通告不受影响）。Windows 上 `net.Interface.MTU` 取自 `IP_ADAPTER_ADDRESSES.Mtu`，跟的是 IPv6 接口的 NlMtu；未接管 IPv6 时脚本只设置 IPv4 的 NlMtu，wintun 适配器的 IPv6 NlMtu 停在驱动默认的 65535，所以核对 MTU 必须走 `client/tun.interfaceMTU`（读 IPv4 的 NlMtu），否则每次启动都会误报不一致。

## 关键架构要点

### 1. 传输层

基于标准库 HTTP/2（`http.HTTP2Config`，Go 1.26+，不依赖 `golang.org/x/net/http2`）：初始 1 条连接（`MaxConnsPerHost=1`），按需懒加载到 `conn_count_max`，least-active 调度；TLS 用 uTLS Chrome 指纹。

**h2 与 h3 共用引擎内核，但调度各自实现**（`transport/connpool`）：`Scheduler` 接口只决定"哪条流落到哪个槽位 / 长几条连接 / 连接何时该换 / 健康策略"，`h2Scheduler`（`sched_h2.go` + `health_h2.go`）保留引入 h3 之前的全部分层语义，`h3Scheduler`（`sched_h3.go`）是独立的极简实现；两者都不碰共享内核——代理流记账、代与连接身份的判死/回收、挂起检测留在引擎里，协议差异收敛在 `connpool.Pool`（`RoundTrip`/`CloseIdleConnections`/`Close`/`ConnAlive`）与 `connpool.Factory`（每槽位每代造一个池）。**h2 形状**：两池（priority/bulk），`priority_slot_ratio` 分槽位，冷启动各起 2 条，分层（heavy/expiring/degraded）选择、降级检测、载荷探测、字节/时间双预算轮换全套。**h3 形状**：单池、常态 1 个槽位、至多 2 个（`h3MaxSlots`），不区分 priority/bulk；落流只看在飞流数与到期标记——所有槽位在飞流达到 `HTTP3PerConnStreamBaseline`（=128，服务端 `max_incoming_streams` 的 1/4）才为容量生长第二个，连接到期则"标记 expiring → 生长继任槽位 → 新流绕开 → 老槽位排空后 `Pool.Close()`"，因此轮换永远有承接方（两个槽位几乎同时拨号也不会互相堵住）。h3 按时间或字节预算轮换：它观测不到连接身份（适配器不登记身份、`GotConn` 只回一个假连接），两个预算共用一个 epoch——轮换时钟由调度器按池的存活信号在健康周期里起算，同时清空这一代的字节数（同代静默重拨不会把旧连接的字节算到新连接头上）。字节预算用固定常量 `HTTP3ConnMaxBytes`（768 MiB，远大于 h2 的 `conn_max_bytes`：h3 常态只有一条连接，每次轮换都要重握手并让新连接重新爬坡），用户的 `conn_max_bytes` 只影响 h2。h3 没有任何槽位旋钮：`conn_count_max`/`stream_threshold`/`priority_slot_ratio` 只影响 h2。撞上 `max_incoming_streams` 时 `http3.Transport` 在 `OpenStreamSync` 上等额度（阻塞，不报错、也不会被误判成连接死亡），代价是高并发时新请求排队而不是快速失败。空闲回收（`CloseIdle`）只对 `active == 0` 的槽位下发 `CloseIdleConnections`，判死/退役路径则会直接对旧代下发（旧代可能还有在飞流）；h3 适配器必须自己守到响应体结束（`http3.Transport` 只按响应头判空闲，提前关会连带断开同连接的其他流）。`transport/http2` 与 `transport/http3` 只是适配器；`transport/failover` 负责 auto 模式的选择、降级与可选升级。

**连接身份的可见性决定判死的粒度**：h2 经 `httptrace.GotConn` 拿到适配器登记的令牌，判死是"代 + 连接身份"双命中（见下条例外）；h3 的 `GotConn` 只回报一个用不了的假连接（`http3.fakeConn`：除地址外的方法直接 panic，也不实现 `connpool.IdentityConn`），身份不可观测，`InvalidateConn` 因此退化为代粒度——关掉整代的 `http3.Transport`（它每个 host:port 只维护一条 QUIC 连接），是否值得换代由 `Pool.ConnAlive` 决定。

**h3 的参数归属**：QUIC 后端是 `github.com/apernet/quic-go`（hysteria 那条 fork 线），`quic.Config.ChromeParrot` 打开后由它统一提供 Chrome 的 ClientHello（uTLS）、transport parameters 线格式、Initial 包 chaos protection 与流控/空闲/包长取值——**这些参数不能在别处再设一遍**，设了也会被覆盖。客户端自己可配的 QUIC 参数只剩三项：`KeepAlivePeriod`（15s，= Chrome 的 `kPingTimeoutSecs`，且只在连接上有活跃流时才发）、`HandshakeIdleTimeout`（只约束握手本身）与接收窗口的自动调窗上限 `MaxStreamReceiveWindow`/`MaxConnectionReceiveWindow`（32MB/64MB；ChromeParrot 只钉初始值 6MB/15MB。上限留库默认时，RTT ~140ms 的链路上单流实测只有 10–13MB/s，抬到 32MB 后 15–17MB/s，最终与 h2 持平（~21MB/s，服务端批量窗口 1ms 与 3ms 实测无差异）。auto 的判死延迟不在这里：`Open` 从不等响应头（响应头依赖调用方先写 bootstrap 记录，等它必然互锁），判死由代理层在 `awaitBootstrapResponse` 用判活确认连接已死后调 `InvalidateConn` 触发；bootstrap 首记录写不出去且判为本机发送资源枯竭时同样按代失效，并进入 handler 级短退避窗口（`sendFaultBreaker`），让同一次抖动的几十条流共用一次重试。0-RTT early data 关闭（bootstrap 请求可被重放放大成重复出站连接），只保留会话复用。服务端 TP 不需要伪装成 Chrome，因此 `max_incoming_streams` 必须显式放大（`HTTP3ServerMaxConcurrentStreams`=512），否则一条连接只能承载 100 条代理流；连接级接收窗口只抬高**上限**（32MB，库默认 15MB），初始额度刻意留在库默认（3MB）：初始值是"应用还没消费时对端能占住的缓冲"，抬它只会放大未认证连接的滞留面，吞吐由自动调窗在该上限内按消费速度增长解决。

**h3 的拥塞控制**：`ChromeParrot` 不覆盖拥塞控制，注入点是客户端 `Dial` 拿到的 `*quic.Conn` 与服务端 `http3.Server.ConnContext`。安装时先用 `conn.InitialPacketSize()` 播种再 `SetCongestionControl`（fork 注释的硬性要求；PMTU 回退可能让包长下降，BBR 因此不能沿用 hysteria 的"减小即 panic"）。`transport/http3/congestion` 提供 auto/bbr/brutal：auto 同时维护 BBR 与 Brutal（两者都持续接收 Ex 事件），按 5 秒窗口的丢包率与 srtt 相对最近 30 秒每秒 srtt 下四分位的膨胀切换——>7% 丢包且 RTT 未膨胀并稳定 1.5s 时 BBR→Brutal（RTT 门的基准是最近 30 秒内每秒 srtt 的下四分位，不是连接级 minRTT：后者是连接历史最低，跨境链路在分钟级整体抬升到 1.6~1.9 倍时会把入场门永久关上，连接只能留在 BBR；取分位还能忽略个别因队列短暂排空而偏低的秒；窗口为空（连接刚建立或空闲超过 30 秒）时由首个事件用当前 srtt 播种基准，不回落 minRTT；持续抬升后窗口内低值秒占比降到 1/4 以下即成为新基准（满窗约 23 秒），窗口内的突发排队仍按膨胀处理。接管后不到 60s 就被判链路恢复（含 12s 冷却 + 30s 确认期，42~60s 内的回切仍计入）视为边缘抖动，之后的入场确认时长按次数翻倍到 3/6/12s，让边缘丢包越来越难再触发切换），且要求目标不低于 BBR 当前投递的 1.05 倍（下界按 delivered 而不是 estimate：estimate 是窗口内峰值，按它会长期挡住本该入场的连接）；目标高于实测能力 125% 时不直接拒绝：目标不超过估计的 2.5 倍时先压到 125% 入场（估计过低时继续留在 BBR，避免入场 cap 被新连接初期的极低估计钉住），链路干净（丢包 ≤5%）时按现有爬坡抬回配置目标，丢包仍高时只要投递 ≥cap 的 75% 且丢包 <20% 也按每步 50% 抬升，否则停（BBR 的估计在丢包链路上会被压低，硬门会让这类连接永远停在 BBR）；无丢包但目标 ≥ 实际投递（`delivered`）2.5 倍持续 2s 也用 Brutal 接管（BBR 被空闲/小流量压塌、干净链路永远等不到丢包信号的场景；判据用 delivered 而不是 estimate——ACK 聚合会把估算抬高，按 estimate 乘 2.5 会长期够不着——应用受限（`IsAppLimited`）时不算），接管时先把有效目标压到实际投递的 1.5 倍（投递低于对端下限 100kbps 时下限会决定起点，改用配置目标的 1/8 再乘 1.5），之后按 RTT（下限 250ms）在丢包 ≤5%（样本足够）时翻倍到配置目标，回 BBR 时撤掉上限，并清掉 BBR 的 recovery 状态、把窗口抬回当前估计的 BDP × 窗口增益（Standard profile 下 ≈2×BDP；Brutal 期间 BBR 一直在吃丢包，窗口会被压到 4 个包，不重播种时回切后只能靠 recoveryWindow 慢慢爬，实测表现为速度掉到几十 KB/s）；若 BBR 当时处于 `ProbeRTT`，`ReseedWindow` 会先退出 `ProbeRTT` 回到 `STARTUP`/`PROBE_BW` 再抬窗，否则实际有效窗口仍被 `GetCongestionWindow()` 钉在 4×MSS 的最小窗口；BBR 处于 recovery 且窗口被恢复窗口钉在估计 BDP 的一半以下、且上一次事件之后继续补发过包、持续 2s 时也会重新播种（活跃按事件判定而非时间近似：窗口受限的流每次事件前都会补发，空闲流不会；事件间隔超过保持时长视为停滞被空闲打断、重新计时；STARTUP 下恢复窗口不生效因此不参与判定）；这种接管是粘滞的：回到 BBR 要求估算已恢复到目标/2.5 以上（否则回切只会低速率跑十几秒再被接管回去），估算先恢复时也会走既有的"目标低于实测"回切；接管期丢包 >8% 持续 2s（失败判定绕过切换冷却）、或触发拥塞退出，会交回 BBR 并按成因退避（探针就超发 5 分钟、爬到目标后才失败 1 分钟）（慢链路上"目标高于链路"与"估算被压塌"形态相同，不退避会周期性超发）；丢包回落到 5% 并连续维持 30s（样本足够；中途任一个 5 秒窗口超过 5% 或样本不足即重新计时）、RTT 膨胀、投递没有超过接管前 5% 且窗口内实际发送接近 pacing（应用受限时不算）的高丢包（>40%）、或目标低于 BBR 估计 50% 连续维持 30s（仅当本端 `h3_max_tx_mbps` 是约束项，且同样需连续 30s 低丢包、样本足够：lossy 链路上 estimate 是窗口峰值）时回 BBR（brutal 的 ackRate 补偿会把丢包推到 30%+（下限 0.7），所以丢包高本身不再构成退出理由：退出判定以"换算法有没有换来投递"为准，且要求窗口内实际发送接近 pacing——应用受限时 delivered 只反映需求下降，不能拿它对比入场值；退出阈值必须低于目标上限处的自造丢包 1-0.7/1.25≈44%）；窗口样本不足（<50 包/5s）时既不算恢复也不换算法——真正空闲的发送方向不会再产生拥塞事件（quic-go 只在有 ack/丢包时回调），能走到那里的只有低速率活跃流量。BBR 在发送方向空闲超过 1 个 RTT 后会重回 STARTUP（idle restart），否则 PROBE_BW 会带着过期估计把 cwnd 锁在初始窗口；代价是请求/响应型流量每个空闲后的首个包都会重启 STARTUP，连接可能长期停留在 STARTUP（窗口仍受 BDP×增益约束，影响只在 pacing 与增益）。Brutal 目标 = min(本端 `h3_max_tx_mbps`, 对端声明的 `h3_max_rx_mbps`)，两者都是**每条 QUIC 连接**的目标，不是传输总量也不是硬上限：h3 连接数上限固定为 2，与 h2 的 `conn_count_max` 无关，多条连接的目标会叠加；BBR 不受该值限速；未配置时客户端默认 30/50 Mbps、服务端 50/50 Mbps，brutal 缺省会 WARN。带宽协商走 h3 的 `x-es-rx` 请求头与 `x-es-tx` 响应头，服务端只在首记录认证后应用，h2 不加任何新头。h3 的槽位形状是"常态 1 条、峰值 2 条"，不区分 priority/bulk：单连接在飞流到 `HTTP3PerConnStreamBaseline`（=128）才为容量拨第二条；连接轮换靠"到期 → 生长继任槽位 → 老槽位排空后关闭"，所以不会出现"到期了却无处承接"的排空窗口。轮换对限速的作用有边界：它复位的是 per-flow 记账（新 UDP 源端口 + 新 QUIC 连接），对按 subscriber/目的 IP 聚合的限速与协议级整形无效。

**h3 拥塞的可观测性**：`/stats` 的 `h3_congestion` 对象给出当前存活连接的模式、活跃算法、发送目标/对端声明/auto 探索上限（`cap_bps`）、BBR 实测带宽、pacing、cwnd/在飞字节、5 秒丢包率、同一窗口内确认字节的速率 `delivered_bps`（显式 bbr 模式没有字节窗口，该字段缺省）、srtt/minRTT 与 auto 判膨胀用的最近窗口 srtt 基准 `rtt_base_ms`（每秒 srtt 的下四分位，显式 bbr/brutal 缺省）；切换次数与按目标分档的计数在 `h3_cc_switches`/`h3_cc_switch_to_brutal`/`h3_cc_switch_to_bbr`。快照在控制器自己的事件 goroutine 上采样，最小间隔 250ms（丢包窗口仍逐事件累计，按间隔丢弃会让丢包率少算），读者是托盘 2s 轮询的 `/stats`，**不能直接读控制器字段**（会与 ACK 处理竞争）。`auto` 的切换绕过该间隔立即刷新，否则到下一个 ACK 之前会显示旧算法。`bbr` 没有发送目标（`target_bps` 缺省、`local_binds` 恒真），`brutal` 没有实测带宽：这类 0 在 `/stats` 与日志里一律不输出，避免被读成真实读数。日志只在启动、每条连接安装（服务端是 Debug：握手完成即可触发，早于首记录认证）与切换时打；30s 的 `[STATS]` 只在真的有 QUIC 连接时补 `h3_cc`/`h3_target_mbps`/`h3_est_mbps`/`h3_cap_mbps`。服务端没有 `/stats`：h3 启用时 `[SERVER_STATS]` 之后每 30s 再打一条 `[SERVER] h3 congestion`（有样本的连接每周期最多 8 行，其余只报 elided 数量；字段与本对象同源，0 一律不输出），入场被拦或提前退出只能靠它复盘。`bbr` 模式没有自己的丢包窗口，其丢包率由安装侧的 5×1s 窗口统计，与 brutal 的同类窗口（绑定 ackRate 补偿、同时记确认字节，`delivered_bps` 由它给出，auto 的 BBR 阶段也有该读数）互不复用。

**auto 的降级方向与浏览器相反**：浏览器默认 h3，本项目默认 h2，只有 h2 **传输层**失败（拨号失败、RST、GOAWAY、响应超时）才启用 h3；服务端明确拒绝（`HandshakeRejectedError`/`ServerAnsweredWithPageError`）与调用方取消都不触发切换——前者是配置问题，切协议只会丢掉诊断信息。h3 也失败时记"服务端不支持 h3"的进程内负缓存；救援流拿不到响应（服务端没开 h3、UDP 被封锁）时这个信号不会出现，改由救援流的首个结果计数，连续失败达 `HTTP3RescueFailThreshold` 后暂停 h3 一个 `HTTP3RescueCooldown`，同样避免每个请求都白等一次握手超时。

**质量驱动的可选升级（`transport.h3_auto_upgrade`，默认关闭）**：打开后 h2 仍是默认路径，Alt-Svc 只作为服务端具备同端口 h3 的能力标记。吞吐/RTT 等质量判据只使用 `/v3/probe`（服务端本地载荷，不受源站快慢影响），不采样真实请求的吞吐/RTT；真实流仅上报首响应的传输级失败作为路径存活信号（伪装页/拒绝/调用方取消不算失败，成功清零，连续 2 次失败退回 h2 并冷却 5 分钟，冷却结束后立即探针复核）；探针流通过 `OpenRequest.Probe` 与槽位统计隔离，其 200 响应须为 `application/octet-stream`（按媒体类型判定，允许附带参数）。failover 在 off/upgraded 每 30 分钟、首次出现 Alt-Svc 立即、trial 内 15 秒发起 h2/h3 成对探针（trial 确认用 `?mult=4` 即 4×128KB；off/upgraded 用 `?mult=1` 基础载荷并先预热一次再计时；接口缺省 1、上限 8；测 TTFB 与 goodput，单次失败计入路径质量；伪装页或其他非 `application/octet-stream` 的 200 响应视为端点不可用，暂停升级探针 30 分钟后重试，救援不受影响；429 只退避不记失败，按当前相位探针间隔起算、连续翻倍、上限 60 分钟）。off 阶段只有 Alt-Svc 正宣告同端口 h3 才发起探针；trial/upgraded 已经证明能力，不再依赖 Alt-Svc 续期。探针只在 h2/h3 都相对空闲时采信（每条传输活跃流 ≤16、隧道上传 ≤16KB/s、下载 ≤64KB/s，探针与直连流量不计入速度），目标路径 goodput 低于 256KB/s 时不参与质量切换；空闲门控关闭时 trial 的 2 分钟超时按忙时长顺延。**修复型触发**：h2 探针新鲜失败或 goodput <80KB/s 且 h3 探针健康（探针端点必须是可用前提，不做纯被动回落）；**机会型触发**：h2 健康但 h3 探针吞吐 ≥1.2× 且 RTT 不劣于 `1.15×h2+20ms`（或 RTT ≤0.8× 且吞吐 ≥0.95×）。修复型 trial 全部新流走 h3；机会型 trial 只按 1/4 canary 走 h3，其余留 h2 控制影响面。修复型与机会型升级的吞吐/RTT 都只由 `/v3/probe` 确认（h2 探针持续失败时，只要 h2 劣化仍成立，允许健康 h3 探针单独确认）；机会型与修复型的真实流不参与吞吐/RTT 质量判定；修复型只有拿到新鲜的、达到 80KB/s 健康线的 h2 成功探针才算恢复，过期/无结论证据不算恢复；成对探针确认时以当前 h2 探针而非触发时的冻结基线为参照；连续 2 个样本达标才保留；连续 2 个样本不达标、h3 开流失败、升级流首响应连续传输失败、h3 质量探针连续失败或 2 分钟超时无证据（空闲门控阻塞的时间不计入）则退回 h2 并冷却 5 分钟；h3 质量探针连续失败只暂停质量探针，不再占用 h3 救援冷却。保留后用后台成对探针复核：h2 探针达到测速下限且恢复健康、h3 不再满足上述“明显更优”连续 2 轮才回退 h2（不做 30 分钟强制全量切回）；探针端点变为不可用时立即回退并暂停升级探针 30 分钟后重试；h2 判死仍走原救援路径并终止升级相位；`Stats().H3State` 保留 `trial`/`upgraded`，`H3Upgrade` 快照给出相位、触发原因、两路探针 goodput/RTT、各路径探针状态/是否配对、测速下限、空闲跳过计数，以及最近退出原因与冷却剩余。升级流的真实结果仅用于存活判定（源站延迟/质量不进入升级判定）；救援路径仍按首个结果计数 h3 可用性。

**代 + 连接身份**：池与它拨出的连接打包成 `slotTransport{slot, pool, conn}`，一代最多一条连接，连接关闭（`trackedConn.Close`）整代作废并把槽位换到新一代（`retireGeneration`/`advanceGeneration`）。但一代之内的身份会被顶替（见下条例外），所以流除了提交时的那一代（`poolStream.gen`），还记录自己实际落在哪条连接上：`httptrace.GotConn` 在写出请求前回报，存进 `poolStream.conn`。判死（`invalidateConnIf`）要求代与连接身份同时命中——按"这一代的当前身份"关，会把同代重拨出来的新连接一起关掉；没有身份（拨号阶段就失败、或适配器回报的不是 `connpool.IdentityConn`）则不按连接失效，退到按代失效。判活（`ConnAlive`）以代为粒度，探测无法指定连接。判死必须同时换池：net/http 没有关闭承载活跃流连接的 API，`CloseIdleConnections` 的收敛时机不可依赖。

例外：net/http 在连接达到服务端 `maxConcurrentStreams` 时会再拨一条（`MaxConnsPerHost=1` 挡不住）。服务端该上限固定 128、不可配，客户端用同一值判断"已满"。`HTTP2Config.StrictMaxConcurrentRequests` 在当前标准库会卡死，不能用（见 `slotTransport` 注释）。另一处是池里的连接不可再预约（流数到限见上句；以及挂起后 h2 按墙钟判 `tooIdle`、收到 GOAWAY 后 `MarkDead`、已关闭但尚未 `Close`）时，net/http 会在同一张池里重拨一条；新连接成为这一代的新身份（计 `second_conn_in_generation`），旧连接随后关闭时 `trackedConn.Close` 的身份 CAS 失败、不再换代，槽位绑定的是最近一次拨号登记的那条连接。

**写必须有上界**：`HTTP2Config.WriteByteTimeout` 在客户端取 `Timeouts.Base`、服务端取配置的 `timeout`，连接上任一次写连续该时长无进展即关闭连接。shaper 每条流一个，写记录先按流攒批，最终都排进该连接唯一的 HTTP/2 写循环；一个停住的对端会把整条连接上的所有流和收尾路径一起钉住，所以连接级停写必须有超时。`WriteByteTimeout` 覆盖不到 h2 流控等待，服务端收尾另有一个预算：中继/会话结束后的 RST 与 shaper `Close` 若在 `responseTeardownGrace` 内没有完成，handler 用 `ResponseController.SetWriteDeadline` 立即复位该流。预算按收尾总时长计、不随写进展重排，超预算时仍在慢速推进的尾部同样会被截断；正常完成路径的数据已由处理循环冲刷，收尾通常只剩不足一条记录的残余。

### 2. 应用帧协议

HTTP/2 stream 内封装 app 帧（HANDSHAKE/DATA/DATAGRAM/FIN/RST/PADDING/COVER），`cipher_len:3 + ciphertext` 构成 CryptoRecord 边界。读路径由 `crypto.DecryptedReader.ReadFrame` 切记录后用 `protocol.DecodeFrame` 解帧；写路径由 `protocol.AppendFrame`/`EncodeFrames` 编码，经 `shaper` 批量加密写出。

### 3. 两阶段加密

Bootstrap 用 AES-256-GCM 加密初始握手帧（含目标地址与方法协商）；Session 用协商后的 AEAD（AES-256-GCM/ChaCha20-Poly1305），HKDF+salt 派生 C2S/S2C 独立密钥，每方向独立计数器 nonce。

### 4. 回落对抗

首个 CryptoRecord 解密/验证失败时回落成普通 HTML 首页；一旦发出 octet-stream 响应头，只能 close/RST。fallback 由 `handler.NewFallback(FallbackConfig)` 构造，在 `server.Start()` 一次性注入 `ProxyHandler`/`ProbeHandler` 与 `/` 路由；构造后只读、实例级缓存有界（条数 + 路径 key 长度上限 256B，未认证请求无法放大常驻内存），没有包级可变状态，也没有"使用前必须调用"的顺序契约（未注入时回落到内置实例）。伪装两层：

- **部署级身份**（`fallback_random.go`）：每实例用 `crypto/rand` 派生稳定身份（主题色相族、站点名/导航/页脚/`Last-Modified`）；实例内所有客户端看到同一页面（静态站行为与页缓存前提），实例间互不相同。
- **HTTP 真实性**（`fallback_http.go`、`fallback_icon.go`）：自动生成模式补齐 `Content-Length`/`Last-Modified`/`ETag`（nginx 的 `"<hex mtime>-<hex size>"` 形态）/`Accept-Ranges`，条件请求 304；Range 按 nginx 的解析器与应答形状对齐——单位大小写不敏感、多区间回 `multipart/byteranges`（分隔串为 nginx 的递增临时编号）、语法错误与全区间越界回 416、`If-Range` 日期必须与 `Last-Modified` 精确相等。条件请求与 Range 都只对 GET/HEAD 且会得到 200 的请求生效（对 POST 回 304/206 既违反 RFC 9110 §15.4.5，也是真实静态站不会有的应答），GET/HEAD/POST 之外的方法统一回 405（对所有路径一致，不会让某个端点显得特殊）；实体头按 nginx 过滤器的边界发出，`Accept-Ranges` 只出现在 200 上（没有 Range 或 Range 被忽略），404 错误页不带 `Accept-Ranges`/`ETag`/`Last-Modified`。页面头部声明的 `/favicon-<token>.ico` 由部署种子生成真实 ICO（`/favicon.ico` 同图）。目录/自定义/反代三种模式不受影响。

**未认证失败必须共用同一张回退页**：缺 `x-es`、格式错误、首记录解密失败与 salt 重放都返回这张页面（重放因此与"没有密钥"逐字节一致），只有已被证明持有主密钥的拒绝（端点/方法/目标不匹配，404/405/400）或 nginx 对同类请求同样会给出的应答（停滞请求体 408、持续超限 429）才用真实状态码。真实状态码也必须按 nginx 默认错误页作答（`Server: nginx` + 最小 HTML）：空 body 或缺 `Server` 头本身就是单请求可识别的特征。salt 记录必须在首记录解出之后才写入，否则停滞请求体得到的 408 会让同一 salt 的第二次请求变成回退页。任何"同一请求第一次 200、第二次 400"式的状态机差异都能在两个请求内识别出服务端实现。

自动生成模式对未知路径的 200/404 选择仍按 `Accept` 区分：客户端探测依赖"200 + 非 octet-stream"得出"服务端不支持探测"的永久结论，改成一律 404 需要同步改客户端（`transport/connpool/probe.go`）。

### 5. 端点

`POST /v3/tcp`、`/v3/udp`、`/v3/icmp`（强制 HTTP/2），其余路径返回 fallback HTML（允许 HTTP/1.1）。`/v3/probe`（GET/POST，支持 `?mult=N`，缺省/非法/非正按 1、上限 8）返回启动时预生成随机数据的 N 倍（默认 128KB，即最大 1MB），需 `x-es` 能力令牌（master key 派生），供客户端探测 slot 连接的真实下载速度与 h3 升级的 h2/h3 路径质量。载荷长度由服务端单独决定（默认 128KB，按「载荷/降级阈值 ≈ 1.6s ≪ 探测超时」定尺寸，改阈值或超时需重算），客户端只把 64KB–1MB 的 `application/octet-stream` 当载荷身份护栏，因此调整尺寸不需要客户端同步发版；声明的长度只用于截断判定。长度不可测（流式响应）时探测只退避、不下结论；载荷超出超时内可送达量时，截断判定让位于超时，结论改按已送达字节的速率给出。

### 6. 服务端与证书

需要 sudo（443 + ICMP）；证书用 certmagic ACME 或手动文件。ACME 标识符可以是域名或公网 IPv4：IP 证书（RFC 8738）必须短生命周期，`manageCert` 对 IP 显式请求 `shortlived` profile；它只能用 tls-alpn-01（dns-01 被禁止），因此公网 443 在签发与续期时必须可达。客户端侧 IP 分支跳过预解析/pinning，uTLS 不发 SNI、按 IP SAN 校验，**`sn` 必须留空**。

监听 socket 固定不开 MPTCP：`server.listenTCP` 显式 `SetMultipathTCP(false)`，`go.mod` 的 `godebug multipathtcp=0` 兜住其余监听器（pprof、客户端本地端口）。Go 1.24+ 默认给 listen socket 开 MPTCP，而 MPTCP 监听面是内核 TCP 漏洞（如 CVE-2026-98432）的利用入口，本服务端也没有 MPTCP 客户端；**不要**为了提高吞吐去掉这两处。

### 7. SSRF 防护与 DNS pinning

服务端握手阶段解析 HANDSHAKE target（host→地址带 4×基础超时的短缓存，默认 120s；同一主机的并发流合并成一次解析），任一地址落在 LAN/私有/保留段即 400，并把解析结果传给拨号路径；拨号只拨这些已校验字面 IP，不再解析域名，因此 SSRF 检查与实际连接使用同一次解析，DNS-rebinding 无法翻转答案。next proxy 路径仍把域名交给上游解析（被墙域名依赖它），属已接受的残余风险。

### 8. 流量整形

`shaper` 把帧分批打包为 CryptoRecord，填充到固定档位（128/512/1500 字节），按预算比例注入 COVER 帧，批处理窗口客户端默认 3ms、服务端下行默认 1ms。

### 9. 双向中继

`relay.Bidirectional` 共享空闲计时器，关闭时回调 exactly once；带 stall 检测与流量统计。

### 10. 统计

`stats` 维护全局原子计数器（streams/bytes/RTT/DNS 命中/fallback 等），经 HTTP 代理端口的 `/stats` 暴露（与 `/tun` 共用回环守卫）；计数器由 `counters`/`derivedCounters` 表驱动 Reset/Collect，漏登记会被测试拦住。

### 11. NextProxy

`server/nextproxy` 从 DNS 响应提取 CNAME 与解析 IP，动态加入代理列表。

### 12. 开机网络未就绪时的启动韧性

服务端域名预解析失败（`resolveServerDomain`）不是致命错误：进程照常启动并监听本地端口，降级为启动警告（`ErrServerDomainUnresolved`）；`retryServerDomain` 指数退避重试直到成功或 `Core.Stop`，每次重试前 `dns.ResetResolveState()` 清内置 DNS 熔断与系统 DNS 发现缓存，否则恢复要延迟数分钟。成功后关闭 `ServerDomainReady` 并把地址交给客户端（`publishServerIPs` → `SetServerIPs`）：拨服务端域名时优先拨这些 IP（TLS 仍用原域名）；单次失败只把本次拨号回退给系统解析器，不丢弃预解析结果（服务端换 IP 时先试一次再回退）。预解析的三层超时集中在 `client/dns/timeouts.go`（`dnsQueryTimeout`/`ResolveItemTimeout`/`PreResolveTimeout`，并预留 `WithSystemDNSFallbackReserve`）。TUN 以 `ServerDomainReady` 为前提（`canStartTunNow`）：未就绪不启动（避免解析递归/缺网关），网络恢复后由用户手动开启；`RefreshServerIPV6` 在启用前补齐服务器 IPv6。helper 路径在预解析之前先 `dns.ResetResolveState()`：上一次网络里"成功过"的解析器在当前网络可能不可达，而 `PreferredSystemDNS` 按首次成功顺序取值，不作废就会把死地址写进 TUN 的系统 DNS（直连/Windows 路径不预解析，也没有这次作废）。依赖与调参在派发 goroutine 前捕获（`serverDomainRetry`）。

### 13. 配置快照与运行期状态分离

`App.cfg` 是 `atomic.Pointer[ClientConfig]` 指向的不可变快照：菜单改动走 `App.updateConfig`（克隆→改→CAS），启动/切换用 `App.adoptConfig` 整体换装，只把快照交给新会话。运行期状态不进配置：TUN 是否生效由 `Client.SetTunMode`（`tunMode atomic.Bool`）告知，`local.enable_tun2socks` 只是"下次启动的偏好"（`client.New` 用它播种，`App.Start` 决定本会话后再覆盖）。服务器切换事务在 `App.restartServiceInSequence`；托盘只通过 `appUI` 读"系统代理/TUN 菜单"两个勾选状态，`session.run` 串行化"停→起/回滚"。

### 14. 挂起复核：离差只产生嫌疑，在飞连接的判死必须一次真实往返

睡眠/VM 暂停会静默丢连接（NAT 过期，两端都以为活着），而 net/http 的空闲回收只作用于无活跃流的连接，常驻流（push/mtalk/DERP）会把死连接一直当作可用。判据是**墙钟推进减单调钟推进**（Go 单调钟在挂起期间冻结；ticker 实到间隔测不到）。三条不可动摇：

1. `suspendSampler` 只存一个标量 `suspendOffset`（墙钟 UnixNano − 单调读数）；存两个读数会在并发采样时撕裂成负离差。
2. 健康循环与开流路径共享同一采样器（`slotLifecycle.suspend`/`observeSuspend`），CAS 同时推进基线并认领观测，保证"一次挂起恰好一个观测者"；开流路径的采样不可省略（实测醒来后第一个开流常在 0.0s，早于健康周期）。
3. 吞吐基线重置走事件号（`suspendEvents`/`resetSamplingOnSuspend`），`lastHeavy` 只由健康循环写。

阈值 `SuspendDivergenceThreshold` 不判死在飞连接：空闲且已越过 net/http 空闲阈值（`IdleConnTimeout`）的连接直接退役——h2 用墙钟判 `tooIdle`，睡眠跳变后它们不可能再被复用，留着只会让下一次开流在同一代里再拨一条；其余有连接的槽位标记 `reverify`，判死在开流路径：`reverifySlot` 用一次 `HEAD /v3/probe`（`SuspendReverifyTimeout`）复核，活了复用，不通才按身份 CAS 失效；无法判定（无探测令牌）时保守放行。复核期间 net/http 若在同一代里换了新连接（池里拿不到能再预约一条流的连接就会重拨：流数到限、`tooIdle`、GOAWAY 后 `MarkDead` 都会），失效的 CAS 落空，而这次 HEAD 通常正是由新连接应答的（同代本来就有两条连接时，它可能落在旧的那条上，`probe.alive` 的前后比对看不出，属已知限制），槽位已自愈，保留直接放行。判活要剥掉调用方取消（否则本地关流会误杀健康连接）；失效只针对复核开始时的那一代；启发式本身有假阳性（NTP 跳变、VM 快照、含睡眠的单调钟），所以只能产生嫌疑。连带失败（`errClientConnForceClosed`）在 `isTransientStreamError` 归为瞬时错误记 Debug。

### 15. 规则解析与匹配只有一份实现

`rule` 包是"规则文件 → 匹配集合"的唯一入口，`client/router` 的 `direct_file`/`proxy_file` 与 `server/nextproxy` 的 `next_proxy_file` 都用它。`rule.Set` 同时持有 IP/CIDR/域名/glob/regexp 四类条目并自带锁（`MatchHost`/`MatchHostKind`/`HasDomain`/`AddIP`/`AddDomain`），router 的 `customDirect`/`customProxy` 各只是一个 `*rule.Set`。

归一化只有三个函数：匹配侧 `NormalizeHost`（去端口/尾点/小写）与 `canonicalIP`（IPv4-mapped 折叠），解析侧 `normalizeDomainKey`。DNS 缓存以小写为键、qname 带尾点、拨号目标是 `host:port`，三者必须在匹配前收敛成同一形态，否则会"命中缓存却路由到不同分支"。glob 与 `regexp:` 一律 `(?i)`（DNS 名大小写不敏感）。解析错误不静默：`ParseFile` 返回带行号的 `*rule.Error`，客户端只记启动告警（`CustomFileError`，内置规则仍生效），服务端 `next_proxy_file` 直接启动失败。`DomainSet` 承担内置 geosite 列表，`GeoSite` 只是别名。空行与 `#` 开头的整行在 `ParseLines` 里无条件跳过：`#` 不可能出现在合法规则开头，跳过不改变任何现有配置的语义；做成调用方可选的开关只会让漏传变成静默垃圾规则。**不支持行尾注释**（`#` 在正则/glob 里可能合法）：整行会作为一条永不命中的规则留在集合里（含 `*` 的走 glob、带 `regexp:` 前缀的走正则，其余走域名兜底）。

### 16. DNS 路由按 QNAME 决定，而不是按解析器地址

服务端 UDP 会话目标是解析器，但"直连还是走下一级代理"只有 QNAME 知道：目标是 53 端口的会话**推迟拨号**（`dnsSession=true` 时不拨，出站连接在第一条查询时建立）。DNS 部分集中在 `server/handler/udp_dns.go`，`udp.go` 只保留中继，两者只通过 `isDNSPort`/`observeDNSFrame`/`dialRoute` 交互；路由判定复用 next proxy（`routeForDomain` → `ShouldProxy`），`enable_udp=false` 时命中的域名退回直连。判定"是查询"不看 qtype（HTTPS/SVCB 等现代查询同样参与路由），A/AAAA 限制只用于缓存与答案学习；否则只发 HTTPS 记录的域名会绕过 next proxy。

同一会话路由可能变化：客户端把同一 socket 发往同一解析器的查询复用到同一条流（交换键是"来源地址 + 上游 + 应答目标"，与域名无关），因此一条服务端会话可能先后承载两个域名。`rebindRoute` **先按新路由拨号，成功后才替换连接**（失败保留旧连接，同一帧只拨一次；`conn`/`connRoute` 在 `installUpstream` 同一临界区替换，`closeUpstream` 一起清空），并为新连接补一个读取 goroutine（连接作为参数传入），"一条连接一个 reader"是结构性保证；旧连接之后报出的错误不会误杀新连接。重绑失败进入 `rebindCooldown`（10s），窗口内复用旧连接，在飞查询由客户端重试。`[UDP_DNS]` 的 `via_next_proxy` 是实际出站路径（重绑失败另带 `route_changed`/`route_pending`）；首拨失败没有连接日志，QNAME 由错误包装带进结果日志，重绑失败的 Warn 自带 `domain`。`[UDP] upstream connected` 按路由分字段：代理地址记 `proxy`、直连对端记 `remote`，DNS 会话带 `domain`。DNS over TCP 无需单独处理：它到服务端就是一个 UDP 数据报（`tcpDNSSession.resolveProxy` 复用代理 UDP 交换）。ICMP 不受影响。

### 17. DNS 拦截：判定与执行各一份，投递模型两份

`client/proxy` 的 DNS 拦截三层：①判定 `dnsInterceptor.plan` → `dnsPlan`（Block/IPv6 空应答/缓存命中/直连/代理），UDP/TCP 共用；②执行 `dns_exec.go`：`executeSync` 处理四条同步分支，`prepareProxied` 钳制 EDNS0 并封包，`finishProxied` 是代理应答的唯一后处理入口（规范化 EDNS0 → 按 ipv6 策略剥离 AAAA → 写缓存 → 记录 → 学习域名），`postProcessProxied` 只是字节流包装（UDP 改动后必须重新 Pack）；③投递：UDP 异步（`udpPool.receiveLoop` + `onData`），TCP 同步（`waitResponse` 阻塞）。投递模型不许合并（UDP 阻塞会丢多应答/重传语义）。代理 DNS 的应答读空闲超时用 `time.AfterFunc`：回调一旦开始执行，`Reset` 无法取消它，因此回调必须回看最近一次收到数据的时间，否则会把刚活跃的交换关掉（后续 `Send` 得到 `ErrClosed`，查询被静默丢弃）。缓存只接受 A/AAAA：Answer 里出现与 Question 同类型的 RR 才算正应答并按最小 TTL 加抖动；NODATA/NXDOMAIN 按 RFC 2308 取权威段 SOA 的 `min(TTL, MINIMUM)` 并封顶 5 分钟，无 SOA、其它 Rcode 或 TC=1 的截断应答不缓存，避免把临时无记录、CNAME-only NODATA 或截断结果变成负缓存。IPv6 被禁用（含 auto 尚无 IPv6）时，AAAA 查询在本地直接返回 NOERROR/NODATA，不走上游也不写缓存。

### 18. DNS 熔断判定只有一处

`client/dns/builtin.go` 的 `BuiltinRouteFor(hasFailover func() bool)` 返回三个互斥状态（`BuiltinRouteFirst`/`BuiltinRouteSkip`/`BuiltinRouteRetry`）。必须是三态：两个布尔时"熔断中但无兜底"与"健康"无法区分，"无视冷却重试"分支不可达。`hasFailover` 必须是惰性函数值：提前求值会让健康路径每次预解析都付一次系统 DNS 发现（darwin `networksetup` 约 48ms）。三条调用路径（`QueryWithBuiltinFirst`、`Cache.PrePopulateWithFallback`、`client.resolveServerIPV6`）共享判定但各自保留循环，因为调度与预算模型不同。唯一规则：**只有存在系统 DNS 兜底时才熔断内置池**（无兜底时熔断等于彻底中断，Android 上系统 DNS 不可见）；熔断已置位但当前无兜底时无视冷却，仍试内置池。

系统 DNS 发现缓存（`client/dns/system.go`，TTL 5 分钟，失败结果同样缓存）由失败驱动失效，判据只放在 `QueryWithBuiltinFirst`：`try` 的系统分支返回错误时调用一次 `invalidate`，按 5 秒节流丢弃缓存、重新发现。节流锚在**上次作废**而不是发现时间——缓存刚过期时换 WAN，发现与失败落在同一次查询里，锚在发现时间会把最该生效的那次作废吞掉。什么算"答过"由各调用方的 `try` 定义：转发路径要求权威 rcode（`NOERROR`/`NXDOMAIN` 才算），代理直连路径任何应答都算（它只在 `reqServer` 不可用时才走到这条兜底，`SERVFAIL` 不会触发失效）。转发路径的判据必须是"没有权威应答"而不是"没有正应答"——上游回 NXDOMAIN 是正常应答，既不能改写（`handleDNS` 的 `SetReply` 会把 Rcode 重置成 NOERROR，必须先存后写回），也不能当换网信号，否则 LAN 里每个不存在的域名都会作废一次缓存、spawn 一次发现并持有 `systemDNS` 的锁。这是换 WAN 后唯一的失效信号——缓存里可能仍是上一个网络的解析器，没有它就要等满 5 分钟；作废只清列表，不动熔断冷却，否则封 53 的网络上每条查询都会先超时探一遍内置池。另两条共享判定的路径（`Cache.PrePopulateWithFallback`、`client.resolveServerIPV6`）不做失效，由启动与启用 TUN 前的 `ResetResolveState` 覆盖。

### 19. forward DNS 只服务路由器透明代理，且必须与 TUN 同开

`local.enable_forward_dns` 唯一的适用场景是"easyss 装在路由器上做透明代理"：LAN 设备把网关与 DNS 都指向这台主机，但发给路由器自身的查询由内核本地投递，永远不会进 TUN。`client/dns.ForwardServer` 因此在本机所有网卡（UDP 53）上接住这些查询、向上游再发一次——上游取 `config.DirectDNSServers`（全部失败时回退系统 DNS）；内置池是公网解析器，地址落在 TUN 的默认路由内，查询于是**重新进入 TUN**，经 tun2socks 到本机 SOCKS5，再由 `client/proxy` 的 DNS 拦截按 QNAME 分流（屏蔽/缓存/直连/代理）。转发器自己不做屏蔽与缓存，那些语义只属于拦截层：它只是"把 LAN 的查询送回隧道"的那一跳。

所以 TUN 是硬前提而不是优化项：没有 TUN 时同样的查询只能从物理网卡直连解析（DNS 泄漏），LAN 还会拿到与被代理流量不一致的答案。启动期只校验结构性前提：`runner.validateLocalEndpoints` 在任何监听器绑定之前拒绝 `enable_forward_dns` 缺本地 SOCKS5 入口（`socks_port <= 0`）的配置（`runner.ErrForwardDNSRequiresSocks`，托盘有对应提示）。`enable_tun2socks` 刻意不参与该校验——托盘切换服务器/重启核心时会先把它临时置 false（`App.restartServiceInSequence`），按配置项校验会把正常重启打成配置错误。TUN 只由运行期闸门把关：`dns.ForwardServer` 每条查询现读 `client.Client.TunForwardingEnabled`，不成立时回 REFUSED 而不是降级。该状态由 `session.tunActive` 发布：`Manager.Start()` 返回后才置位（helper 路径下路由由 helper 先装，因此不能拿"路由已就位"当判据；start 前、拆除开始后都必须为 false）。它与直连拨号器的 `client.Client.TunModeEnabled` **不能合并**：后者是"路由表可能指向 TUN"，必须从 adopt 起为 true、拆除删完路由才清，两个状态的安全方向相反（拨号器宁可绑定，DNS 闸门宁可拒答），共用一个开关会让 TUN 启停窗口里的直连拨号丢掉接口绑定、回环进隧道。监听器在 TUN 之前绑定、托盘又能在运行中关掉 TUN，运行期这一层不可省。gomobile 绑定没有这层会话，`mobile.Start` 直接拒绝 `enable_forward_dns`。

监听地址固定 `:53` 全网卡（`runner.defaultOptions`），回环会让 LAN 设备够不到；绑定在 `runner.Run` 里同步完成，端口被 dnsmasq/systemd-resolved 占用时直接启动失败。只有 UDP：LAN 客户端因截断应答改用 TCP 53 重试的查询无人应答（需要时让 dnsmasq 承接 TCP 再转发）。系统 DNS 兜底必须过滤掉会打回自己的条目（环回、本机网卡地址 + 同端口），否则查询递归回自身。
