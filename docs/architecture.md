# Easyss 架构与接口契约

本文件只记录稳定的模块边界、公开接口与跨包约束；具体算法、阈值、内部字段和日志格式以代码和测试为准。目录与构建命令见 [AGENTS.md](../AGENTS.md)，平台与 TUN 约束见 [platform.md](platform.md)。

## 配置相关

- 配置入口是 `client/config.ClientConfig` 和 `server/config.FileConfig`。完整、简化与旧版格式在加载时归一化并校验，不回写配置文件；默认值和派生值只在配置层计算，运行期只使用归一化后的结果。`log.Config`、`shaper.Config` 由两端共享，`timeout` 和 TUN MTU 也各只有一个归一化入口。未配置 `http_port` 时由 `socks_port` 推导；只配置 HTTP 入口而没有本地 SOCKS5 入口应启动失败。
- 服务端配置以 `server.host`（ACME 标识符/证书身份）、`server.port`、可选 `server.bind` 描述监听；客户端用 `servers[].host` + `port`，`host` 不含端口。`servers[].name` 只用于展示。证书支持手工证书/私钥与 ACME；ACME 接受域名或公网 IPv4。IP 地址部署时 `sn` 必须留空，TLS 按 IP SAN 校验且不发送 SNI。
- 服务端 `transport.h3_enabled` 未配置时默认开启，显式 `false` 关闭；默认开启但 h3 初始化失败时记 WARN 并降级为仅 TCP，显式 `true` 时启动失败。h3 实际就绪后才挂 `Alt-Svc`。
- 本地 SOCKS5/HTTP 地址由 `util` 统一生成，监听方与消费方不得各自拼接。用户名和密码同时配置才启用代理鉴权，回环来源免鉴权；`bind_all` 且未鉴权必须告警。`/tun`、`/stats` 只接受回环来源，并校验 `Host` 为匹配监听端口的回环 IP。
- 口令强度由服务端最终把关，客户端只做提示；示例配置不得包含可直接使用的默认口令。

## 客户端与传输

- `App` 持有不可变配置快照和串行化的服务生命周期；实际 TUN 状态等运行期信息不能写回配置。服务器切换的停止、启动与回滚由同一路径串行处理，托盘只读会话状态。
- 服务端域名预解析失败不阻止进程监听和重试；TUN 启动以预解析就绪为前提。重试和 helper 启动前需清 DNS 熔断/发现缓存；拨号优先使用预解析 IP，TLS 仍用原域名。
- `transport` 包定义 `Transport`（`Open`/`CloseIdle`/`Stats`/`Close`）与 `Stream`、`Attempt` 接口：`Stream` 只含数据面读写、半关闭与关闭；`Attempt` 在 `Stream` 之上暴露 bootstrap 标记、响应等待、判活、排空提示与 `Abort(AbortDisposition)`。`ClassifyDelivery` 将 bootstrap 失败归类为 `DeliveryOutcome`，由 `client/session` 决定安全重试；`client/proxy` 只做接入、加密读写、整形与中继。诊断快照类型归属 `transport/diag`，`TransportStats` 只持有核心统计与诊断快照引用。
- 传输生命周期只由 `transport/genpool` 与各协议适配器承担。`genpool` 的逻辑代是容量和回收单位：supervisor 在单把锁内拥有当前代、租约、拨号准入、期限和关闭状态；`Acquire` 与封存原子，租约固定绑定一代直到适配器 `RoundTrip` 返回且响应体读完或关闭；`Retire` 只停止新租约并让旧租约自然排空，租约归零后适配器 `Close` 恰调用一次；停服强制关闭全部代并等待 `Done`。空闲、寿命或字节预算到期只封存当前代，后继代承接新流。适配器完整拥有物理连接、同代重拨、QUIC socket 与拥塞控制器；上层不接收物理连接身份，也不按单条连接关闭、重拨或故障推断代状态。`CloseIdle` 只是可忽略的即时回收提示，注入时钟的期限驱动是正常回收路径。
- 协议默认 `auto`：从 HTTP/2 起步，h3 在 h2 传输层失败时用于救援；服务端经 Alt-Svc 宣告且 `/v3/probe` 质量满足时按配置试用、保留或回退 h3。探针、冷却、升级相位与恢复任务只由 `failover` 控制器独占，使用单个管理循环与状态锁推进；结果按任务 ID 与路由戳校验，迟到结果不改变当前相位。路径恢复先原子切换新流路由并封存旧范围的代，不等待旧代物理关闭；仍承担服务的 fallback 不纳入旧范围。关闭命令错误、明确取消和未知结果不直接计为路径故障。
- h2 与 h3 适配器分别保留 uTLS/`net/http` 和 QUIC/congestion 的实现差异，每个逻辑代仍可包含适配器自行管理的多条物理连接。h3 同代 GOAWAY 重拨、旧连接排空和每条 QUIC 连接的拥塞状态不向调度层暴露。`Attempt.ConnAlive` 通过同一逻辑代提交 `HEAD /v3/probe` 判断往返可用性，探测预算耗尽或未配置令牌时返回 unknown；它不声称识别某条物理连接。`Abort` 只作为可选的逻辑代封存提示，不关闭同代其他租约流，也不承担路径故障裁决。连接健康只来自探针、成功/失败的请求结果及明确的拨号/协议错误；h2 不再维护逐流帧证据或连接终态裁决。槽位回收、退出与适配器 `Close` 均不得在生命周期锁内执行。
- `/stats` 默认省略 `recent_grow_events`，仅在 `detail` 解析为真（如 `?detail=1`）时返回；h2/h3 的事件合并后按时间最新在前，且全局最多 16 条。快照中的时间字段（`start_time`、`next_probe_at`、`trial_started_at`、`last_probe_at`、`recent_grow_events[].time`）统一按中国标准时间（UTC+8）序列化为 RFC3339，不依赖进程的 `time.Local` 或平台 tzdata；`last_probe_at`/`probe_round` 记录最近一轮探针（含故障归因探针）；日志时间使用同一固定时区。

## 协议、加密与整形

- 应用帧在 HTTP/2 或 HTTP/3 stream 内传输，类型为 `HANDSHAKE`、`DATA`、`DATAGRAM`、`FIN`、`RST`、`PADDING`、`COVER`；`CryptoRecord` 是 `cipher_len + ciphertext` 的加密记录边界。帧与记录格式属于双端线格式契约，修改时需同步两端实现和测试。
- 握手先用主密钥派生的 bootstrap 密钥（AES-256-GCM），再协商会话 AEAD；会话按方向用 HKDF 派生独立密钥和计数器 nonce。认证失败不得进入业务处理。
- `shaper` 只做分桶填充、cover 流量与批量写出，不改变帧语义；其配置和其它跨端配置共用同一类型与归一化入口。

## 服务端、端点与回落

- 业务端点是 `POST /v3/tcp`、`/v3/udp`、`/v3/icmp`，要求 HTTP/2 及以上（拒绝 HTTP/1.1）；`GET/POST /v3/probe` 需要能力令牌，成功返回 `application/octet-stream`，供路径质量探测。其余请求由 fallback 作为普通静态站/反代响应，允许 HTTP/1.1。
- fallback 的未认证失败必须共用同一张回退页，不能按失败原因泄露可区分状态；只有已证明持有主密钥的拒绝，或普通静态站也会给出的状态，才可使用真实错误码，且错误页须保持普通静态站的响应形状。自动生成页面还须保持静态站的条件请求、Range、缓存头和未知路径行为（客户端用 200 + 非 `application/octet-stream` 判定 `/v3/probe` 不存在）。`/v3/probe` 的载荷尺寸由服务端决定，客户端按媒体类型而非固定长度识别。
- 服务端在握手阶段解析并校验目标地址，成功时后续只拨已校验的 IP；解析失败时由拨号层重新解析并再次校验。两条路径都拒绝私网、环回和保留地址，避免 DNS rebinding；`next_proxy` 把域名交给上游解析是已接受的例外。

## DNS 与规则

- 客户端 DNS 拦截统一决定屏蔽、IPv6 策略、缓存、直连或代理，UDP/TCP 仅在投递方式上不同。缓存只覆盖完整、可复用的 A/AAAA 应答；IPv6 被禁用时 AAAA 在本地返回 NODATA，不走上游也不写缓存；截断、缺少权威依据或非正常 Rcode 的结果不缓存。
- 上游 DNS 路由按 QNAME 判断，不按解析器地址，也不只针对 A/AAAA。同一会话换域名时可重新选路，但先建立新连接成功后再替换旧连接。`next_proxy` 可从 DNS 应答学习域名与 IP。
- `enable_forward_dns` 只用于路由器透明代理，启动期要求存在本地 SOCKS5 入口，但不要求当时开启 TUN。转发器把 LAN 查询送回 TUN，自身不做屏蔽或缓存；只有 TUN 正在转发时才应答，否则返回 REFUSED。它的系统 DNS 回退必须排除自身以免递归；移动端没有 TUN 会话，应拒绝该选项。
- 内置 DNS 熔断只在存在系统 DNS 兜底时跳过内置池；网络变化后要能丢弃旧的系统 DNS 发现结果，重新发现当前可用的解析器。
- 规则解析与匹配集中在 `rule`，同时支持 IP/CIDR、域名、glob 和 regexp，由客户端路由与服务端 `next_proxy` 共用。只跳过整行 `#` 注释，不支持行尾注释；解析错误须带行号：客户端告警并保留内置规则，服务端非法 `next_proxy_file` 直接启动失败。
