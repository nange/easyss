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
- `transport` 包定义 `Transport`（`Open`/`CloseIdle`/`Stats`/`Close`）与 `Stream`、`Attempt` 接口：`Stream` 只含数据面读写、半关闭与关闭；`Attempt` 在 `Stream` 之上暴露 bootstrap 标记、响应等待、判活、排空提示与 `Abort(AbortDisposition)`。`ClassifyDelivery` 将 bootstrap 失败归类为 `DeliveryOutcome`，由 `client/session` 决定安全重试；`client/proxy` 只做接入、本地协议与中继，握手后的记录加密、整形和语义帧过滤由 `tunnel` 组合。诊断快照类型归属 `transport/diag`，`TransportStats` 只持有核心统计与诊断快照引用。
- `client.Client` 只暴露运行能力：有效加密方法、会话 opener、传输统计、路由/拨号与 TUN 查询；密钥和底层 transport 不离开 Client。TUN 运行期状态只有 `Off`/`Armed`/`Forwarding`，只允许相邻转换，`Forwarding` 必须从 `Armed` 进入。
- 传输生命周期只由 `transport/genpool` 与各协议适配器承担。`genpool` 的逻辑代是容量、回收和物理连接单位：**一代只允许一条物理连接，禁止代内第二次拨号或透明重拨**；supervisor 在单把锁内拥有当前代、租约、拨号准入、期限、总存活代上限与关闭状态。`Acquire` 与封存原子，租约固定绑定一代直到适配器 `RoundTrip` 返回且响应体读完或关闭；`Retire` 只停止新租约并让旧租约自然排空，租约归零后适配器 `Close` 恰调用一次；停服强制关闭全部代并等待 `Done`。空闲、寿命或字节预算到期只封存当前代，后继代承接新流；适配器标记 `Available=false` 的代不再发新租约。`MaxLiveGenerations` 同时统计 active、draining 与 closing 的普通代，达到硬上限后新请求等待容量，不继续拨号；计划轮换要封存池里唯一可接新流的活跃代、而存活代已达上限无法创建后继时，封存延后，该代继续接流，等旧代排空腾出名额后再轮换（空闲回收与不可用/退役封存不延后）；单飞探针创建临时代，确认成功前不参与普通业务调度，成功后若普通活跃代已满或超过存活上限就立即退役，不把额外连接留作正常代。`CloseIdle` 只是可忽略的即时回收提示，注入时钟的期限驱动是正常回收路径。
- 计划轮换在 h2/h3 共用同一语义（h3 的空闲回收与 h2 一致，轮换寿命为 h2 的 2 倍）：空闲、寿命或字节预算到期封存当前代，后继代承接新流，旧代在租约归零后关闭；`/stats` 将已封存代显示为 `expiring`（可与 `heavy`/`degraded` 组合），它不是独立调度状态；已封存代上仍未结束的业务流目标另报：h3 写 `h3_expiring_targets`（元素 `<index>:<target>`），h2 写 `h2_expiring_targets`（元素 `<pool>:<index>:<target>`，pool 为 priority/bulk）；同一目标多条流重复列出，无此类流时字段省略。h2 额外启用 heavy/degraded 软调度：单条业务流累计读写达到 1MB，或达到 300KB 且存活至少 5 秒，就把所在代标记为 heavy；新流优先使用非 heavy 且未 degraded 的活跃代，有余量时增长新代，达到容量上限时 heavy 仍可回退复用。degraded 只评估承载 heavy 流的 h2 代：按读取事件采样下行吞吐，仅当相邻样本间隔在 5–10 秒时计入，连续 3 个周期低于 80KB/s 只产生怀疑；随后在同一代连接上 GET `/v3/probe` 下载服务端预生成载荷并测响应体 goodput。探测 fast 不降级，进入静默窗口并暂停停滞检查，直到新的读取事件重新启动采样；连续 2 次 slow 才确认并封存该代，旧流继续、最后一个租约释放后退役；无结论按退避重试。收到合法探测响应后，超时或未读完载荷按 slow，完整载荷才按 goodput 判 fast/slow；非 EOF 的读取错误仍按无结论处理。读取长间隔重设基线；尚未被 fast 探测确认时，同一代仍有 heavy 流的情况下由定时检查发现无读事件的停滞并触发同一主动确认。探测不可用或服务端不支持时不自动 degraded，只保留 heavy 隔离。degraded 不触发路径探针、不切 h3；业务新流不会选择 degraded 代，容量不足时等待而不是复用 degraded 连接。另外，同一代在本轮 heavy 采样中先见到 ≥256KiB/s 的健康吞吐后，连续 2 个周期低于 256KiB/s 时才派发可选接口 `transport.SlowEvidenceNotifier` 的 slow 疑似通知，供上层自己的成对质量探针确认；同代探针确认 degraded 时派发同一接口的 degraded 通知。两类通知都不构成故障结论、不改变 degraded 封存与调度：degraded 的 80KiB/s 封存判定与上面的 3 周期/2 次 slow 确认保持不变。h3 不启用 heavy/degraded，继续使用 QUIC 自身拥塞控制。
- 协议默认 `auto`：从 HTTP/2 起步，启动后按服务端 Alt-Svc 与 `/v3/probe` 质量做一次成对判定；升级到 h3 后不再周期复核，仅 h3 不可用时经故障归因探测回退，h2 判死时由 h3 救援。判定保持 h2 时，off 常态只周期测 h2，h2 goodput 低于 256KiB/s 或探针失败才在同一探针任务内追加 h3（单轮 h2 结果落在 180–256KiB/s 抖动带时先补测一轮单次 512KiB、不预热的 h2 质量探针，两轮都低于 256KiB/s 才按慢处理并取两轮较高 goodput；带外不补测），h3 达到质量条件则试用升级。h2 上报的慢证据（先见健康吞吐后被动采样连续 2 个周期低于 256KiB/s 的 suspect，或同代探针确认的 degraded）经 `transport.SlowEvidenceNotifier` 触发一轮立即发起的成对质量复测（不等常态排期、绕过空闲门控）；疑似证据由这轮复测自行确认，同一段劣化只触发一次；h2 质量探针达到 256KiB/s 后清除 ack，但慢证据另有固定 5 分钟冷却，冷却期内即使 ack 已清除也不会再次触发，真实流失败探针的 30 秒最小间隔不受影响。h2 `Open` 拿到探针确认的 `ErrPathUnavailable` 时，会在当前请求内按新路由尝试 h3 救援（此时尚未写出 bootstrap），不把失败留给下一次请求；其他错误不切换。h3 升级路径（trial/upgraded）下，HTTP 408 或连接所有者确认的 h3 连接级故障不视为成功：408 封存当前连接代并直接请求故障归因探针，已建立流上的连接故障独立于首结果 one-shot 上报，避免单条流成功掩盖持续半失效。探针、冷却、升级相位与恢复任务只由 `failover` 控制器独占，使用单个管理循环与状态锁推进；结果按任务 ID 与路由戳校验，迟到结果不改变当前相位。路径恢复先原子切换新流路由并封存旧范围的代，不等待旧代物理关闭；仍承担服务的 fallback 不纳入旧范围。关闭命令错误、明确取消和未知结果不直接计为路径故障。
- 连接级错误只让当前代不可用并触发一次路径确认探针，不直接产生路径故障结论。每个 `genpool.Transport` 同时只允许一个确认探针；探针必须创建全新的一代，不能复用刚失败的代。探针可达则恢复健康，容量允许时保留新代，否则退役；探针不可达才进入 `Down`，此后普通 `Open` 返回 `ErrPathUnavailable`，只允许路径门自身的退避恢复探针，或 `failover` 经可选接口 `transport.PathConfirmer.ConfirmPath` 触发的确认探针继续建代；后者由 failover 的恢复退避/冷却节奏约束，在 `Down`/`Cooldown` 时会跳过路径门自身的退避计时立即发起或加入一次确认探针，确认可达后再用探针流确认服务端响应，不把路径门的本地拒绝计作探测失败。未配置探针令牌时退化为有界冷却，只限制建代速率，不返回 `ErrPathUnavailable`。路径门自身的退避从 5 秒起翻倍至 60 秒，只有稳定健康 30 秒后才复位。`failover` 只在 h2 `Open`、写错误或 `Abort` 给出 `ErrPathUnavailable`（或底层尝试已明确处理并确认）时判 h2 不可用，不消费普通 `ConnectionFailureError` 直接切路径；内部拨号预算到期同样只触发传输层探针确认，不绕过确认直接切路径。
- h2 与 h3 适配器分别保留 uTLS/`net/http` 和 QUIC/congestion 的实现差异；两者都用一次性拨号闸门拒绝同代第二条物理连接。`net/http` 的透明重试仍可能尝试第二次拨号，但闸门返回 `ErrPoolRetired`，由会话层换新代处理；h2 禁用标准库独立 `IdleConnTimeout`，连接关闭只由代 owner 驱动。h3 的 `http3.Transport` 同代重拨同样被拒绝，已结束或失败的代标记 `Available=false`，其旧连接上的在飞流自然排空。`Attempt.ConnAlive` 通过同一代提交 `HEAD /v3/probe` 判断往返可用性；由于一代只有一条物理连接，它不再需要识别代内替代连接。`AbortUnresponsive` 只封存本代，不触发路径确认；`AbortDead` 才报告一次连接级故障并由传输层触发路径确认探针。只有探针已确认路径不可用时才返回 handled=true；其余情况返回 false，由调用方按未处理收尾。代回收、退出与适配器 `Close` 均不得在生命周期锁内执行。
- `/stats` 默认省略 `recent_grow_events`，仅在 `detail` 解析为真（如 `?detail=1`）时返回；h2/h3 的事件合并后按时间最新在前，且全局最多 16 条。快照中的时间字段（`start_time`、`next_probe_at`、`trial_started_at`、`last_probe_at`、`recent_grow_events[].time`）统一按中国标准时间（UTC+8）序列化为 RFC3339，不依赖进程的 `time.Local` 或平台 tzdata；`last_probe_at`/`probe_round` 记录最近一轮探针（含故障归因探针）；日志时间使用同一固定时区。`h3_upgrade.next_probe_at` 是下一次质量探针的排期，到点仍受空闲门控约束，不保证必然发起；`h3_upgrade.probe_mode` 与它同源描述该轮形态：`h2_only`（只测 h2，当前不允许测 h3）、`h2_then_h3_if_degraded`（先测 h2，失败或 goodput 低于阈值才追加 h3）、`h2_h3_paired`（h2/h3 成对测量）；没有未来排期时两者同时省略。

## 协议、加密与整形

- 应用帧在 HTTP/2 或 HTTP/3 stream 内传输，类型为 `HANDSHAKE`、`DATA`、`DATAGRAM`、`FIN`、`RST`、`PADDING`、`COVER`；`CryptoRecord` 是 `cipher_len + ciphertext` 的加密记录边界。帧与记录格式属于双端线格式契约，修改时需同步两端实现和测试。
- 握手先用主密钥派生的 bootstrap 密钥（AES-256-GCM），再协商会话 AEAD；会话按方向用 HKDF 派生独立密钥和计数器 nonce。认证失败不得进入业务处理。
- 握手完成后的应用帧流由 `tunnel` 独占：调用方只收发语义帧（`DATA`/`DATAGRAM`/`FIN`/`RST`），`PADDING`/`COVER` 在内部过滤，并按 TCP/UDP/ICMP 校验帧类型；`Authenticated` 报告是否已成功认证过记录。关闭写入器会 flush 并等待已分配写入，关闭底层流负责解除阻塞，两者是独立动作。`StreamKeys` 按 phase、direction 与读写角色一次性占用，重复构造同一计数器返回错误。
- `shaper` 只做分桶填充、cover 流量与批量写出，不改变帧语义；其配置和其它跨端配置共用同一类型与归一化入口。

## 服务端、端点与回落

- 业务端点是 `POST /v3/tcp`、`/v3/udp`、`/v3/icmp`，要求 HTTP/2 及以上（拒绝 HTTP/1.1）；`GET/POST /v3/probe` 需要能力令牌，成功返回 `application/octet-stream`，供路径质量探测。其余请求由 fallback 作为普通静态站/反代响应，允许 HTTP/1.1。HTTP 服务端在 TCP 与 H3 入口统一发送 `Server: Caddy`；H1、H2、H3 的请求头大小配置均为 Caddy 默认的 16KiB，Go 对 H1/H2 附加的协议余量保持不变。
- fallback 对同一路径的未认证失败必须共用同一响应，不能按失败原因泄露可区分状态；只有已证明持有主密钥的拒绝，或普通静态站也会给出的状态，才可使用真实错误码。握手 404 同时可能来自未认证回落与已认证端点不匹配，客户端不得据此断言口令正确。服务端自己生成的默认错误响应遵循 Caddy：只有状态码和空正文，静态文件的方法限制另带 `Allow`。自动生成页面按 Caddy clean-URL 站点（`try_files {path} {path}.html`）模型处理：资源存在性先于方法检查，已知资源只接受 GET/HEAD，非根尾斜杠与未知路径返回 404；普通文件直出的 Linux 308 / Windows 400 不属于该模型。文件头、条件请求、Range、multipart 和 416 由 Go 的 `http.ServeContent` 产生，ETag 使用 Caddy 的 base36 时间戳与长度格式。客户端把探针端点的 404/405 判为探针不可用，429 单独归为限流；200 响应只有 `application/octet-stream` 才是有效载荷，其余非 200 不据此判定端点不存在。`/v3/probe` 的载荷尺寸由服务端决定，客户端按媒体类型而非固定长度识别。fallback 由服务端组合根显式创建并传入代理与探针 handler，不设包级内置实例。
- 服务端在握手阶段解析并校验目标地址，成功时后续只拨已校验的 IP；解析失败时由拨号层重新解析并再次校验。两条路径都拒绝私网、环回和保留地址，避免 DNS rebinding；`next_proxy` 把域名交给上游解析是已接受的例外。

## DNS 与规则

- 客户端 DNS 拦截统一决定屏蔽、IPv6 策略、缓存、直连或代理，UDP/TCP 仅在投递方式上不同。缓存只覆盖完整、可复用的 A/AAAA 应答；IPv6 被禁用时 AAAA 在本地返回 NODATA，不走上游也不写缓存；截断、缺少权威依据或非正常 Rcode 的结果不缓存。
- 在线 DNS 查询的上游选择由 `client/dns.Upstreams` 独占：内置优先/系统兜底、并发竞速、超时、EDNS0 规范化、熔断和应答分类只实现一次。熔断三态为：健康时内置优先；熔断且有系统兜底时跳过内置；熔断且无兜底时重试内置。转发路径只接受 `NOERROR`/`NXDOMAIN` 并优先正应答；直连路径可以返回任意格式正确应答，但只有 `NOERROR`/`NXDOMAIN` 清除熔断，非权威应答不改变健康状态；系统 DNS 失效只在兜底列表按当前策略没有可用应答时触发。每次请求变化的解析器列表不参与全局熔断。预解析与服务器 IPv6 发现仍按“应答含所需记录”串行判定，不进入在线查询的竞速池。
- 上游 DNS 路由按 QNAME 判断，不按解析器地址，也不只针对 A/AAAA。同一会话换域名时可重新选路，但先建立新连接成功后再替换旧连接。`next_proxy` 可从 DNS 应答学习域名与 IP。
- `enable_forward_dns` 只用于路由器透明代理，启动期要求存在本地 SOCKS5 入口，但不要求当时开启 TUN。转发器把 LAN 查询送回 TUN，自身不做屏蔽或缓存；只有 TUN 正在转发时才应答，否则返回 REFUSED。它的系统 DNS 回退必须排除自身以免递归；移动端没有 TUN 会话，应拒绝该选项。
- 内置 DNS 熔断只在存在系统 DNS 兜底时跳过内置池；网络变化后要能丢弃旧的系统 DNS 发现结果，重新发现当前可用的解析器。
- 规则解析与匹配集中在 `rule`，同时支持 IP/CIDR、域名、glob 和 regexp，由客户端路由与服务端 `next_proxy` 共用。只跳过整行 `#` 注释，不支持行尾注释；解析错误须带行号：客户端告警并保留内置规则，服务端非法 `next_proxy_file` 直接启动失败。
