# 传输层简化与职责收口设计

本文是传输层的设计稿，不是当前实现契约。目标是保留现有 `auto` 的全部路径能力，减少协议差异向代理层和观测层的泄漏，并把连接生命周期从业务代理和切换策略中分离出来。

> 后续 PR #401 的最终实现已改为一代一物理连接、禁止同代重拨，恢复 h2 heavy/degraded（同代 `/v3/probe` 确认），并清理了旧 `connpool` 的统计字段；本文中的 `slot`/同代重拨/统计 JSON 字段不变等描述属于历史设计，当前契约以 [docs/architecture.md](../architecture.md) 为准。
> 后续自动升级策略也已调整：`upgraded` 期不再做周期复核，升级成功后仅在 h3 故障归因或不可用时回退；`off` 常态只周期测 h2，h2 低于阈值或失败时才追加 h3。

## 1. 结论与边界

推荐的方向不是把 h2/h3 合成一套通用连接池，也不是取消质量驱动切换，而是划清四个边界：

1. `Stream` 只表示数据面读写；一次 HTTP 请求尝试由独立的 `Attempt` 表示。
2. 会话建立放在新的客户端会话层，由它负责 bootstrap、只重试可证明未送达的请求，以及连接退役/失效；业务代理不接触连接代际。
3. `auto` 的质量升级继续保留。选择 h2/h3 的策略进入独立控制器：一个循环、一个互斥锁保护状态，状态迁移和到期计算是不做 I/O 的纯函数。恢复、探针和路径自愈不再各自拥有循环和唤醒通道。
4. h2/h3 共用槽位、代、租约和流包装；调度与健康策略继续分开。调度器不再在持锁时调用会阻塞的网络关闭。

### 1.1 必须保留的产品行为

- 正常优先 h2；h2 传输层判死时由 h3 救援，h2 恢复后按现有规则恢复使用 h2。
- h2 仍然可达但明显变慢时，依据 `/v3/probe` 的质量证据试用 h3；达到条件后保留 h3，并用周期复核决定是否回退。h2 的“慢”是升级的主要输入，不能退化为只处理完全失败。
- 保留机会型和修复型 trial、canary 分流、两轮确认/拒绝、升级冷却、流首响应急需探针、空闲门控、限流退避以及路径自愈。
- 编码、HTTP 路径/头、Alt-Svc、统计 JSON 字段和默认值不变；“同代重拨”“软退役/硬失效”“写后不重放”等安全不变量不变。

### 1.2 不在本次范围内

- 不采用“`auto` 只保留 h2 判死后的 h3 救援”这一产品简化。实际场景中 h2 往往不是完全失败而是非常慢，h3 能把吞吐提高一个数量级；质量驱动的 trial、保留和复核因此是本次设计要保留并整理的对象。
- 不调整质量判据、超时常数、trial 时长、冷却/退避序列或 h3 拥塞控制。
- 不把 h2 的 priority/bulk 分层、heavy/degraded 健康策略与 h3 的 crowding/排空策略合并。
- 不把“软退役一代”和“硬失效本流所用连接”合成同一种动作。
- 不重写 `slot`/`slotTransport` 的代际所有权。这是目前连接安全性的核心，不是可以按代码量删掉的样板。
- 不增加用户配置开关；内部拆分不作为产品特性暴露。

## 2. 当前实现中要消除的耦合

以当前代码为准，需要处理的是下面几个边界问题，而不是“接口数量多”本身：

- `transport.StreamCapabilities` 把排空提示、bootstrap 观测、连接判活、软退役、硬失效和路径上报挂在数据面流上（`transport/transport.go:111-138`）。代理层在 `client/proxy/stream.go:169-392` 同时编排握手重试和连接治理。传输实现必须理解这些语义，代理也必须理解连接代际，两个层次都知道同一份不变量。
- `failover.Transport` 同时保存策略状态、运行时资源、探测执行器和多个恢复循环。`h2Down`、升级相位、探针调度进度等既有原子镜像又有 `stateMu` 保护的状态（`transport/failover/failover.go:55-133`）。统计再各写一份相位到 `H3State` 的映射（`transport/failover/failover.go:688-737`）。
- 调度器接口包含两种策略的不同步动作：h2 由 `Grow` 显式扩容，h3 在 `Acquire`/`Tick` 内部扩容并走 `onGrow` 回调。`Scheduler` 的 return 类型还包含未导出的槽位类型，实际上是包内接缝，不是外部可实现的扩展点（`transport/connpool/scheduler.go:12-34`）。
- 空闲关闭和换代关闭有阻塞调用落在调度锁内：h2 `CloseIdle` 在 `RLock` 内调用 `Pool.CloseIdleConnections`（`transport/connpool/sched_h2.go:548-568`）；h3 `Tick` 在 `s.mu` 内推进换代并同步关闭 QUIC/transport/socket（`transport/connpool/sched_h3.go:90-97`、`transport/connpool/sched_h3.go:244-313`、`transport/http3/http3.go:390-441`、`524-552`）。
- h2 的 `Conns` 直接使用存活槽位数，和 `PoolStats` 的定义、h3 的计算方式不一致（`transport/connpool/sched_h2.go:595-604`）。本设计附带的小范围修正见第 7 节。

## 3. 目标分层与依赖方向

```text
client/proxy                 本地 SOCKS5/HTTP 接入、中继
    │
    ▼
client/session              一次逻辑会话：salt/密钥、bootstrap、可重试判断、连接收尾
    │
    ▼
transport/failover          协议选择与质量策略；只产生路由决定和策略事件
    │
    ▼
transport/connpool          槽位、代、租约、流统计、质量/存活探针执行
    │
    ▼
transport/http2|http3       具体 HTTP 栈、拨号、连接身份与底层收尾

transport/transport.go      唯一公共数据面：Transport、Stream、Attempt、DeliveryOutcome
```

依赖只能向下。`transport` 核心包不能导入 `client/proxy` 或 `crypto`；`client/session` 可以依赖 `transport`、`crypto`、`protocol` 和 `shaper`。`connpool` 不知道 SOCKS/HTTP 代理，也不知道质量升级相位；`failover` 不决定槽位和租约，代理不决定协议。

## 4. 数据面与连接控制面

### 4.1 `Stream` 和 `Attempt`

目标接口把“可读写的流”和“一次尚未结束的传输尝试”分开：

```go
type Stream interface {
    io.Reader
    io.Writer
    CloseWrite() error
    Close() error
}

type Attempt interface {
    Stream

    // 只供会话编排器和它的包装层使用。
    MarkBootstrapSent()
    AwaitResponse(ctx context.Context) error
    ConnAlive(ctx context.Context) (alive, known bool)
    Draining() bool
    Abort(disposition AbortDisposition) bool
}

type Transport interface {
    Open(ctx context.Context, req OpenRequest) (Attempt, error)
    CloseIdle()
    Stats() TransportStats
    Close() error
}
```

这里的 `Stream` 不再嵌入 `StreamCapabilities`，不再提供默认空行为的 `StreamBase`。当前生产上只有 `connpool.poolStream` 一种实现，包装流也应由同一个 attempt 包装层显式转发能力；为并不存在的“多协议可选能力”保留默认语义没有收益。`Attempt` 的所有方法对传输实现都是必选语义，不再通过可选类型断言判断。

`AwaitResponse`、`ConnAlive`、`Draining` 保留当前语义和调用时机。它们集中描述“这一条尝试”，不再伪装成普通流的扩展能力。`MarkBootstrapSent` 也移到 attempt 层；它同时是 RTT 起点和“已经写可能已送达”的界限，不属于一般 I/O。

### 4.2 一次 `Abort` 完成治理与结果上报

删除公共的 `PathEvent` 与 `ReportPathEvent`。以两个明确动作代替原来的两步调用：

```go
type AbortDisposition uint8

const (
    AbortUnresponsive AbortDisposition = iota // 软退役本流所用的一代
    AbortDead                                  // 硬失效本流实际使用的连接
)
```

`Attempt.Abort(disposition)` 由会话层在一次尝试已经得出结论后调用，返回 `handled bool`。两种 disposition 仍分别调用原来的 `RetireConn` 和 `InvalidateConn`。**这里的 `true` 是“这次尝试已经处理过，不要走全局回收兜底”，不是“本调用赢得了治理权”**：另一条流可能已经退役同一代或认领同一条连接，原方法此时也返回 `true`。例如 h3 同代多连接时，A 失效当前连接并推进换代后，B 在本代旧连接上的 `Abort(AbortDead)` 也返回 `true`；旧连接不重复硬关，继续受租约保护，由旧池在所有租约释放后统一关闭。会话层只用它决定是否走兜底，不能用它判断应不应该发路径结果。

- 返回 `true` 时，底层动作已经完成（由本调用或更早的另一条流完成），随后包装层把这次尝试的首个真实结果交给策略控制器；代理不再手工调用 `Report*`。`false` 才表示没有可用的治理结果，会话层等待本流收敛并 `CloseIdle`。
- 失败或没有实际治理到连接时返回 `false`；会话层按原契约等待本流收敛并调用 `CloseIdle` 兜底，不产生假的路径事件。
- 两类结论不能混为一个 one-shot：h3 每条尝试的首响应结果（成功/失败/无结论）只取第一个，用于救援/升级负反馈；这是**每条尝试**一次，不应因为另一条流先退役了同代连接就丢掉这里的失败计数。h2 的连接状态迁移则按打开时捕获的路由代判定：控制器只接受仍属于当前代的失效，旧代流迟到或同代多条流重复的结论不会再次推进状态。允许在首响应已经成功之后，因这条流所用的连接后来自然断开或失效而再报告一次有效失效。
- 因此不增加“赢家/首次认领”返回值，也不让 `Abort` 自己按连接去重：这样既保留原有 `RetireConn`/`InvalidateConn` 的“已处理”返回语义，也避免并发失败被错误合并。去重由控制器按路由代完成，每条尝试的首结果 one-shot 由包装层按尝试完成。
- 是否允许重放由 `DeliveryOutcome` 决定：`bootstrapWritten` 只阻止“可能已送达”后的未知重放，不能屏蔽写成功后仍由传输层证明未送达的 `DeliveryNotSent`；`Abort` 不参与重试决策。

这样保留了原有“先成功、后上报”的因果顺序，同时让调用方无法只调用前者而忘记后者。

### 4.3 新增会话层，代理只做代理

新增 `client/session`（名称可调整，建议独立包）承接 `client/proxy/stream.go` 中一次逻辑会话的建立：

- 为每次尝试生成 salt、构造 bootstrap 明文、派生密钥、打开 attempt、写入并冲刷首记录。
- 记录本地 `bootstrapWritten`，但安全重试的唯一证明仍是传输层给出的 `DeliveryNotSent`。首记录写进 `io.Pipe` 成功并不等于已到达服务端：底层拨号/收尾登记被退役拒绝时，`AwaitResponse` 仍可能返回 `ErrDialRetired`，这属于可换新 attempt 的未送达。`bootstrapWritten` 只用于禁止无法证明未送达时的重放，不能替代送达分类。
- 根据结果调用 `DeliveryOutcome` 分类和 `Attempt.Abort`，处理“治理失败则等待收敛后 `CloseIdle`”的兜底。
- 成功时把已建立的 `transport.Stream` 和本会话密钥交给调用方；后续加密读写、整形和中继仍留在代理层。会话层不解析 SOCKS/HTTP。

代理主流程变成：解析本地请求 → `session.Open(...)` → 发起中继 → 关闭。代理不再持有 `AwaitResponse`、`ConnAlive`、`RetireConn`、`InvalidateConn`、`ReportPathEvent`、`MarkBootstrapSent` 的调用权。它可以把 `Session.Draining` 交给中继的提前排空逻辑，但不能接触连接身份。

重试/治理规则保持不变，尤其是以下决策表：

| 送达结论/阶段 | 判定条件 | 后续动作 |
| --- | --- | --- |
| `DeliveryNotSent`（任意阶段） | `ErrPoolRetired`/`ErrDialRetired` 证明请求在进入服务端前被拒；即使本地首记录已写进管道也可能发生 | 换新 attempt 重试；不判路径死，不退役或判死连接 |
| 首写阶段，本机发送资源错误 | `isLocalSendResourceError`，传输层未证明请求已送达 | 保留独立发送故障退避和重试上限；必要时软退役本代 |
| 首写阶段，`io.ErrClosedPipe` 且调用方 ctx 未结束 | 仍在 bootstrap attempt 预算内，且不属于服务端拒绝/未送达 | 按 bootstrap 预算换新 attempt；必要时软退役本代 |
| 首写阶段的其他错误 | 非上述两类，也不是 `DeliveryRejected`/`DeliveryNotSent` | 直接返回，不换 attempt |
| `DeliveryRejected`（任意阶段） | 服务端非 200 或 200 网页回落；首写阶段也可能出现 | 直接返回；不重试、不治理连接 |
| `DeliveryConfirmedDead` | 判活明确 `known && !alive`，且不在已软退役代上 | 硬失效本流所用连接；不重试、不重放 |
| `DeliverySentUnknown`（首记录可能已送达） | 等待超时、判活未知、探针自身预算耗尽无结论、其他传输错误 | 只结束本流，不自动重放；软退役本流所用代并上报 `PathUnresponsive`，治理失败时按契约等待收敛后 `CloseIdle` 兜底 |
| 任意阶段 | 调用方 ctx 已结束 | 只关闭本流；不判连接或路径故障 |

`ClassifyDelivery` 仍留在 `transport`，由会话层调用；`failover` 只消费由 attempt 包装层产生的观测事件，不重复解释送达语义。

## 5. `auto` 控制器：保留质量升级，收拢状态与并发

### 5.1 职责和状态

`failover.Transport` 退为门面：持有 h2、惰性创建的 h3 和控制器，负责资源生命周期；它不再保存救援、升级、探针排期等可变字段。新增包内 `controller`，独占以下策略状态：

| 状态组 | 内容 | 说明 |
| --- | --- | --- |
| 路径/路由 | h2 是否判死、h3 是否不支持/冷却、h3 救援失败次数、网络软状态、路径 epoch | 回答“h2 不可用时是否还能走 h3、何时探活” |
| 使用偏好 | `off`/`trial`/`upgraded`、升级原因、trial 与保留期状态、复核计数、升级 epoch | 回答“h2 可用时新流给谁”；质量升级能力在这里 |
| 质量证据 | h2/h3 的 RTT/goodput/失败/无结论样本、样本新鲜度、探针端点不支持冷却 | 继续使用现有 `quality.go` 中的阈值函数，不改判据 |
| 探针排期 | 是否已有质量探针在飞、下次到期、最短间隔、限流退避、启动/试用/冷却/恢复触发的强制标志 | 是否发起由一份 gate 推导，诊断原因复用同一结果 |
| 恢复工作 | h2 恢复探测、h3 救援恢复、路径自愈的尝试次数、当前任务 ID、下次到期，以及待完成的 `cleanup` | 取代三个 `*Loop`；恢复发布等待清理完成事件 |
| 诊断 | 当前阻塞原因、最近 trial/退出原因、统计所需的时点值 | 由同一份状态生成，不在 `Stats` 中另推一遍 |

总原则：**策略状态只有一个所有者**。不再为 `Open` 和 `Stats` 保留 `h2Down`、升级相位、冷却截止时间等原子镜像；它们都从控制器在同一把锁下取得一致快照。调用方只得到一个 `RouteDecision` 和只读快照。

### 5.2 唯一循环、唯一状态锁

控制器只创建一个常驻管理循环和一个 `sync.Mutex`：

```go
type controller struct {
    mu      sync.Mutex
    st      state
    pending []effect // 由管理循环统一执行
    wake    chan struct{} // 容量 1，仅用于“状态/截止时间变了，重新算定时器”
    clock   Clock
    runner  TaskRunner // 构造器注入；不定义为包级可变变量
}
```

- `Route(req)` 在锁内调用路由判定并返回 `RouteDecision{target, routeStamp}`；trial 的 canary 计数也属于状态，不在 `Open` 中维护额外计数器。
- 流事件、探针结果、恢复结果都通过控制器方法进入锁内，调用 `step(st, event, env)`，原子地得到新状态、待执行 `effect`、下一截止时间；不在这里启动 goroutine、写日志或更新统计。
- 管理循环等待唯一的 wake 信号或由 `nextDeadline(st)` 算出的最早到期；锁内只做状态迁移，收集待执行 effects，解锁后统一执行。执行 effect 只能启动短任务、投递回收动作或安排下一次唤醒，不能同步做网络 I/O，不能阻塞管理循环。**会阻塞的清理不当作普通 fire-and-forget effect**：恢复的发布条件依赖它先完成，见 5.2.1。
- 所有唤醒时间由 `nextDeadline` 推导。它区分“固定策略 tick”（继续在原格点上评审判据、trial/冷却/周期探针门控）和“异步恢复任务的到期”（按各自首次/完成锚点计算，具体见 5.2.2）。只保留一个定时器；事件发生后唤醒一次重新计算。这样不会再有 `runUpgrade`、`h3RecoveryLoop`、`recoveryLoop`、`pathHealLoop` 各自睡在一个定时器上。
- 探针、恢复探测和路径自愈是短时任务，每个任务带自己的任务 ID 和启动时的路由戳。结果回来时，reducer 只接受仍匹配当前任务/路由代的结果；不再维护多组原子 epoch 作为第二份真相。取消只通过从控制器向外传递的 context 完成，工作 goroutine 不直接改状态。
- `Close` 先停止接收新路由、取消控制器 ctx，等待管理循环与已启动任务退出，再关闭 h2/h3。这样不会出现关闭后的惰性 h3 创建或遗留探针写已关闭传输的问题。

`step` 和 `nextDeadline` 不做 I/O，不读取 `time.Now`、全局 `stats.Collect()` 或会加锁的 `AltSvc`。管理循环在锁外采集当次需要的环境观测（当前时间、是否宣告 h3、是否因空闲不能探测），作为值传入。测试注入时钟、探针函数和任务运行器来驱动确定性轨迹，不使用真实 sleep。

#### 5.2.1 恢复必须先清理再发布

当前实现中 h2 恢复在发布 `h2Down=false` 前先 `CloseIdle`（`transport/failover/failover.go:599-609`）；h3 救援恢复在清冷却前回收 secondary 空闲连接（`transport/failover/failover.go:499-518`）；路径自愈先 `CloseIdle`、重新校验 epoch 后才清 `pathDown`（`transport/failover/upgrade.go:1046-1065`）。这些顺序是安全条件：不能先让新流看到“已恢复”，再异步清理它可能立即复用的旧连接。

因此恢复不是一次无回报的 `effect`，而是显式状态：

1. 恢复探测得到阳性结果后，reducer 只进入 `cleaning`（按来源分为 h2、h3 或 path），记录清理任务 ID、要清理的范围和当前路由戳；此时仍保留 `h2Down`/冷却/`pathDown` 的旧路由语义，新流不会提前回到尚未清理的路径。
2. 管理循环解锁后执行清理（关闭 h2 空闲连接、h3 空闲连接，或两者），然后以 `cleanupFinished{taskID}` 事件回到控制器。现有 `CloseIdle` 没有错误返回，完成即表示调用已返回；取消和关闭会导致没有可接受的完成事件。清理不直接改策略状态；管理循环可继续处理其他事件，但该恢复路由的发布必须等完成事件。
3. reducer 在锁内校验该任务仍有效且路由代未变，才原子地发布 recovered：清掉对应 down/冷却/路径软状态、按现行规则要求一次强制质量复核。若清理期间出现新的故障、路由代变化、被取消或 Close，完成事件被忽略，不能清掉新故障产生的冷却。
4. 被取消、失败或来不及被接受的清理不发布恢复；对可重试的中断按原规则再次尝试，不能把清理未完成当成连接已恢复。

清理通过会阻塞的 `CloseIdle`/连接关闭完成，但它在管理循环锁外执行；实现和测试必须证明旧状态一直保持到完成事件被 reducer 接受，而不是只证明关闭调用不在锁内。

#### 5.2.2 一个定时器，明确的节拍锚点

- 保留一个固定的策略 `tick` 格点用于“到点重算是否可以启动”。质量探针的发起、trial 超时、冷却退出和对于周期/空闲门控的重新判断仍在 tick 上执行，不把 `nextProbeAt`、trial 截止或冷却截止直接当成独立的高精度定时器；否则会把原本最多晚 5 秒的动作提前，改变频率和门控语义。下一次周期探针仍 = 发起时刻 + 当前相位间隔，试用/冷却截止仍按开始时刻加当前时长，实际生效仍在到达这些值后的 tick。
- 异步恢复任务（h2 恢复、h3 救援恢复、路径自愈）的到期单独放入状态：h2 恢复首次探测在检测到 h2 判死后的退避时长到期，之后按上一轮探测结束后的下一段退避；h3 救援按自身的冷却截止再次探测；路径自愈首次尝试从进入 `pathDown` 后按现有序列起算，非首次从上一轮完成后的下一段退避起算。`nextDeadline` 取“下一个策略 tick”与这些恢复任务到期中较早者；恢复任务到点即可发起，不等下一个 tick。单定时器因此同时保持 5 秒策略格点和恢复循环自己的完成锚点。
- 强制触发（启动首轮、trial 确认、冷却结束后的重试、故障恢复后的复核、真实流失败请求的急需探针）继续按现有规则绕过空闲门控；其他周期探针仍受空闲门控和限流/冷却限制。门控拒绝时，下一次重试由策略 tick 重算，不能因为 `nextProbeAt` 已成为过去时间就忙循环。记录“下一次可重算/可发起”的时刻，不在过去截止上反复无延时唤醒。
- 环境观测中的 Alt-Svc 宣告变化、流量空闲状态变化，不进入纯 reducer：管理循环在 tick/唤醒时采样值再传入。若宣告或空闲状态没有事件能唤醒管理循环，下一次 tick 就是最晚生效时间；若要保持更早的即时响应，可提供非阻塞的“环境可能变了”通知，只复用同一个 wake，不新增策略循环。
- `nextDeadline` 只产生“下一次管理循环需要看状态”的时刻，不等同于“到点必然发探针”。实际是否发起仍由唯一 gate 和上面的格点/任务类型判断；`next_probe_at` 诊断显示既有语义（可能因门控/重试而保留的排期），不得为了展示改掉调度。

### 5.3 事件和动作

事件以“发生了什么”命名，不携带“谁该被切掉”这种结论：

- `attemptOutcome`：一次真实流的首响应结果、首写失败、`Abort` 返回已处理后交付的该尝试首结果，以及启动时的路由戳；它不宣称本次调用首次认领了连接。
- `probeFinished`：一轮 h2/h3 成对质量探针的结果；包括 RTT、goodput、失败/不支持/限流/无结论的分类和任务 ID。
- `recoveryFinished`：h2 恢复、h3 救援恢复或路径自愈的存活探测结果；`cleanupFinished`：该恢复所需的旧空闲连接清理结束，携带清理任务 ID 和结果。
- `advertisementChanged`、`h3BecameUnavailable`：能力变化和探测端点不可用。
- 时间推进由管理循环的到期事件表达，不允许 reducer 自己 sleep 或在 goroutine 中等待。

动作只描述要启动的工作：成对质量探针、h2 存活恢复、h3 轻量恢复、路径自愈、回收指定协议的空闲连接。除 5.2.1 的恢复清理要等待完成事件外，日志/统计是效果，不是状态迁移的一部分；需要日志时由迁移结果带出原因，在锁外记录。

质量升级的关键状态仍按现行定义保持，不在这次拆分中重新设计策略：

| 相位 | 新业务流 | 进入/退出条件（沿用现有判定） |
| --- | --- | --- |
| `off` | h2；h2 判死时走 h3 救援 | 质量样本显示 h2 明显劣化且 h3 达到下限时进入 repair trial；h3 明确优于健康的 h2 时进入 opportunity trial |
| `trial` | opportunity 按既有 canary 比例把 1/4 新流交给 h3；repair 全部走 h3 | 任一轮满足质量条件立即晋升 `upgraded`；连续未达标或超时回退并进入冷却；repair 期间 h2 探针恢复则立即退出 |
| `upgraded` | h3；h2 判死仍由 h3 救援路径处理 | 周期质量复核显示 h2 达到下限且 h3 不再明显更优并达到确认轮次时回退；h3 流失败只积累证据并触发急需质量探针，不直接判回退 |

机会型 trial 的 canary 选择、探针发起门禁、新鲜度、限流退避、启动/冷却/恢复后的强制复核、h3 单侧失败回收空闲连接都在控制器内由同一组纯函数计算。`blockedReason`、`next_probe_at` 和 `probe_mode` 的统计必须读取这同一个结果（`probe_mode` 与发起时的探针形态共用同一判定），不能为展示另写一份近似逻辑。`Stats` 从一次 `cloneState` 生成 `H3State`、升级诊断和探针排期，消除了现有两段重复 `switch`。

### 5.4 与数据面的关系

`failover.Transport.Open` 只做三件事：向控制器取得 `RouteDecision`，在目标为 h3 时通过现有的同步保护惰性创建 secondary，然后把底层 attempt 交给 `watchAttempt` 包装。`watchAttempt` 只做观测和错误标注：记录打开时的路由戳、捕获 h3 首响应急需信号、在 `Abort` 返回已处理时向控制器投递该尝试的首结果。它不把 `Abort` 的布尔值当“本调用首次治理”的凭据；h2 状态迁移是否生效由控制器按打开时的路由代判定，h3 的每条尝试首结果仍由尝试级 one-shot 保证只计一次。首响应成功后流继续存活期间，连接所有者（h2 观察 HTTP/2 流边界与控制帧；h3 的状态机只管理生命周期并终结令牌）把 h2 连接级故障登记到连接身份令牌；该结论独立于首个流错误，并通过 `ConnectionFailureNotifier` 通知 `watchAttempt`，流错误只携带已确认结论，不受首响应 one-shot 限制。`watchAttempt` 不做“是否换协议”“是否升级”的判断，也不直接修改救援计数。

原有的“服务端拒绝不判死”“调用方取消不算故障”“内部拨号超时归因”“h2 写前失败触发救援”等规则继续复用 `transport` 中的错误类型和分类函数，在控制器内由事件类型表达。这样 `failover` 不再通过读取错误文本或操作一堆标志位来决定路由。

## 6. 连接池、调度和统计

### 6.1 调度器收窄为内部策略接口

`Scheduler` 不再导出。它的调用者只有同包的 `poolTransport`，返回值又含 `transportSlot`，导出只会形成无法由外部实现的表面抽象。内部接口保留真实策略差异，但移除各自伪造的部分：

```go
type acquireRequest struct {
    priority bool
    probe    bool
}

type scheduler interface {
    Acquire(acquireRequest) (slot *transportSlot, events []schedEvent)
    Tick(now time.Time, interval time.Duration) []schedEvent
    CloseIdle() []schedEvent
    OnSuspend(now time.Time) []schedEvent
    Snapshot() schedSnapshot
    Slots() []*transportSlot
}
```

- “是否扩容”不再作为公共 `Grow(highPriority)` 由引擎先调一遍：h2 在 `Acquire` 内按现有压力规则决定并产生 `grow` 事件，h3 在 `Acquire`/`Tick` 内按 crowding/到期规则决定并产生同样格式的事件。引擎只消费一份事件流，删除 `onGrow` 回调，也删除 `AcquireProbe` 和几套重复统计入口。
- `return []schedEvent` 覆盖三类原来直接做副作用的事：扩容归因、空闲/到期槽位回收、挂起退役。所有事件由引擎在策略锁外记录、打点、关闭。`Snapshot` 使用中性的 `Pools []PoolSnapshot`：h2 返回 priority、bulk 两项，h3 返回一个 primary 项；不再把 h3 唯一池伪装成 priority。`TransportStats` 的旧字段和 JSON 键在输出边界映射，领域内部不按 h2 的两个池解释 h3。调度快照的 Conns 只读槽位缓存的连接存在信号，不在策略锁内调用会取适配器锁的 `Pool.ConnAlive()`；适配器登记/连接结束经 `Gen` 更新该信号（见 6.4）。
- h2 的 priority/bulk、heavy/degraded、健康探针和 h3 的 1→2 槽、时间/字节轮换、crowding 实现继续各自保留。共用的是槽位存储、代际、租约和流生命周期，不是评分算法。

### 6.2 调度锁内不做连接 I/O

槽位换代拆成两步：

1. 在槽位 `genMu` 和调度策略锁内，只做状态变更：把旧代标为退役并安装新代，使后续 `Acquire` 看不到旧代；产生携带精确 `*slotTransport` 旧代的事件，不携带裸槽位让执行者以后再猜当前代。
2. 释放调度锁后，由槽位所有者对事件里的**这个旧代**执行 `Pool.RetireNewDials`，并在租约归零时由唯一所有者关闭旧池。旧代在第一步后已不能拿到新租约，因此延后网络调用不会让新流落到被淘汰的池。

实施原语必须是“只安装新代/只封一代”的槽位方法，不能复用会再取当前代或再安装下一代的 `acquireGeneration`/`advanceGenerationReset`：事件可能迟到，重新取当前代会把一次旧事件作用到后继代，甚至一次操作装出两代。每个事件在 `genMu` 下校验目标代仍是事件所属代，并由代已有的状态机保证 `retire → close` 恰好一次；`Close` 必须同时封存槽位并排空未消费的回收事件，不能丢掉它们。`Pool.RetireNewDials` 的调用位置和租约覆盖仍保持现有顺序。

据此，h2 `CloseIdle`、h2 健康退役、h3 `Tick` drain/shrink 都只返回“要关闭的精确代”，不在持锁状态调用 `CloseIdleConnections`、`RetireNewDials`、`Close` 或等待 QUIC/TLS 收尾。需要关闭当前活动空闲代时，引擎在策略锁外领取该代租约，执行 `CloseIdleConnections` 后释放；不能在策略锁内取租约或采样会加适配器锁的存活信号。`Stats` 只读取原子计数、槽位缓存的存活信号和策略锁内拷贝，不和关闭路径或适配器锁串行等待。

### 6.3 一个连接身份通道，连接级统计归令牌

- 删除 `IdentityConn` 与 `ConnResolver` 双通道，统一为 `Pool.ResolveConn(net.Conn) *Conn`。h2 的 `trackedConn` 自己返回令牌，h3 按 fake conn 解析到所管理的连接；`poolStream` 的 `GotConn` 只走同一条路径。流仍然记录“实际承载它的连接身份”，判死和软退役语义不变。
- `connpool.Conn` 自己持有字节原子计数。适配器只上报可关闭的载体；删除可选的 `ByteUsage` 实现和 h3 管理连接里的重复字节字段。流拿到身份后把读写字节记到令牌，未拿到身份前的槽位计数只作轮换兜底，不再依赖适配器是否实现某个可选接口来决定精度。
- 删除无调用的 `Gen.Pool()`。`SameGenerationRedial` 保留，它描述的是 h2 同代第二条连接应告警、h3 同代重拨属于正常生命周期的真实差异；不要用一个字段把两条路径的行为强行拉齐。

### 6.4 统计的单一来源

- `PoolStats.Conns` 的唯一定义是“当前代里确实持有至少一条存活连接的槽位数”，不是存活槽位数。h2 和 h3 都按槽位当前是否存在连接身份或适配器上报的池存活信号计算；`Live` 仍是活跃槽位数。适配器在连接登记、替换、自然结束时更新该信号，不能让调度器在锁内通过 `poolAlive()` 取适配器锁；跨池/代的一致性快照在锁外采样或按代校验，不能用互相加锁的读取拼出瞬态值。
- `PoolStats.Status` / `*_conns_status` 与 `Conns` 是两个口径：状态串始终列出当前全部 `Live` 槽位（包括尚无连接的 idle 槽），条目数应与 `Live` 一致，不能用它推导 `Conns`，也不能把空槽从状态摘要中隐去；需要“仅已连接槽位”的视图时应新增字段。h2、h3 都遵循此定义。
- `connpool.Conn` 的字节计数归连接令牌后，统计不再由 h2/h3 分别决定是否实现 `ByteUsage` 并产生不同口径。
- `auto` 的 `H3State`、升级原因、阻塞原因、`next_probe_at`、`probe_mode` 等只来自控制器的同一份快照；`failover.Stats` 只合并 h2 的通用计数、h3 的通用计数和该快照，不再次推导状态。
- 对外仍由适配边界填旧字段：`conns`、`priority_conns`/`bulk_conns`、`h3_conns`、`h3_state` 等键不改。内部的中性池视图不泄漏到 JSON，也不要求 h3 声明不存在的 priority/bulk 分类。

## 7. 已单独落地的小修：h2 `Conns`

这个修正不依赖上面的拆分，已按“小范围、可单独回退”处理：

- `transport/connpool/sched_h2.go` 的 `poolStats` 不再执行 `Conns: live`。它遍历当前活跃槽位，只对 `connIdentity() != nil || poolAlive()` 的槽位加一；因此刚扩容但未拨号的空槽不会被算作连接，连接消失或换代后也会立即反映。
- 新增 `TestH2StatsConnsCountConnectedSlots`，用两个存活但空的槽位验证 `Live=2`、`Conns=0`，再验证只有一个槽位登记连接时只有对应的池计数为 1。
- `PriorityConnsStatus`/`BulkConnsStatus` 仍按契约列出全部存活槽位，因此会包含空槽；其条目数对应 `Live` 而不是 `Conns`。同步修正槽位摘要注释和并发一致性测试的命名/断言文案，避免继续把摘要说成“逐连接”或拿它和 `Conns` 比。
- 该改动只修正统计值，不改变拨号、调度、轮换或 JSON 键。`Conns` 仍是“持有连接的槽位数”，不承诺统计同一代里底层库可能短暂存在的每条 socket；若要统计真实 socket 总数，应新增独立字段和明确口径。

## 8. 分阶段实施

每一步都保持对外行为不变，单独提交、单独可回退。不要同时保留新旧两个策略实现跑生产流量，否则很难证明一致且会产生新的状态副本。

### 阶段 0：无行为变化的小修（本设计附带）

完成 h2 `Conns` 修正和测试；其余只记入设计，不把大改混进小修。

### 阶段 1：先消除持锁 I/O 和显式冗余

- 拆分槽位换代中的“换指针”和“通知旧池退役”，让 h2/h3 调度路径返回待处理结果，父级解锁后执行。先修 `CloseIdle`/`Tick` 两条最明确的锁范围，不改接口形状和调度决策。
- 删除 `Gen.Pool()`，修正 h3 已启用字节轮换但注释仍写“只按时间”的过期文字；把重复的 H3 状态推导收成一个 helper，但调度器仍按现有结构工作。
- 退出标准：阻塞的 fake `Pool` 能证明 `Acquire`/`Stats` 不被持有调度锁的关闭操作卡住；传输层既有测试全通过。

### 阶段 2：`Stream` / `Attempt` 和会话层

- 引入 `Attempt`，让 `poolStream` 和 `failover` 的包装流实现它；把 `Abort` 做成一次动作，删除包装层与代理之间的 `ReportPathEvent`。明确 `Abort` 的布尔返回值沿用“已处理”语义，不能作为首次认领依据；路径迁移按路由代去重，尝试结果按尝试 one-shot。
- 把 bootstrap 建立、分类、重试和连接收尾迁入 `client/session`，代理接收已建立的流和密钥。迁移过程中复用当前测试夹具，不改变重试预算和任何发送时序。
- 新测试集中在会话层的决策表：首写前/后、四种送达结论、取消、拒绝、判活未知，以及 `Abort` 成功与失败时的兜底。用 fake attempt 断言重试次数、`Abort` 种类和是否升级为路径事件，避免再做真实 socket 才能覆盖。
- 退出标准：`client/proxy` 不再引用连接治理方法；`Stream` 只含数据面方法；所有 HTTP 帧、加密密钥派生和线上格式测试通过。

### 阶段 3：把 `auto` 提取为单循环控制器

- 先把现有策略判定搬进 `state` 和 `step`：阈值、freshness、gate、trial、review、冷却、退回原因原样调用现有纯 helper，不重新发明规则。探测 I/O 作为 task 执行器移出 reducer。
- 把四个循环和额外 wake channel 改为一个管理循环、一个状态锁和一个定时器；把恢复循环中的 sleep 改为“状态里保存下次到期 + 到期产生 task”。按任务 ID 和路由戳丢弃迟到结果。
- 旧测试继续作为行为基线；新增无网络、假时钟的轨迹测试，以及“慢 h2、健康 h3 → repair trial → 升级 → 复核回退”的端到端策略测试。并发压力下验证同一时刻最多一个质量探针，迟到结果不改变当前相位。
- 退出标准：`auto` 的失败救援、机会/修复 trial、h3 保留/回退、流失败急需探针、冷却与限流退避逐项通过；`H3State` 只有控制器一份生成路径；策略字段不再有原子镜像；没有除管理循环外的常驻恢复循环。

### 阶段 4：调度器和连接身份收口

- 把 `scheduler` 变为包内接口，合并 `Grow`/`AcquireProbe`/`onGrow` 为 `Acquire` 与事件结果，快照改中性池视图，输出层保留旧字段。
- 统一 `ResolveConn`，把字节计数收进 `Conn`，移除可选 `ByteUsage`。不合并两种健康/调度策略，不动软退役与硬失效的状态机。
- 退出标准：调度器方法内不调用 `Pool` 的网络/关闭方法；h2/h3 统计都通过同一口径测试；现有容量、轮换、槽位归属、h2/h3 生命周期测试和并发一致性测试全通过。

最后同步 `docs/architecture.md` 的传输接口段落和 `AGENTS.md` 的目录说明；这份设计稿本身不替代接口契约。

## 9. 验证与验收

### 9.1 必须新增或保留的测试类型

- **策略轨迹**：给控制器输入合成 time、探针样本和事件序列，断言相位、路由、effects、下一到期时间；覆盖机会/修复 trial、canary、升级/回退、冷却、限流、空闲门控和旧任务结果。测试不依赖真实 sleep。
- **送达与不重放**：会话层用 fake attempt 验证首写成功后对未知失败不重试用户载荷，但 `ErrDialRetired` 即使在写成功后仍可重试；首写非发送资源/非 `io.ErrClosedPipe` 错误直接返回，不扩大重试；判活未知/预算耗尽按 `DeliverySentUnknown` 软退役并上报。拒绝/取消/动作返回 false 不产生假的路径结论；h2 成功响应后仍能上报后续连接失效，h3 每条尝试首结果保持 one-shot。另加跨流重复 `Abort` 用例：两次都返回已处理、都不触发全局 `CloseIdle`，但只推进一次当前代迁移，且该尝试自己的 h3 首结果不丢失。
- **恢复与节拍**：假时钟轨迹验证恢复保持旧路由状态直到 `cleanupFinished`，清理期间的新故障/换代/Close 使结果被丢弃；周期探针、trial 超时、恢复退避按各自的开始/完成锚点，空闲门控拒绝后没有忙循环。
- **所有权与关闭**：保留现有 slot/gen lease 测试；增加阻塞 fake Pool 证明调度锁外关闭；用迟到的回收事件证明它不会换代或关闭后继代，Close 排空未消费事件；Close 钩子验证在途拨号/探针被取消并等待，不遗留惰性 h3。
- **统计**：`Conns` 对空槽/有连接槽、换代、关闭三种状态正确；`*_conns_status` 条目数与 `Live` 一致并允许列出空槽，不再与 `Conns` 比较；旧 JSON 键完整；h3 单池不再靠伪造 priority 才能被统计。
- **并发**：CI 开 race 运行 controller、connpool、http2/http3 和客户端会话包；对共享状态不增加包级可变测试钩子，依赖由构造器注入。

### 9.2 验收标准

- 数据面 `Stream` 可以脱离连接池、升级策略和代理层独立理解；代理代码没有连接治理调用。
- 控制器只有一个状态锁、一个常驻策略循环和一个定时器；恢复和路径自愈不再有独立循环，且“清理完成”是恢复发布的显式前置事件。质量升级所需的所有输入仍来自现有探针和真实流结果。
- 调度策略的锁内只做状态判定，不调用会阻塞或取适配器锁的 Pool 操作；回收事件绑定精确代，由唯一所有者执行一次。
- h2/h3 换代、租约、唯一关闭入口不被改变；写后不重放、拒绝不判死、未知只软退役等规则可逐条由测试证明。
- `go test ./transport/... ./client/proxy/...`（以及 CI 的 `-race` 和 lint）通过；没有线上协议或统计键变化。

## 10. 主要风险与处理

- **策略搬运不等于可以重写策略**：几百行门禁和相位判定互相影响。先机械搬迁并保留现有 helper，测试通过后再删除旧字段；不要在新的 reducer 中顺手调阈值或重排探针。
- **单锁热路径**：每次 `Open` 需要从控制器得到路由和 canary 决策。锁内不安排探测、不调用传输，临界区很小；先用基准测试确认。若真有锁竞争，再评估发布不可变路由快照，不能回到每个字段一份原子镜像。
- **任务取消**：循环减少后，探针结果一定可能晚于相位变化。所有任务必须有 ID、路由戳和可取消 ctx；reducer 只接受当前任务结果，Close 等待任务退出。不能仅依赖 `select` 的退出而留下 goroutine。
- **互斥锁和调度锁的次序**：控制器锁内不发网络任务，任务回传也只进入控制器锁；连接池关闭不在调度锁内执行。实现时用阻塞 fake 和重新进入的钩子测试锁序，而不是在审计时只靠注释。
- **时序回归**：单定时器最容易改变的是试用到点、探针限流和恢复退避。先以现有测试和合成轨迹锁定发起/完成锚点，再替换循环；若需要为清理或探针状态多出字段，应说明它属于哪一类状态，不能靠缩短 tick 掩盖语义差异。
