# h2 故障证据竞态修复计划

状态：已评审。Upload 按 4.1/4.2 实施；LostPing 的 4.3 门禁未通过，按第 8 节方案实施。

基线：`master` `2ec73f95`（#390、#391 已合并）。测试是
`TestHTTP2LostPingReportedAfterStreamClose` 与
`TestHTTP2UploadConnectionLossStillReportedAfterPipeClose`。

## 1. 结论

这两个问题不是 20 秒超时太短，也不是测试断言写错；它们在 `-race` 下暴露了流内收尾与连接级
终态之间的两个真实竞态，而且都偏向“把实际故障记成正常或本地取消”。

#390 把故障原因的所有权交给连接令牌是正确的，但“连接所有者拥有最终结论”还没有成为
强不变量：流内清理可以抢在结论之前清掉证据，或者让后续错误不再携带已确认的结论。
修复不应改回按错误文本归因，也不应允许 `Finish` 之后覆盖终态；应当约束流内清理的顺序，
并明确区分本地取消与传输失败引起的内部取消。

建议分成两个独立改动：

1. 先修 Upload 的错误优先顺序和取消来源，改动集中在 `transport/connpool`。
2. 再做 LostPing 的证据保留方案验证；它涉及流收尾与连接关闭的顺序，风险更高。

两件事都先写确定性的顺序回归，再进行实现，不能再用固定等待时间掩盖。

## 2. 当前根因

### 2.1 LostPing：本地 RST_STREAM 先清掉了活跃流

代码位置：

- `transport/http2/connection_health.go:125-145`：`closing()`。
- `transport/http2/connection_health.go:182-199`：`outHeader()`；`:197-198` 在出站
  `RST_STREAM` 时删除 `active`。
- `transport/connpool/stream.go:427`、`:431`、`:445`、`:463`、`:705`：读、写或关闭结束
  调用 `s.done()`。

触发顺序：

1. Go h2 的健康检查判定 PING 超时，`closeForError` 先唤醒在飞流，设置连接已关闭。
2. 流读到错误后立即结束：`Read` 调用 `s.done()`，测试/调用方再 `Close`。
3. 取消请求上下文或关闭请求体使 h2 清理流程写出 `RST_STREAM`。
4. 健康观察器看到出站 RST，删除唯一的 `active` 流。
5. 原 h2 goroutine 随后进入 `closeConn()` → `trackedConn.Close()` → `closing()`。
   此时没有活跃流、没有半帧，于是调用 `tok.Finish()`，连接被登记为正常结束。

`Finish` 只接受第一个终态，所以 lost-ping 已经无法再写入。20 秒只是在等一个不会到达的
通知。普通运行中通常是第 5 步先于第 3 步；`-race` 放慢调度后第 3 步可以赢。

`active` 并不只有出站 RST 一种清除路径：入站 RST_STREAM、入站 END_STREAM 以及服务端
graceful GOAWAY 也会删除流。后三者是服务端完成或拒绝流的结果，删除是正确语义。问题只在
方向被混用：`outHeader()` 对出站 RST_STREAM 也执行同一删除，而出站 RST 是本进程清理的
产物。

Go h2 至少会在两种本地路径写出站 RST：错误取消时写 `RST_STREAM(CANCEL)`，以及正常收尾时
请求尚未 `END_STREAM` 写 `RST_STREAM(NO_ERROR)`（`cleanupWriteRequest` 的 `err == nil`
且 `!sentEndStream` 分支）。两者都会把流从 `active` 删除。所以设计缺口是：
**本地收尾流量反过来抹掉了连接所有者的证据，并且不能只归因于错误取消。**
这也不能用“出站 RST 代表流结束”的简单规则修正：正常调用方取消同样会发 RST，不能把
所有被取消的流都永久算作活跃。

### 2.2 Upload：本地取消先于令牌故障结论被分类

代码位置：

- `transport/connpool/stream.go:383-407`：`finishError()`。
- `transport/connpool/stream.go:365-379`：`streamResultEndsEvidence()`。
- `transport/connpool/stream.go:463`：写失败后调用 `s.done()`。

触发顺序：

1. 响应头已收到，上传途中服务端断开连接。
2. 写端看到管道关闭；`Write` 调用 `s.done()`，`doneOnce` 取消同一条流的请求上下文。
3. 后续 `Read` 可能拿到 `context.Canceled`，而不是 h2 的流/连接错误。
4. `finishError` 先看到 `streamResultEndsEvidence(context.Canceled)`，于是调用
   `endLocally()` 并返回裸错误；这次调用发生在检查 `tok.Failure()` 之前。
   `localEnded` 一旦置位，后续即使令牌确认故障，后续错误也不会再被包装。

测试失败消息中的实际返回值就是 `context.Canceled`。这里至少有两个问题：

- “取消”被当成错误值属性，而不是取消来源；调用方取消和流自己因 I/O 失败而取消不能
  共用 `context.Canceled` 的处理路径。
- 已经确认的连接故障没有比流内本地状态更高的优先级。

还要明确一条边界：连接所有者尚未确认故障时，`Read` 不应无限等待。可以返回原始错误，
但必须保留监听；异步 failover 通知不能因为内部取消而丢失。

## 3. 修复后要成立的不变量

1. 连接故障结论仍只来自连接所有者。不能恢复错误文本匹配、启发式 active 计数或
   `out.partial()` 判死。
2. `Conn.Finish` 的首终态语义不变；不在终态后覆盖 `failureErr`。
3. 连接所有者尚未给出终态时，流内收尾不得取消能改变该终态的证据。
4. “本地结束”必须有明确来源：调用方/父上下文取消、正常 EOF、流级拒绝或流级结果；
   `context.Canceled` 这个错误值本身不能把流标成正常结束。
5. 令牌已经确认故障时，同一条流后续错误应稳定携带 `ConnectionFailureError`。
   若故障尚未确认，允许先返回原错误，但监听必须保留并在结论到达时通知。
6. 调用方 `Close` 必须及时返回；等待结论的流不能让读/写 goroutine、槽位租约或资源
   无限留存。保留窗口沿用现有的 30 秒上限，并须有确定性测试。
7. 不能重新引入优雅 GOAWAY、正常取消、可重试部分写超时、空闲关闭的误报。

## 4. 建议方案

### 4.1 公共基础：显式取消来源和收尾阶段

在 `poolStream` 上记录结束来源，而不是靠错误值推断。来源至少区分：

- 调用方/父上下文取消或调用方显式 `Close`；
- 正常 EOF、服务端拒绝、流级结果；
- 传输 I/O 失败后，流自己为唤醒阻塞调用而做的内部取消；
- 连接所有者已经给出故障或正常终态，触发的最终清理。

可用 `context.WithCancelCause` 或一个小型内部枚举承载，但 `finishError`、监听结束和
`finish()` 必须使用同一个来源，不允许一个路径认为“本地完成”、另一个路径认为“仍在
等连接结论”。现有 `localEnded` 和 `doneOnce` 的职责需要拆开说明或拆分：

- 用户可见的数据面停止和 `Close` 返回可以立即发生；
- 释放槽位租约、heavy 计数、统计应继续按现有一次性收尾释放；
- 会发送 RST_STREAM / 关闭请求体而改变协议证据的动作，在“等待连接终态”时延后；
- 最终清理只能被执行一次，由所有者终态或保留超时驱动。

这层抽象应先把当前三种取消彼此区分开，再把“延后请求取消”作为 LostPing 的可选步骤。
不能只给 `doneOnce` 加一个布尔判断，否则容易破坏现有的一次性租约和已关闭流的幂等性。

### 4.2 Upload：先修错误来源和优先级

这是较小、可独立验证的一步：

1. `finishError` 在进入本地/流级分类前，先检查已经确认的令牌故障；已确认时返回
   `ConnectionFailureError`，即使此前因为内部取消设置了 `localEnded`。
2. 内部失败清理发出的 `context.Canceled` 不得调用 `endLocally()` 或停止监听。
   只有来源为调用方/父上下文取消、正常 EOF、拒绝或流级结果时才能本地结束。
3. 令牌尚未确认故障时，保留现有“返回当前错误但有界继续监听”的行为，不阻塞 `Read`。
4. 明确并测试并发边界：调用方取消与所有者故障同时发生时，不凭错误值覆盖已经确认的
   所有者结论；是否仍向策略层报告“路径故障”只由 failover 的事件所有权决定，不能被
   返回错误类型反向驱动。

这里不需要改 h2 帧观察器，也不需要改 failover 协议选择逻辑。

### 4.3 LostPing：延后会发出 RST 的本地清理

推荐先验证“保留证据直到所有者终态”的方案，不先增加新的错误来源。

目标流程：

1. 流收到未归因的 I/O 错误且需要等待连接结论时，进入 `awaitingVerdict` 状态。
2. `Read`/`Write` 已返回、调用方 `Close` 仍立即返回；但流不再立即取消请求上下文，
   也不立即关闭可能发 RST 的请求体/响应体。哪些动作会产生 RST 要先通过可观测的
   顺序测试确认，不能只改 `s.cancel()` 一处。
3. 连接所有者确认故障时，先投递故障通知，再执行最终取消与资源清理。
4. 所有者正常结束或 30 秒保留窗口到期时，再执行最终取消；超时只释放资源并记录一次
   “未获结论”指标，不伪造故障。

需要特别核对 `poolStream.done()` 的三个效果：`cancel()` 取消请求、`w.Close()`/响应体
关闭可能触发的 h2 清理、以及槽位租约释放后可能引发的池关闭。只要能发 RST 的动作还
在，连接级证据就仍可能被清空。租约和资源释放不能为了保留证据而无限延后。

`transport/connpool/client.go:300-310` 的 `doneOnce` 已把多件事绑在一个
`sync.OnceFunc` 中：先 `releaseSlot()`（槽位占用/统计）和 `stop*`，然后 `cancel()`，
最后 `stream.finish()`（生成租约在这里释放）。因此“立即释放槽位与租约”和“延后能触发
RST 的请求取消”不能靠在这个闭包里加条件完成：必须拆分一次性收尾的阶段，并证明每段
在终态、超时和各条错误路径上仍恰好执行一次。这是 4.3 工作量的主要来源，不只是把
`s.cancel()` 向后挪。

先做可行性门禁：

- 用测试用屏障强制“h2 已唤醒流 → 调用方 Close → 连接 closeConn”这个顺序，证明当前
  能复现；不能让测试靠 sleep 或多次重跑碰运气。
- 枚举并记录**所有**出站 RST 来源：错误取消的 `ErrCodeCancel`、正常收尾的
  `ErrCodeNo`，以及未来可能新增的发出点；不能只关注 `s.cancel()`。同时记录每个 RST
  由哪一个本地动作触发（取消上下文、关闭请求体、关闭响应体或 RoundTrip 收尾）。
- 如果延后取消能稳定保留 `active`，且资源/租约在终态或 30 秒内释放，再落地该方案。
- 如果无法在不长期占用资源的前提下保留，停下来重新评审语义，不硬改 `Finish` 或
  用错误文本补信号。

备选方案（默认不采用）：

- 用 `HTTP2Config.CountError` 识别 lost-ping：回调不携带具体连接身份，和同代多条连接
  的生命周期不匹配，且错误类型字符串不是稳定跨版本契约。
- 不处理 RST_STREAM：会把正常调用方取消后的空闲关闭误判为 h2 路径故障。
- 放宽测试/契约：如果评审接受“调用方抢先取消唯一流后不保证立即判死 h2”，可以只在
  文档和测试中改为“后续请求失败或探针负责判死”。这属于产品降级，不是修复，需单独决定。

## 5. 测试计划

所有顺序相关的用例都用通道/屏障和构造器注入的钩子，不新增包级可变 hook，不使用
固定 sleep 作为同步。

### Upload

- 令牌已确认故障后，`Read`/`Write` 返回 `ConnectionFailureError`，即使流此前已被
  内部取消。
- 写失败触发内部取消，随后 `Read` 得到 `context.Canceled`：错误可先返回原值，但
  watcher 不得结束；令牌确认后回调必须收到且 `IsConnectionFailure` 为真。
- 父上下文取消、调用方 `Close` 且令牌无故障：保持 `context.Canceled`/`ErrClosedPipe`，
  不触发路径故障。
- 令牌故障先到、调用方取消后到；调用方取消先到、令牌故障后到。两种顺序分别断言，
  不依赖调度。
- 回归原有 `TestEOFDrivenCancelDoesNotReportConnectionFailure` 等本地收尾语义。

### LostPing

- 强制 RST 先于 `trackedConn.Close`：调用方错误后 `Close` 仍应最终收到连接故障通知，
  且 `Read`/`Write` 后续错误携带故障包装。
- 强制 close 先于 RST：行为与修复前已正确路径一致。
- 正常调用方取消（没有连接故障）不得进入等待保留窗口或产生故障通知；`Close` 仍应立即
  完成，出站 RST 仍正常清理 `active`。正常收尾产生的 `RST_STREAM(NO_ERROR)` 同样不得
  误报。
- `Close` 返回耗时与资源释放：终态到达/超时后租约、watcher、定时器都归零，无泄漏。
- 正常调用方取消、服务端流级 RST、graceful GOAWAY、空闲关闭：不产生故障通知。
- 保留 #391 的两类误报回归：优雅排空时的部分出站 DATA、以及可重试部分写超时。

### 验证命令与门槛

- 定向重复：`GOWORK=off go test -race -count=20 ./transport/http2 ./transport/connpool`
  （在可运行 race 的 Linux 环境）。
- 全量：`GOWORK=off go test -count=1 ./...`、`GOWORK=off make lint`。
- Linux `Test (race)` 连续通过，不再以“重跑到绿”作为验收；失败时保留失败顺序。
- 每个修复提交必须能在旧代码上稳定触发新回归，不能只增加一次普通成功路径。

## 6. 实施顺序

1. **先做 Upload 的取消来源与错误优先级**（较小，不涉及 h2 协议帧）。
   同时把公共清理阶段和来源枚举写清，补两方向顺序用例，作为后续 LostPing 的基础。
2. **LostPing 可行性探针**：新增强制顺序测试，确认 RST 来源和最小延后集合。
3. **按门禁结果实现 LostPing**：延后请求取消至终态/超时，终态先通知后清理。
   若门禁不通过，回到第 7 节重新选方案，不把测试重新标记为 flaky。
4. 文档只记录稳定的接口级不变量；保留窗口、内部清理阶段等实现细节留在代码注释和
   测试中，不写进长期架构契约。

两个修复可以分成两个 PR，但共享的取消来源/清理阶段不要在两处各实现一套。PR 说明需
明确写出新增的等待路径、最长保留时间以及不影响的正常关闭场景。

## 7. 评审决策

以下按本轮评审意见更新；若后续评审改变结论，再同步修改实现门禁。

1. **故障包装优先**：接受。连接令牌已确认故障后，流内后来的错误优先携带该故障，即使
   此时调用方已取消；这不制造新的路径事件，只是避免吞掉原因。
2. **立即 Close 的异步判死**：要求。调用方看到错误后立刻 `Close` 的唯一流仍必须触发
   h2 判死；如果 4.3 的证据保留可行性门禁不通过，需要另选能显式传递协议原因的方案，
   不能静默降级为“只靠后续请求或探针”。
3. **保留窗口**：两级。连接终态到达立即清理（快路径）；30 秒只作无结论兜底，并记录
   “未获结论”指标，使漏报可观测。对已关闭用户流可再评估更短上限，但不能以静默漏报
   换取资源释放。
4. **PR 拆分**：同意先 Upload（connpool 内可确定性复现，风险低），后 LostPing（涉及
   收尾顺序与资源，独立评审）。

在以上决策确认前，不修改现有 `Finish` 语义、错误分类清单、failover 阈值或 h3 路径。

## 8. 评审修订：以池的本地结论状态过滤出站 RST

可行性门禁结论：4.3 不成立。标准库在 `closeForLostPing` 的 abort 流程中会自行关闭
请求体并写出 `RST_STREAM(CANCEL)`，即使 `poolStream` 不取消请求上下文、不调用
`Close`，该 RST 仍可先于 `trackedConn.Close` 被帧观察器看到并清空 `active`。
延后池内清理无法约束这条标准库路径。

首版改用 `HTTP2Config.CountError` 的 `conn_close_lost_ping` 显式上报，但评审证明该
口径不可靠：标准库 `healthCheck` 对 `Ping` 的任意错误都调用 `closeForLostPing`，
包括 `readerDone` 已关闭时的正常 GOAWAY/优雅关闭；且回调没有连接身份，同代多连接
无法归属。该方案已撤回。

实际采用方案：池内用 `stateMu` 串行化故障归属与连接绑定资格。`verdict` 是唯一终态
（`Pending → LocalEnded / Failed`）；`awaitingOwner` 记录已看到未归因错误、需要保留
所有者监听；`attemptInFlight` 在 `beginAttempt` 到整轮请求尝试结束期间为真，表示本轮
仍可能经 `GotConn` 绑定替代令牌。旧令牌正常结束只在尝试已经终结时发布 `LocalEnded`；
尝试在途时只能解除该令牌的订阅，保持 `Pending`。尝试在途期间没有 watcher 时，由
`finishAttempts` 在 `RoundTrip` 返回后结算本地结论，避免把仍可重试的流误判为结束。
在途期间观察到未归因错误时，即使当前令牌已正常结束或尚未绑定，也要记录
`awaitingOwner` 并继续等待替代令牌或尝试终结；旧令牌的 `Ended` 只在尝试已终结后
才能否决等待。
连接令牌的 `WatchEnded/Cancel` 与 `finish` 共用 `doneMu`，由令牌原子决定故障先送达
还是退订成功后本地结论先到；尚无 watcher 时以令牌是否已有确认故障为线性化点。

- 未归因 I/O 错误、内部取消或等待所有者结论期间的显式 `Close` 不把流标成本地结束；
  清理产生的出站 RST 因此不能删除 `active` 证据，`trackedConn.Close` 的帧观察器
  仍能看到活跃流并登记故障。
- 正常 EOF、流级结果、父上下文/传输关闭以及保留窗口到期会标记本地结束；此后的
  出站 RST 只清除本地收尾流量，不计入连接故障证据。
- h2 的协议活跃集合由 `h2ConnHealth.active/streams` 独占。`StreamEvidence` 只发布
  本地结论的原子谓词；`WroteHeaders` 绑定流时创建无锁 `ProtocolBinding` 句柄，
  入站 END_STREAM/RST、GOAWAY 排空和本地结论后的出站 RST 移除流时由 h2 结束该句柄。
  池判断正常半关闭只查询当前令牌上的绑定，不再读取 `Conn.ActiveStreams` 全局缓存，
  也不经观察者在状态锁内反向通知 h2。连接关闭、读写错误和 GOAWAY 的活跃计数仍由
  h2 自己按 `LocalEnded` 过滤尚未本地结束的流；未绑定流保守按证据处理。
  `netHTTPPool` 为所有请求安装绑定（无池级证据的探测请求使用永不本地结束的占位证据）。
  `WroteHeaderField` 在 HEADERS 字节写出前登记本次 evidence，`outHeader` 观察到新帧头时
  立即绑定；`WroteHeaders` 清理未写出帧的登记并兜底拒绝覆盖已绑定流。非空响应返回前
  仍等待 `WroteHeaders`，防止响应读取或调用方 `Close` 早于绑定发布。
- 进入 `awaitingOwner` 时启动保留计时器，终态到达时停止；到期只本地收尾并记录一次
  `StreamVerdictTimeouts`，不伪造故障。显式 `Close` 在 `awaitingOwner` 且尝试仍在途时
  即使原令牌正常终结已清空 watch，也保持 `Pending`，由 `finishAttempts` 或替代令牌的
  终态结案。
- `stateMu` 内只做状态转换、`Conn` 终态裁决和原子发布；`finishFailureSignal`、
  `stopExternalWatches` 与观察者通知都在解锁后执行。`stateMu → doneMu` 是流侧唯一的
  跨对象锁顺序，`doneMu` 的回调在释放后进入流状态机；证据绑定只使用原子操作。
- 本地结论变化不再要求同步刷新连接级缓存，也不依赖后续帧；等待结论期间保留的
  AfterFunc 停止函数以互斥登记/停止，覆盖父上下文在 Open 返回前已取消的窗口。
- 所有入口（`finishError`、`endLocally`、父上下文/传输取消、显式 `Close`、令牌终态
  回调、保留超时）只调用同一组状态转换函数，不再用多个原子量各自拼接先后判断。

## 9. 关闭所有权与 I/O 顺序闸门

后续实现把连接关闭从“各自调用底层 Close”收敛为适配器唯一的幂等关闭路径：

- `Gen.RegisterConn` 接收适配器预构造并已就绪的连接令牌；h2 令牌的 closer 是完整构造的
  `trackedConn`，健康器与令牌互相引用在发布前完成。net/http 关闭、强制关闭、`tok.Close`、
  槽位失效与拨号门禁收尾都进入同一 `trackedConn.Close`，并发/重入调用等待同一次关闭
  结果。`Conn.ClaimEnd` 把终态认领与外部订阅通知拆开，关闭先发布 `closeErr`/完成信号
  再通知，因此通知回调里重入关闭不会等待自身。
- 关闭以在途 I/O 闸门排序：进入底层调用前登记，关闭意图建立后拒绝新 I/O；关闭可靠
  中断阻塞读写并等待已进入调用的字节扫描与错误归因，再由健康器形成唯一终态。关闭
  中断产生的 deadline/closed 错误按关闭意图与中断序列归因，不单独成为故障证据；此前
  已返回的真实错误/字节按发生顺序观察，不能被关闭终态吞掉。
- `forceClose` 只保留显式本地强制关闭语义（池/传输关闭），不给普通 Close 增加粘性豁免。
- h2 的空闲回收不再依赖 stdlib 的自发关闭：禁用 net/http `IdleConnTimeout`；带未决流
  证据或未完成出站头的连接既跳过普通 `CloseIdleConnections`，也通过可选池能力让调度器
  保留对应代/槽位，直到证据形成 `LocalEnded`/`Failed` 或保留窗口结束，之后上层既有
  CloseIdle 周期正常回收；等待期间连接仍可被复用。`poolStream` 的
  `Pending`/`LocalEnded`/`Failed` 裁决语义不变。
