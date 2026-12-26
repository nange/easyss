// Package lifecycle 定义关闭/退役义务的无 I/O 状态机。
//
// 一个义务只描述“某个目标必须终结”这件事：第一次接受执行尝试（Begin）会永久封存目标，
// 同一时刻最多有一个活动 Attempt；每个 Attempt 只能产生一次 Completion。
// Closed=false 只结束该 Attempt，义务仍未解决，策略可以用新的 AttemptID 串行重试。
//
//	AttemptID 在同一义务内不可复用，避免迟到结果命中新尝试。
//
// 策略层拥有时间、超时、重试间隔和是否放弃的决定。State 中没有期限、计时器、唤醒队列或
// 回调；物理/连接 owner 上报 CompleteClosed/CompleteFailed，策略到期后发 CancelAttempt、
// Abandon 或 Begin 新尝试。状态是只读值，每次迁移返回新 State；同一义务的调用由外层
// owner 串行化。
//
// ConnState 是连接级纯状态：记录活跃/未归因证据、关闭是否已由本地发起和封存一次的终局
// 裁决。策略仍拥有何时关闭、是否升级强制、超时后是否放弃；ConnState 只回答在此前证据和
// 关闭来源下应当拒绝、延后还是接受关闭，以及关闭完成后应得什么结论。
package lifecycle
