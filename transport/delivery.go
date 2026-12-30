package transport

import "errors"

// DeliveryOutcome 是 bootstrap 尝试失败后的送达结论：写成功后决定能否换新流重试以及如何
// 治理本流所用连接。零值 DeliverySentUnknown 无法证明未送达，写成功后绝不重试或重放；
// 写记录本身失败时是否重试仍由代理既有的本机发送错误策略判断，只有 DeliveryNotSent 单独证明未送达。
type DeliveryOutcome uint8

const (
	// DeliverySentUnknown 无法证明请求未送达：写成功后不得重试或重放载荷；写前本机发送
	// 失败是否换连接重试由代理既有策略决定，不能只凭本状态重试。
	DeliverySentUnknown DeliveryOutcome = iota
	// DeliveryNotSent 传输层证明请求在进入服务端之前就被拒绝（池入口、拨号或收尾登记遇到
	// 退役）：可以换新流重试，不是路径故障，不得退役或判死连接。
	DeliveryNotSent
	// DeliveryRejected 服务端明确拒绝握手（非 200，或 200 但返回网页）：重试不会改变结论，
	// 直接返回错误。普通配置/限流拒绝不退役或判死连接；408 首记录超时属于连接级失败，
	// 传输层在返回该错误前已经封存当前代。
	DeliveryRejected
	// DeliveryConfirmedDead 写后同连接判活确认连接不可用，且路径已由探针确认失败：
	// 不得重放请求，后续新流改走其他路径。
	DeliveryConfirmedDead
)

// ClassifyDelivery 把 bootstrap 失败归类为送达结果。服务端拒绝与传输层证明未送达优先于
// confirmedDead：拒绝是终态，未送达的请求没有到达服务端，都不应据 confirmedDead 判死连接。
// 408 同样归为拒绝，但它的连接代治理已由传输层在返回错误前完成；本分类只决定不重放。
// 两者都不成立时 confirmedDead 才生效；其余情况一律返回零值 DeliverySentUnknown。分类
// 本身不决定写前本机发送错误的重试，写前重试语义仍由代理的既有策略处理。
func ClassifyDelivery(err error, confirmedDead bool) DeliveryOutcome {
	if IsHandshakeRejected(err) || IsServerAnsweredWithPage(err) {
		return DeliveryRejected
	}
	if errors.Is(err, ErrPoolRetired) || errors.Is(err, ErrDialRetired) {
		return DeliveryNotSent
	}
	if confirmedDead {
		return DeliveryConfirmedDead
	}
	return DeliverySentUnknown
}
