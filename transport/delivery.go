package transport

import "errors"

// DeliveryOutcome 是 bootstrap 尝试失败后的送达结论：写成功后决定能否换新流重试以及如何
// 治理本流所用连接。零值 DeliverySentUnknown 无法证明未送达，写成功后绝不重试或重放；
// 写记录本身失败时是否重试还必须由记录层进度证明本次确定 0 字节写出，只有 DeliveryNotSent
// 证明未送达，本身不足以决定重试。
type DeliveryOutcome uint8

const (
	// DeliverySentUnknown 无法证明请求未送达：写成功后不得重试或重放载荷；写前失败是否
	// 换连接重试由记录层进度与代理既有策略共同决定，不能只凭本状态重试。
	DeliverySentUnknown DeliveryOutcome = iota
	// DeliveryNotSent 传输层证明请求在进入服务端之前就被拒绝（池入口、拨号或收尾登记遇到
	// 退役）：不是路径故障，不得退役或判死连接；换新流重试仍须记录层证明本次确定 0 字节写出。
	DeliveryNotSent
	// DeliveryRejected 服务端明确拒绝握手（非 200，或 200 但返回网页）：重试不会改变结论，
	// 直接返回错误，不退役或判死连接。
	DeliveryRejected
	// DeliveryConfirmedDead 写后同连接判活确认连接不可用：只硬关本流所用连接，不得重放请求。
	DeliveryConfirmedDead
)

// ClassifyDelivery 把 bootstrap 失败归类为送达结果。服务端拒绝与传输层证明未送达优先于
// confirmedDead：拒绝是终态，未送达的请求没有到达服务端，都不应据 confirmedDead 判死连接。
// 两者都不成立时 confirmedDead 才生效；其余情况一律返回零值 DeliverySentUnknown。分类
// 本身不决定写前失败的重试，写前重试还须记录层证明本次确定没有写出任何记录字节。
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
