package transport

import "errors"

// DeliveryOutcome 是一次 bootstrap 写入或等待失败后的送达结论，决定能否换新流重试以及
// 如何治理本流所用连接。零值 DeliverySentUnknown 表示无法证明未送达：请求可能已进入
// 服务端，绝不自动重试。
type DeliveryOutcome uint8

const (
	// DeliverySentUnknown 无法证明请求未送达，可能已被服务端接收并处理：不得重试或重放载荷。
	DeliverySentUnknown DeliveryOutcome = iota
	// DeliveryNotSent 传输层证明请求在进入服务端之前就被拒绝（池入口、拨号或收尾登记遇到
	// 退役）：可以换新流重试，不是路径故障，不得退役或判死连接。
	DeliveryNotSent
	// DeliveryRejected 服务端明确拒绝握手（非 200，或 200 但返回网页）：重试不会改变结论，
	// 直接返回错误，不退役或判死连接。
	DeliveryRejected
	// DeliveryConfirmedDead 写后同连接判活确认连接不可用：只硬关本流所用连接，不得重放请求。
	DeliveryConfirmedDead
)

// ClassifyDelivery 把 bootstrap 失败归类为送达结果。服务端拒绝与传输层证明未送达优先于
// confirmedDead：拒绝是终态，未送达的请求没有到达服务端，都不应据 confirmedDead 判死连接。
// 两者都不成立时 confirmedDead 才生效；其余情况一律返回零值 DeliverySentUnknown。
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
