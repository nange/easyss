package dns

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/nange/easyss/v3/log"
)

// ReplyPolicy 决定并发上游结果中什么算调用方可用的应答。
type ReplyPolicy uint8

const (
	// AcceptAnyReply 返回第一个格式正确的应答；非权威 RCODE 仍可见，但不证明上游健康。
	AcceptAnyReply ReplyPolicy = iota
	// AcceptAuthoritativeReply 只接受 NOERROR/NXDOMAIN，并优先等待正应答。
	AcceptAuthoritativeReply
)

type ExchangeFunc func(ctx context.Context, server string, msg *dns.Msg) (*dns.Msg, error)

type UpstreamsConfig struct {
	Builtin    []string
	System     func() []string
	Invalidate func()
	Timeout    time.Duration
	Policy     ReplyPolicy
	Exchange   ExchangeFunc
	// TrackHealth 为 true 时把内置候选池的健康写入进程级熔断器并使用 System 兜底；
	// false 只对本次候选并发竞速，适合每次请求变化的临时解析器列表。
	TrackHealth bool
}

// Upstreams 独占内置/系统上游选择、并发竞速、熔断和应答分类。
type Upstreams struct {
	cfg UpstreamsConfig
}

func NewUpstreams(cfg UpstreamsConfig) *Upstreams {
	return &Upstreams{cfg: cfg}
}

// IsAuthoritativeReply 报告应答是否证明上游完成了权威解析（NOERROR 或 NXDOMAIN）。
func IsAuthoritativeReply(reply *dns.Msg) bool {
	return reply != nil && (reply.Rcode == dns.RcodeSuccess || reply.Rcode == dns.RcodeNameError)
}

func (u *Upstreams) Exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	if u.cfg.Exchange == nil {
		return nil, errors.New("dns: nil upstream exchange")
	}

	var (
		systemOnce    sync.Once
		systemServers []string
	)
	loadSystem := func() []string {
		systemOnce.Do(func() {
			if u.cfg.System != nil {
				systemServers = dedupeServers(u.cfg.System())
			}
		})
		return systemServers
	}
	trySystem := func(servers []string) (*dns.Msg, error) {
		reply, err := u.exchangeServers(ctx, servers, msg)
		if err != nil && u.cfg.Invalidate != nil {
			u.cfg.Invalidate()
		}
		return reply, err
	}

	builtin := dedupeServers(u.cfg.Builtin)
	if !u.cfg.TrackHealth {
		return u.exchangeServers(ctx, builtin, msg)
	}
	if len(builtin) == 0 {
		return trySystem(loadSystem())
	}

	route := BuiltinRouteFor(func() bool { return len(loadSystem()) > 0 })
	if route == BuiltinRouteSkip {
		return trySystem(loadSystem())
	}
	if route == BuiltinRouteRetry {
		log.Debug("[DNS] builtin dns breaker is armed but no system dns is available, retrying builtin servers")
	}

	reply, err := u.exchangeServers(ctx, builtin, msg)
	if err == nil && IsAuthoritativeReply(reply) {
		MarkBuiltinDNSAvailable()
		return reply, nil
	}
	if err == nil {
		// AcceptAny 可以把这个非权威应答交给调用方，但单个非权威应答既不能证明池健康，
		// 也不能证明其余内置候选失败；熔断器保持原状。
		return reply, nil
	}

	fallback := loadSystem()
	if len(fallback) > 0 {
		MarkBuiltinDNSUnavailable()
		log.Warn("[DNS] all builtin dns servers failed, fallback to system dns", "err", err)
	} else {
		log.Debug("[DNS] all builtin dns servers failed and no system dns is available", "err", err)
		// 空兜底结果同样会被缓存；不立即作废会让一次失败的发现持续数分钟。
		if u.cfg.Invalidate != nil {
			u.cfg.Invalidate()
		}
		return nil, err
	}
	return trySystem(fallback)
}

func (u *Upstreams) exchangeServers(ctx context.Context, servers []string, msg *dns.Msg) (*dns.Msg, error) {
	servers = dedupeServers(servers)
	if len(servers) == 0 {
		return nil, errors.New("no dns server available")
	}

	if u.cfg.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, u.cfg.Timeout)
		defer cancel()
	}

	type result struct {
		reply *dns.Msg
		err   error
	}
	ch := make(chan result, len(servers))
	for _, server := range servers {
		go func(server string) {
			// Pack 会写 OPT 的 TTL（扩展 RCODE），共享 msg 会让并发分支竞争同一字段。
			reply, err := u.cfg.Exchange(ctx, server, msg.Copy())
			ch <- result{reply: reply, err: err}
		}(server)
	}

	var (
		lastErr  error
		negative *dns.Msg
	)
	for range servers {
		select {
		case r := <-ch:
			switch {
			case r.err != nil:
				lastErr = r.err
			case r.reply == nil:
				lastErr = errors.New("dns: empty reply")
			case u.cfg.Policy == AcceptAnyReply:
				NormalizeEDNS0Answer(r.reply)
				return r.reply, nil
			case r.reply.Rcode == dns.RcodeSuccess:
				NormalizeEDNS0Answer(r.reply)
				return r.reply, nil
			case r.reply.Rcode == dns.RcodeNameError:
				if negative == nil {
					NormalizeEDNS0Answer(r.reply)
					negative = r.reply
				}
			default:
				lastErr = fmt.Errorf("dns: server returned %s", dns.RcodeToString[r.reply.Rcode])
			}
		case <-ctx.Done():
			if negative != nil {
				return negative, nil
			}
			return nil, ctx.Err()
		}
	}

	if negative != nil {
		return negative, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no dns server available")
	}
	return nil, lastErr
}

func dedupeServers(servers []string) []string {
	var deduped []string
	for _, addr := range servers {
		if addr == "" || slices.Contains(deduped, addr) {
			continue
		}
		deduped = append(deduped, addr)
	}
	return deduped
}
