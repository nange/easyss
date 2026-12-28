package dns

import (
	"context"
	"errors"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestUpstreamsAcceptAnyNonAuthoritativeDoesNotChangeHealth(t *testing.T) {
	resetBuiltinDNSCircuit()
	t.Cleanup(resetBuiltinDNSCircuit)

	servfail := new(dns.Msg)
	servfail.Rcode = dns.RcodeServerFailure
	u := NewUpstreams(UpstreamsConfig{
		Builtin:     []string{"builtin"},
		System:      fixedSystem([]string{"system"}),
		Policy:      AcceptAnyReply,
		TrackHealth: true,
		Exchange: func(_ context.Context, server string, _ *dns.Msg) (*dns.Msg, error) {
			if server == "builtin" {
				return servfail, nil
			}
			return new(dns.Msg), nil
		},
	})

	reply, err := u.Exchange(context.Background(), new(dns.Msg))
	require.NoError(t, err)
	require.Equal(t, dns.RcodeServerFailure, reply.Rcode)
	require.True(t, BuiltinDNSAvailable(), "a non-authoritative reply must not change breaker state")
}

func TestUpstreamsAuthoritativeRejectsAllServfail(t *testing.T) {
	resetBuiltinDNSCircuit()
	t.Cleanup(resetBuiltinDNSCircuit)

	var invalidated int
	u := NewUpstreams(UpstreamsConfig{
		Builtin:     []string{"builtin"},
		System:      fixedSystem([]string{"system"}),
		Invalidate:  func() { invalidated++ },
		Policy:      AcceptAuthoritativeReply,
		TrackHealth: true,
		Exchange: func(_ context.Context, _ string, _ *dns.Msg) (*dns.Msg, error) {
			msg := new(dns.Msg)
			msg.Rcode = dns.RcodeServerFailure
			return msg, nil
		},
	})

	_, err := u.Exchange(context.Background(), new(dns.Msg))
	require.Error(t, err)
	require.Equal(t, 1, invalidated)
}

func TestUpstreamsAllBuiltinErrorsMarkUnavailable(t *testing.T) {
	resetBuiltinDNSCircuit()
	t.Cleanup(resetBuiltinDNSCircuit)

	u := NewUpstreams(UpstreamsConfig{
		Builtin:     []string{"builtin"},
		System:      fixedSystem([]string{"system"}),
		Policy:      AcceptAnyReply,
		TrackHealth: true,
		Exchange: func(_ context.Context, _ string, _ *dns.Msg) (*dns.Msg, error) {
			return nil, errors.New("unreachable")
		},
	})

	_, err := u.Exchange(context.Background(), new(dns.Msg))
	require.Error(t, err)
	require.False(t, BuiltinDNSAvailable())
}

func TestUpstreamsDeduplicatesServers(t *testing.T) {
	resetBuiltinDNSCircuit()
	t.Cleanup(resetBuiltinDNSCircuit)

	var calls int
	u := NewUpstreams(UpstreamsConfig{
		Builtin: []string{"builtin", "builtin", ""},
		Policy:  AcceptAnyReply,
		Exchange: func(_ context.Context, _ string, _ *dns.Msg) (*dns.Msg, error) {
			calls++
			return new(dns.Msg), nil
		},
	})

	_, err := u.Exchange(context.Background(), new(dns.Msg))
	require.NoError(t, err)
	require.Equal(t, 1, calls)
}

func TestUpstreamsReturnsBuiltinErrorWithoutFallback(t *testing.T) {
	resetBuiltinDNSCircuit()
	t.Cleanup(resetBuiltinDNSCircuit)

	boom := errors.New("builtin unreachable")
	u := NewUpstreams(UpstreamsConfig{
		Builtin: []string{"builtin"},
		Policy:  AcceptAuthoritativeReply,
		Exchange: func(_ context.Context, _ string, _ *dns.Msg) (*dns.Msg, error) {
			return nil, boom
		},
	})

	_, err := u.Exchange(context.Background(), new(dns.Msg))
	require.ErrorIs(t, err, boom)
}
