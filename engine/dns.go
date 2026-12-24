package engine

import (
	"net/netip"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/irisariuan/snake-core/shared/dnsanswer"
)

// nxdomain makes the "no such name" answer to a query.
func nxdomain(q []byte) ([]byte, error) {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil, err
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return nil, err
	}
	m := dnsmessage.Message{
		Header: dnsmessage.Header{ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired,
			RecursionAvailable: true, RCode: dnsmessage.RCodeNameError},
		Questions: qs,
	}
	return m.Pack()
}

// question returns the first question's name (lower case, no trailing
// dot) of a DNS message.
func question(msg []byte) (string, bool) {
	var p dnsmessage.Parser
	if _, err := p.Start(msg); err != nil {
		return "", false
	}
	q, err := p.Question()
	if err != nil {
		return "", false
	}
	return cleanName(q.Name.String()), true
}

func cleanName(s string) string { return dnsanswer.Clean(s) }

// asksAddress reports whether a query is for addresses (A or AAAA).
func asksAddress(q []byte) bool {
	var p dnsmessage.Parser
	if _, err := p.Start(q); err != nil {
		return false
	}
	qu, err := p.Question()
	return err == nil && (qu.Type == dnsmessage.TypeA || qu.Type == dnsmessage.TypeAAAA)
}

// answer is what a DNS response says about its question.
type answer struct {
	chain []string // queried name, then CNAME targets in order
	addrs []netip.Addr
	ttl   time.Duration // smallest address TTL
	ledTo string        // where the redirect: rule leads that the answer is by
}

// chainMax bounds the names kept of one answer's CNAME chain, as the
// caches they go to count entries, not their size.
const chainMax = 16

// unknownName reports whether a response says that its resolver does not
// know the name: no such name, or no address and no CNAME for a query for
// IPv4 addresses. (For IPv6 that is a normal answer.) failed: it could
// not answer.
func unknownName(msg []byte) (unknown, failed bool) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return false, true
	}
	switch h.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		return true, false
	default:
		return false, true
	}
	q, err := p.Question()
	if err != nil || q.Type != dnsmessage.TypeA || h.Truncated {
		return false, false
	}
	a, _ := parseAnswer(msg)
	return len(a.addrs) == 0 && len(a.chain) == 1, false
}

// parseAnswer reads the addresses and the CNAME chain of a response.
func parseAnswer(msg []byte) (answer, bool) {
	r, ok := dnsanswer.Parse(msg, chainMax)
	if !ok {
		return answer{}, false
	}
	for i, a := range r.Addrs {
		r.Addrs[i] = a.Unmap()
	}
	return answer{chain: r.Names, addrs: r.Addrs, ttl: r.TTL}, len(r.Addrs) > 0
}
