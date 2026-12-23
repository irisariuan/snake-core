package engine

import (
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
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

func cleanName(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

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
	led   bool          // the answer to a name that a redirect: rule leads there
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
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || !h.Response {
		return answer{}, false
	}
	q, err := p.Question()
	if err != nil {
		return answer{}, false
	}
	if err := p.SkipAllQuestions(); err != nil {
		return answer{}, false
	}
	a := answer{chain: []string{cleanName(q.Name.String())}}
	seen := map[string]bool{a.chain[0]: true}
	first := true
	for {
		rh, err := p.AnswerHeader()
		if err != nil {
			break
		}
		ttl := time.Duration(rh.TTL) * time.Second
		switch rh.Type {
		case dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				return a, len(a.addrs) > 0
			}
			if n := cleanName(r.CNAME.String()); !seen[n] && len(a.chain) < chainMax {
				seen[n] = true
				a.chain = append(a.chain, n)
			}
			continue
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return a, len(a.addrs) > 0
			}
			a.addrs = append(a.addrs, netip.AddrFrom4(r.A))
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return a, len(a.addrs) > 0
			}
			a.addrs = append(a.addrs, netip.AddrFrom16(r.AAAA).Unmap())
		default:
			if err := p.SkipAnswer(); err != nil {
				return a, len(a.addrs) > 0
			}
			continue
		}
		if first || ttl < a.ttl {
			a.ttl, first = ttl, false
		}
	}
	return a, len(a.addrs) > 0
}
