// Package dnsanswer reads what a DNS response says about its question: the
// names it goes through and the addresses. The rules for names learn from
// it which addresses belong to which site.
package dnsanswer

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Answer is what a response says about its question.
type Answer struct {
	RCode dnsmessage.RCode
	// Names are the name asked and the CNAME targets, in order, each once,
	// in lower case and without the last dot.
	Names []string
	Addrs []netip.Addr
	TTL   time.Duration // the smallest of an address
	// Broken: the answers ended in something that cannot be read. What
	// came before it is here.
	Broken bool
}

// Clean is a name as Answer has it.
func Clean(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) }

// Parse reads a response. It keeps up to names names (at least the one
// asked), as a long answer can hold thousands. It reports false for what
// is no response to a question.
func Parse(msg []byte, names int) (Answer, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || !h.Response {
		return Answer{}, false
	}
	q, err := p.Question()
	if err != nil {
		return Answer{}, false
	}
	if err := p.SkipAllQuestions(); err != nil {
		return Answer{}, false
	}
	a := Answer{RCode: h.RCode, Names: []string{Clean(q.Name.String())}}
	for {
		rh, err := p.AnswerHeader()
		if err != nil {
			a.Broken = err != dnsmessage.ErrSectionDone
			return a, true
		}
		var addr netip.Addr
		switch rh.Type {
		case dnsmessage.TypeCNAME:
			var r dnsmessage.CNAMEResource
			if r, err = p.CNAMEResource(); err == nil && len(a.Names) < names {
				if n := Clean(r.CNAME.String()); !slices.Contains(a.Names, n) {
					a.Names = append(a.Names, n)
				}
			}
		case dnsmessage.TypeA:
			var r dnsmessage.AResource
			r, err = p.AResource()
			addr = netip.AddrFrom4(r.A)
		case dnsmessage.TypeAAAA:
			var r dnsmessage.AAAAResource
			r, err = p.AAAAResource()
			addr = netip.AddrFrom16(r.AAAA)
		default:
			err = p.SkipAnswer()
		}
		if err != nil {
			a.Broken = true
			return a, true
		}
		if !addr.IsValid() {
			continue
		}
		if ttl := time.Duration(rh.TTL) * time.Second; len(a.Addrs) == 0 || ttl < a.TTL {
			a.TTL = ttl
		}
		a.Addrs = append(a.Addrs, addr)
	}
}
