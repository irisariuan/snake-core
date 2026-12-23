// Package rdns finds the reverse DNS names of addresses, for rules with
// matchreversedns=1 (package match).
//
// Whoever runs an address writes any name they like into its reverse zone,
// also one of somebody else's domain. So a name only counts when it leads
// back to the address ("forward-confirmed reverse DNS"; RFC 1912, 2.1, asks
// that the two match): then the owner of the name agrees.
//
// The package asks nobody by itself: the caller says how a question is sent,
// as it gives away which address a device talks to.
package rdns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	// Wait is how long a new connection may be held for the names of its
	// address. Later ones find them.
	Wait = 2 * time.Second
	// lookupTime bounds one lookup, which goes on after Wait.
	lookupTime = 6 * time.Second
	// tryTime is the time for the answer to a question before it is sent
	// once more: it may have been lost.
	tryTime = 1500 * time.Millisecond
	// maxNames is how many names of an address are looked at.
	maxNames = 4
)

// Ask sends a DNS question over UDP and returns the answer, nil when there
// was none before ctx ended.
type Ask func(ctx context.Context, q []byte) []byte

// ErrNoWay is for a lookup that asked nobody because there is no way to ask
// now: the next connection tries again.
var ErrNoWay = errors.New("no way to ask for a reverse DNS name")

// errNoAnswer: it was asked, and the answer says nothing.
var errNoAnswer = errors.New("no answer")

// shared are the addresses inside a provider's network (RFC 6598).
var shared = netip.MustParsePrefix("100.64.0.0/10")

// Public reports whether a is an address of the internet. Nobody is to be
// asked about others: a resolver out there does not know their names, and it
// would learn what is in the network here.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !shared.Contains(a)
}

// Found is what a lookup says of an address.
type Found struct {
	// Names are those that lead back to it.
	Names []string
	// Skipped are names that must not be looked up. That depends on who
	// asks and when, so another may have to look again.
	Skipped []string
}

// Lookup returns the names of an address that lead back to it. Names that
// skip reports are not looked up.
func Lookup(ctx context.Context, a netip.Addr, ask Ask, skip func(name string) bool) (found Found, _ error) {
	a = a.Unmap()
	m, err := exchange(ctx, ask, arpa(a), dnsmessage.TypePTR)
	if err != nil {
		return found, err
	}
	var names []string
	for _, r := range m.Answers {
		p, ok := r.Body.(*dnsmessage.PTRResource)
		if !ok {
			continue
		}
		n := strings.ToLower(strings.TrimSuffix(p.PTR.String(), "."))
		if len(names)+len(found.Skipped) >= maxNames || !validName(n) || slices.Contains(names, n) || slices.Contains(found.Skipped, n) {
			continue
		}
		if skip(n) {
			found.Skipped = append(found.Skipped, n)
			continue
		}
		names = append(names, n)
	}
	ok := make([]bool, len(names))
	errs := make([]error, len(names))
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Go(func() { ok[i], errs[i] = leadsTo(ctx, ask, n, a) })
	}
	wg.Wait()
	for i, n := range names {
		if ok[i] {
			found.Names = append(found.Names, n)
		}
	}
	if found.Names == nil {
		if err := errors.Join(errs...); err != nil {
			return Found{}, err
		}
	}
	return found, nil
}

// leadsTo reports whether name has the address a.
func leadsTo(ctx context.Context, ask Ask, name string, a netip.Addr) (bool, error) {
	t := dnsmessage.TypeA
	if a.Is6() {
		t = dnsmessage.TypeAAAA
	}
	m, err := exchange(ctx, ask, name, t)
	if err != nil {
		return false, err
	}
	for _, r := range m.Answers {
		switch b := r.Body.(type) {
		case *dnsmessage.AResource:
			if netip.AddrFrom4(b.A) == a {
				return true, nil
			}
		case *dnsmessage.AAAAResource:
			if netip.AddrFrom16(b.AAAA).Unmap() == a {
				return true, nil
			}
		}
	}
	return false, nil
}

// exchange asks for the records of a name, twice at the most.
func exchange(ctx context.Context, ask Ask, name string, t dnsmessage.Type) (*dnsmessage.Message, error) {
	qn, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, err
	}
	for try := 0; try < 2 && ctx.Err() == nil; try++ {
		var id [2]byte
		rand.Read(id[:])
		q := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: qn, Type: t, Class: dnsmessage.ClassINET}},
		}
		// EDNS0 for answers over 512 bytes.
		var opt dnsmessage.ResourceHeader
		_ = opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
		q.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
		b, err := q.Pack()
		if err != nil {
			return nil, err
		}
		tctx, cancel := context.WithTimeout(ctx, tryTime)
		resp := ask(tctx, b)
		cancel()
		var m dnsmessage.Message
		if resp == nil || m.Unpack(resp) != nil || !m.Response || m.ID != q.ID || len(m.Questions) != 1 ||
			m.Questions[0].Type != t || !strings.EqualFold(m.Questions[0].Name.String(), qn.String()) {
			continue
		}
		switch m.RCode {
		case dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError:
			if m.Truncated && len(m.Answers) == 0 {
				return nil, errNoAnswer
			}
			return &m, nil
		}
		return nil, errNoAnswer // the resolver could not find out
	}
	return nil, errNoAnswer
}

// arpa is the name that has the PTR records of an address (RFC 1035, 3.5;
// RFC 3596, 2.5).
func arpa(a netip.Addr) string {
	var b strings.Builder
	if a.Is4() {
		v := a.As4()
		for i := 3; i >= 0; i-- {
			b.WriteString(strconv.Itoa(int(v[i])) + ".")
		}
		return b.String() + "in-addr.arpa"
	}
	const hex = "0123456789abcdef"
	v := a.As16()
	for i := 15; i >= 0; i-- {
		b.Write([]byte{hex[v[i]&0xf], '.', hex[v[i]>>4], '.'})
	}
	return b.String() + "ip6.arpa"
}

// validName: an ordinary host name with a dot in it. Others match no rule,
// and what an address's owner wrote is shown to people.
func validName(n string) bool {
	if len(n) > 253 || !strings.Contains(n, ".") {
		return false
	}
	for l := range strings.SplitSeq(n, ".") {
		if l == "" || len(l) > 63 {
			return false
		}
	}
	return !strings.ContainsFunc(n, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.')
	})
}
